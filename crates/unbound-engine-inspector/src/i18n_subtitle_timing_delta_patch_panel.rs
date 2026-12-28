//! # i18n 本地化字幕与口型时序增量补丁调试面板（Spec #297）
//!
//! 面向 `unbound-engine-inspector` 的确定性、无头、只读增量补丁诊断面板：
//! - 零新增依赖，严格使用 `BTreeMap` / `BTreeSet` 保证确定性排序；
//! - 所有比例、阅读速率上限与健康评分采用 `bps` 整数（`10_000 = 100.00%`，零浮点）；
//! - 校验受保护场景（`protected_scene_ids`）、锁定语种（`locked_locales`）、默认语种（`default_locale`）
//!   以及字幕/口型时序约束（起止倒置、重叠、最小间隔、最大行数、阅读速率 CPS、口型权重上限）；
//! - 支持多维过滤、排序、分页（`page_index` / `page_size`）、跨版本差异对比与 BLAKE3 完整性/篡改检测；
//! - 提供零副作用 `simulate_apply_and_rollback` 沙盒试演与回滚对比；
//! - 提供规范化 LF 换行的 RON / JSON 确定性导出（含 `*_into` 缓冲复用接口）与一键诊断摘要；
//! - 在 `#[cfg(feature = "debug-overlay")]` 下提供对接
//!   `unbound_engine_persist::i18n_subtitle_timing_delta_patch_store` 的只读桥接层，
//!   不触碰 `overlay.rs` 且不泄露持久化内部类型至默认特性公共签名。

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};
use unbound_engine_assets::i18n_subtitle_timing_delta_patch::{
    I18N_SUBTITLE_TIMING_DELTA_SCHEMA_VERSION, I18nSubtitleTimingApplyOptions,
    I18nSubtitleTimingApplyStatus, I18nSubtitleTimingDeltaPatch, I18nSubtitleTimingIssueCode,
    I18nSubtitleTimingPreflightStatus, I18nSubtitleTimingSnapshot, SubtitleTrackTimingSpec,
    apply_i18n_subtitle_timing_delta_cloned_with_options,
    apply_i18n_subtitle_timing_delta_rollback_cloned, build_i18n_subtitle_timing_rollback_plan,
    preflight_i18n_subtitle_timing_delta_with_options,
};
use unbound_engine_assets::narrative_media_bundle::MAX_LIP_SYNC_WEIGHT_PERMILLE;

#[cfg(feature = "debug-overlay")]
use unbound_engine_persist::i18n_subtitle_timing_delta_patch_store::{
    I18N_SUBTITLE_TIMING_MAX_LIP_SYNC_WEIGHT_PERMILLE as PERSIST_MAX_LIP_SYNC_WEIGHT_PERMILLE,
    I18nSubtitleTimingDeltaAuditSeverity as PersistAuditSeverity,
    I18nSubtitleTimingDeltaOpKind as PersistOpKind,
    I18nSubtitleTimingDeltaPatchRecoveryReport as PersistRecoveryReport,
    I18nSubtitleTimingDeltaPatchRecoverySource as PersistRecoverySource,
    I18nSubtitleTimingDeltaPatchSnapshot as PersistPatchSnapshot,
    I18nSubtitleTimingDeltaPatchStore as PersistPatchStore,
    I18nSubtitleTimingDeltaPreflightVerdict as PersistPreflightVerdict,
    I18nSubtitleTimingProtectedOpKind as PersistProtectedOpKind,
    I18nSubtitleTrackTimingSpec as PersistTrackTimingSpec,
};

use crate::error::InspectorError;

/// 面板快照模式版本号。
pub const I18N_SUBTITLE_TIMING_DELTA_PATCH_PANEL_SCHEMA_VERSION: u32 = 1;
/// 面板万分比基准（`10_000 = 100.00%`）。
pub const I18N_SUBTITLE_TIMING_DELTA_PATCH_PANEL_BPS_SCALE: u32 = 10_000;
/// 面板状态哈希 BLAKE3 域分离标签。
pub const I18N_SUBTITLE_TIMING_DELTA_PATCH_PANEL_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-inspector.i18n-subtitle-timing-delta-patch-panel.v1";
/// 版本对比摘要 BLAKE3 域分离标签。
pub const I18N_SUBTITLE_TIMING_DELTA_PATCH_DIFF_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-inspector.i18n-subtitle-timing-delta-patch-diff.v1";
/// 校验报告摘要 BLAKE3 域分离标签。
pub const I18N_SUBTITLE_TIMING_DELTA_PATCH_REPORT_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-inspector.i18n-subtitle-timing-delta-patch-report.v1";

// ============================================================================
// 解耦视图枚举
// ============================================================================

/// 面板告警与审计严重级别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum I18nSubtitleTimingDeltaPatchSeverity {
    /// 信息提示。
    Info,
    /// 警告（存在受保护范围提示或一般风险）。
    Warning,
    /// 严重（被阻断、篡改、时序违规或回滚不一致）。
    Critical,
}

impl I18nSubtitleTimingDeltaPatchSeverity {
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
pub enum I18nSubtitleTimingDeltaPatchHealthStatus {
    /// 健康（零阻断、零篡改、零严重告警）。
    Healthy,
    /// 存在一般警告或受保护范围变更提示。
    Warning,
    /// 降级（发生恢复/隔离或多项警告）。
    Degraded,
    /// 阻断（存在预检拦截、摘要篡改、时序违规或审计链断裂）。
    Blocked,
}

impl I18nSubtitleTimingDeltaPatchHealthStatus {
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
pub enum I18nSubtitleTimingDeltaOpKindView {
    /// 新增。
    Add,
    /// 更新。
    Update,
    /// 删除。
    Remove,
}

impl I18nSubtitleTimingDeltaOpKindView {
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

#[cfg(feature = "debug-overlay")]
impl From<PersistOpKind> for I18nSubtitleTimingDeltaOpKindView {
    fn from(value: PersistOpKind) -> Self {
        match value {
            PersistOpKind::Add => Self::Add,
            PersistOpKind::Update => Self::Update,
            PersistOpKind::Remove => Self::Remove,
        }
    }
}

#[cfg(feature = "debug-overlay")]
impl From<PersistProtectedOpKind> for I18nSubtitleTimingDeltaOpKindView {
    fn from(value: PersistProtectedOpKind) -> Self {
        match value {
            PersistProtectedOpKind::Add => Self::Add,
            PersistProtectedOpKind::Remove => Self::Remove,
        }
    }
}

/// 增量条目所属领域类别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum I18nSubtitleTimingDeltaEntryDomainView {
    /// 基线默认语种（`default_locale`）。
    DefaultLocale,
    /// 受保护场景列表（`protected_scene_ids`）。
    ProtectedScene,
    /// 锁定语种列表（`locked_locales`）。
    LockedLocale,
    /// 叙事台词行（`lines`）。
    SubtitleLine,
    /// 语言字幕与口型时序轨（`tracks`）。
    SubtitleTrack,
}

impl I18nSubtitleTimingDeltaEntryDomainView {
    /// 返回规范化小写字符串标识。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DefaultLocale => "default_locale",
            Self::ProtectedScene => "protected_scene",
            Self::LockedLocale => "locked_locale",
            Self::SubtitleLine => "subtitle_line",
            Self::SubtitleTrack => "subtitle_track",
        }
    }
}

/// 预检裁决状态视图。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum I18nSubtitleTimingDeltaPreflightVerdictView {
    /// 放行。
    Approved,
    /// 带警告放行。
    Warning,
    /// 阻断。
    Blocked,
}

impl I18nSubtitleTimingDeltaPreflightVerdictView {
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
impl From<PersistPreflightVerdict> for I18nSubtitleTimingDeltaPreflightVerdictView {
    fn from(value: PersistPreflightVerdict) -> Self {
        match value {
            PersistPreflightVerdict::Approved => Self::Approved,
            PersistPreflightVerdict::Warning => Self::Warning,
            PersistPreflightVerdict::Blocked => Self::Blocked,
        }
    }
}

/// 审计发现严重度视图。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum I18nSubtitleTimingDeltaAuditSeverityView {
    /// 信息。
    Info,
    /// 警告。
    Warning,
    /// 阻断错误。
    Blocked,
}

impl I18nSubtitleTimingDeltaAuditSeverityView {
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

#[cfg(feature = "debug-overlay")]
impl From<PersistAuditSeverity> for I18nSubtitleTimingDeltaAuditSeverityView {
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
pub enum I18nSubtitleTimingDeltaPatchRecoverySourceView {
    /// 活动主文件。
    Active,
    /// 活动备份文件。
    Backup,
    /// 历史快照回退。
    History,
}

impl I18nSubtitleTimingDeltaPatchRecoverySourceView {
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
impl From<PersistRecoverySource> for I18nSubtitleTimingDeltaPatchRecoverySourceView {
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
pub enum I18nSubtitleTimingDeltaPatchAlertKind {
    /// 预检裁决被阻断。
    AuditBlocked,
    /// 预检存在警告。
    AuditWarning,
    /// 内容/载荷 BLAKE3 摘要篡改或失配。
    ContentDigestTampered,
    /// 审计链/补丁 BLAKE3 哈希篡改或失配。
    AuditHashTampered,
    /// 历史快照间 `prev_audit_hash` 链断裂。
    AuditChainBroken,
    /// 变更触及基线默认语种 `default_locale`。
    DefaultLocaleMutation,
    /// 变更触及受保护场景 `protected_scene_ids`。
    ProtectedSceneMutation,
    /// 变更触及锁定语种 `locked_locales`。
    LockedLocaleMutation,
    /// 字幕或口型轨违反时序/阅读速率/行数/权重约束。
    SubtitleTimingConstraintViolation,
    /// 受保护或锁定范围变更缺少审批门禁说明或口令。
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

impl I18nSubtitleTimingDeltaPatchAlertKind {
    /// 返回规范化小写字符串标识。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AuditBlocked => "audit_blocked",
            Self::AuditWarning => "audit_warning",
            Self::ContentDigestTampered => "content_digest_tampered",
            Self::AuditHashTampered => "audit_hash_tampered",
            Self::AuditChainBroken => "audit_chain_broken",
            Self::DefaultLocaleMutation => "default_locale_mutation",
            Self::ProtectedSceneMutation => "protected_scene_mutation",
            Self::LockedLocaleMutation => "locked_locale_mutation",
            Self::SubtitleTimingConstraintViolation => "subtitle_timing_constraint_violation",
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
pub enum I18nSubtitleTimingDeltaPatchSortOrder {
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
pub enum I18nSubtitleTimingDeltaEntrySortOrder {
    /// 按领域类别与键名升序。
    DomainAndKeyAsc,
    /// 受保护/锁定/违规条目优先，再按领域与键名升序。
    ProtectedFirst,
    /// 按操作类型再按键名升序。
    OpKindThenKey,
}

/// 版本差异变化类别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum I18nSubtitleTimingDeltaDiffKindView {
    /// 仅新版本存在。
    Added,
    /// 仅旧版本存在。
    Removed,
    /// 两个版本均存在但内容/操作/受保护状态发生变化。
    Modified,
}

impl I18nSubtitleTimingDeltaDiffKindView {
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
pub const fn classify_subtitle_timing_delta_verdict_severity(
    verdict: I18nSubtitleTimingDeltaPreflightVerdictView,
) -> I18nSubtitleTimingDeltaPatchSeverity {
    match verdict {
        I18nSubtitleTimingDeltaPreflightVerdictView::Approved => {
            I18nSubtitleTimingDeltaPatchSeverity::Info
        }
        I18nSubtitleTimingDeltaPreflightVerdictView::Warning => {
            I18nSubtitleTimingDeltaPatchSeverity::Warning
        }
        I18nSubtitleTimingDeltaPreflightVerdictView::Blocked => {
            I18nSubtitleTimingDeltaPatchSeverity::Critical
        }
    }
}

/// 将单条审计发现的严重度映射为面板严重度。
#[must_use]
pub const fn classify_subtitle_timing_delta_audit_severity(
    severity: I18nSubtitleTimingDeltaAuditSeverityView,
) -> I18nSubtitleTimingDeltaPatchSeverity {
    match severity {
        I18nSubtitleTimingDeltaAuditSeverityView::Info => {
            I18nSubtitleTimingDeltaPatchSeverity::Info
        }
        I18nSubtitleTimingDeltaAuditSeverityView::Warning => {
            I18nSubtitleTimingDeltaPatchSeverity::Warning
        }
        I18nSubtitleTimingDeltaAuditSeverityView::Blocked => {
            I18nSubtitleTimingDeltaPatchSeverity::Critical
        }
    }
}

/// 将告警类型映射为面板严重度。
#[must_use]
pub const fn classify_subtitle_timing_delta_alert_severity(
    kind: I18nSubtitleTimingDeltaPatchAlertKind,
) -> I18nSubtitleTimingDeltaPatchSeverity {
    match kind {
        I18nSubtitleTimingDeltaPatchAlertKind::AuditBlocked
        | I18nSubtitleTimingDeltaPatchAlertKind::ContentDigestTampered
        | I18nSubtitleTimingDeltaPatchAlertKind::AuditHashTampered
        | I18nSubtitleTimingDeltaPatchAlertKind::AuditChainBroken
        | I18nSubtitleTimingDeltaPatchAlertKind::SubtitleTimingConstraintViolation
        | I18nSubtitleTimingDeltaPatchAlertKind::ApprovalGateUnmet
        | I18nSubtitleTimingDeltaPatchAlertKind::SimulationFailed
        | I18nSubtitleTimingDeltaPatchAlertKind::RollbackMismatch => {
            I18nSubtitleTimingDeltaPatchSeverity::Critical
        }
        I18nSubtitleTimingDeltaPatchAlertKind::AuditWarning
        | I18nSubtitleTimingDeltaPatchAlertKind::DefaultLocaleMutation
        | I18nSubtitleTimingDeltaPatchAlertKind::ProtectedSceneMutation
        | I18nSubtitleTimingDeltaPatchAlertKind::LockedLocaleMutation
        | I18nSubtitleTimingDeltaPatchAlertKind::RecoveryTriggered
        | I18nSubtitleTimingDeltaPatchAlertKind::QuarantinePresent => {
            I18nSubtitleTimingDeltaPatchSeverity::Warning
        }
    }
}

/// 根据恢复报告动作统计分类严重度。
#[must_use]
pub const fn classify_subtitle_timing_delta_recovery_severity(
    quarantined_count: usize,
    restored_from: Option<I18nSubtitleTimingDeltaPatchRecoverySourceView>,
    removed_temp_count: usize,
) -> I18nSubtitleTimingDeltaPatchSeverity {
    if quarantined_count > 0 {
        return I18nSubtitleTimingDeltaPatchSeverity::Critical;
    }
    match restored_from {
        Some(I18nSubtitleTimingDeltaPatchRecoverySourceView::Backup)
        | Some(I18nSubtitleTimingDeltaPatchRecoverySourceView::History) => {
            I18nSubtitleTimingDeltaPatchSeverity::Warning
        }
        _ if removed_temp_count > 0 => I18nSubtitleTimingDeltaPatchSeverity::Warning,
        _ => I18nSubtitleTimingDeltaPatchSeverity::Info,
    }
}

// ============================================================================
// 解耦输入数据结构
// ============================================================================

/// 单条预检/诊断发现输入。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nSubtitleTimingDeltaAuditFindingInput {
    /// 诊断编码。
    pub code: String,
    /// 严重级别。
    pub severity: I18nSubtitleTimingDeltaAuditSeverityView,
    /// 关联目标（台词键、场景 ID、语种或工作区 ID）。
    pub target: String,
    /// 人类可读诊断说明。
    pub message: String,
}

/// 单条增量变更条目输入。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nSubtitleTimingDeltaEntryInput {
    /// 变更领域。
    pub domain: I18nSubtitleTimingDeltaEntryDomainView,
    /// 变更键（如台词键、`line_key@locale`、场景 ID、语种标签等）。
    pub key: String,
    /// 操作类型。
    pub op: I18nSubtitleTimingDeltaOpKindView,
    /// 关联场景 ID（若有）。
    pub scene_id: Option<String>,
    /// 关联语种标签（若有）。
    pub locale_tag: Option<String>,
    /// 是否命中受保护场景。
    pub protected_scene_affected: bool,
    /// 是否命中锁定语种。
    pub locked_locale_affected: bool,
    /// 是否影响默认语种。
    pub default_locale_affected: bool,
    /// 变更后轨道是否存在字幕/口型时序约束违规。
    pub timing_violation: bool,
    /// 变更后轨道最大字幕阅读速率（`bps`，`100 = 1.00 cps`）。
    pub max_reading_speed_cps_bps: u32,
    /// 变更前字幕条目数。
    pub previous_subtitle_cue_count: u32,
    /// 变更后字幕条目数。
    pub next_subtitle_cue_count: u32,
    /// 变更前口型条目数。
    pub previous_lip_sync_cue_count: u32,
    /// 变更后口型条目数。
    pub next_lip_sync_cue_count: u32,
    /// 简明摘要文本。
    pub summary: String,
}

/// 单个增量补丁快照输入（支持从 `unbound-engine-assets` 或 `debug-overlay` 下的 `persist` 构造）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nSubtitleTimingDeltaPatchSnapshotInput {
    /// 补丁模式版本。
    pub schema_version: u32,
    /// 补丁唯一标识。
    pub patch_id: String,
    /// 递增序号。
    pub sequence: u64,
    /// 工作区标识。
    pub workspace_id: String,
    /// 基线默认语种。
    pub default_locale: String,
    /// 受保护场景集合（有序）。
    pub protected_scene_ids: BTreeSet<String>,
    /// 锁定语种集合（有序）。
    pub locked_locales: BTreeSet<String>,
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
    /// 是否修改了 `default_locale`。
    pub default_locale_changed: bool,
    /// 变更后的目标 `default_locale`（若有）。
    pub next_default_locale: Option<String>,
    /// 增量条目列表。
    pub entries: Vec<I18nSubtitleTimingDeltaEntryInput>,
    /// 审批备注列表。
    pub approval_notes: Vec<String>,
    /// 预检裁决。
    pub verdict: I18nSubtitleTimingDeltaPreflightVerdictView,
    /// 预检/诊断发现。
    pub findings: Vec<I18nSubtitleTimingDeltaAuditFindingInput>,
    /// 宣称的内容/载荷 BLAKE3 摘要。
    pub content_blake3_hex: String,
    /// 重算期望的内容 BLAKE3 摘要（若提供且与 `content_blake3_hex` 不一致则触发篡改告警）。
    pub expected_content_blake3_hex: Option<String>,
    /// 宣称的审计链/补丁哈希。
    pub audit_hash: String,
    /// 重算期望的审计链/补丁哈希（若提供且与 `audit_hash` 不一致则触发篡改告警）。
    pub expected_audit_hash: Option<String>,
}

impl I18nSubtitleTimingDeltaPatchSnapshotInput {
    /// 从上游资产层 `I18nSubtitleTimingDeltaPatch`（及可选基线快照与预检配置）构造面板输入。
    ///
    /// 自动执行：
    /// - 补丁双层 BLAKE3 完整性校验（检测载荷或补丁摘要篡改）；
    /// - 受保护场景 `protected_scene_ids`、锁定语种 `locked_locales` 与默认语种门禁识别；
    /// - 字幕与口型轨时序/CPS/行数/权重诊断采集；
    /// - 若传入 `base_snapshot`，自动运行 `preflight_i18n_subtitle_timing_delta_with_options`。
    #[must_use]
    pub fn from_assets_patch(
        patch: &I18nSubtitleTimingDeltaPatch,
        base_snapshot: Option<&I18nSubtitleTimingSnapshot>,
        sequence: u64,
        author: impl Into<String>,
        reason: impl Into<String>,
        options: &I18nSubtitleTimingApplyOptions,
    ) -> Self {
        let default_locale = base_snapshot
            .map(|s| s.default_locale.clone())
            .unwrap_or_default();

        let mut protected_scene_ids: BTreeSet<String> = base_snapshot
            .map(|s| s.protected_scene_ids.clone())
            .unwrap_or_default();
        for scene_id in &patch.payload.remove_protected_scene_ids {
            protected_scene_ids.insert(scene_id.clone());
        }

        let mut locked_locales: BTreeSet<String> = base_snapshot
            .map(|s| s.locked_locales.clone())
            .unwrap_or_default();
        for locale in &patch.payload.remove_locked_locales {
            locked_locales.insert(locale.clone());
        }

        let mut entries = Vec::new();
        let mut findings = Vec::new();

        if let Some(next_locale) = &patch.payload.default_locale_change {
            let locked = locked_locales.contains(&default_locale)
                || locked_locales.contains(next_locale.as_str());
            entries.push(I18nSubtitleTimingDeltaEntryInput {
                domain: I18nSubtitleTimingDeltaEntryDomainView::DefaultLocale,
                key: format!("{default_locale} -> {next_locale}"),
                op: I18nSubtitleTimingDeltaOpKindView::Update,
                scene_id: None,
                locale_tag: Some(next_locale.clone()),
                protected_scene_affected: false,
                locked_locale_affected: locked,
                default_locale_affected: true,
                timing_violation: false,
                max_reading_speed_cps_bps: 0,
                previous_subtitle_cue_count: 0,
                next_subtitle_cue_count: 0,
                previous_lip_sync_cue_count: 0,
                next_lip_sync_cue_count: 0,
                summary: format!(
                    "default_locale changed from `{default_locale}` to `{next_locale}`"
                ),
            });
        }

        for scene_id in &patch.payload.add_protected_scene_ids {
            entries.push(I18nSubtitleTimingDeltaEntryInput {
                domain: I18nSubtitleTimingDeltaEntryDomainView::ProtectedScene,
                key: scene_id.clone(),
                op: I18nSubtitleTimingDeltaOpKindView::Add,
                scene_id: Some(scene_id.clone()),
                locale_tag: None,
                protected_scene_affected: true,
                locked_locale_affected: false,
                default_locale_affected: false,
                timing_violation: false,
                max_reading_speed_cps_bps: 0,
                previous_subtitle_cue_count: 0,
                next_subtitle_cue_count: 0,
                previous_lip_sync_cue_count: 0,
                next_lip_sync_cue_count: 0,
                summary: format!("protected scene `{scene_id}` added"),
            });
        }

        for scene_id in &patch.payload.remove_protected_scene_ids {
            entries.push(I18nSubtitleTimingDeltaEntryInput {
                domain: I18nSubtitleTimingDeltaEntryDomainView::ProtectedScene,
                key: scene_id.clone(),
                op: I18nSubtitleTimingDeltaOpKindView::Remove,
                scene_id: Some(scene_id.clone()),
                locale_tag: None,
                protected_scene_affected: true,
                locked_locale_affected: false,
                default_locale_affected: false,
                timing_violation: false,
                max_reading_speed_cps_bps: 0,
                previous_subtitle_cue_count: 0,
                next_subtitle_cue_count: 0,
                previous_lip_sync_cue_count: 0,
                next_lip_sync_cue_count: 0,
                summary: format!("protected scene `{scene_id}` removed"),
            });
        }

        for locale in &patch.payload.add_locked_locales {
            entries.push(I18nSubtitleTimingDeltaEntryInput {
                domain: I18nSubtitleTimingDeltaEntryDomainView::LockedLocale,
                key: locale.clone(),
                op: I18nSubtitleTimingDeltaOpKindView::Add,
                scene_id: None,
                locale_tag: Some(locale.clone()),
                protected_scene_affected: false,
                locked_locale_affected: true,
                default_locale_affected: !default_locale.is_empty() && locale == &default_locale,
                timing_violation: false,
                max_reading_speed_cps_bps: 0,
                previous_subtitle_cue_count: 0,
                next_subtitle_cue_count: 0,
                previous_lip_sync_cue_count: 0,
                next_lip_sync_cue_count: 0,
                summary: format!("locked locale `{locale}` added"),
            });
        }

        for locale in &patch.payload.remove_locked_locales {
            entries.push(I18nSubtitleTimingDeltaEntryInput {
                domain: I18nSubtitleTimingDeltaEntryDomainView::LockedLocale,
                key: locale.clone(),
                op: I18nSubtitleTimingDeltaOpKindView::Remove,
                scene_id: None,
                locale_tag: Some(locale.clone()),
                protected_scene_affected: false,
                locked_locale_affected: true,
                default_locale_affected: !default_locale.is_empty() && locale == &default_locale,
                timing_violation: false,
                max_reading_speed_cps_bps: 0,
                previous_subtitle_cue_count: 0,
                next_subtitle_cue_count: 0,
                previous_lip_sync_cue_count: 0,
                next_lip_sync_cue_count: 0,
                summary: format!("locked locale `{locale}` removed"),
            });
        }

        for (line_key, line_entry) in &patch.payload.add_lines {
            let scene_protected = protected_scene_ids.contains(&line_entry.scene_id);
            let mut line_locked_locale = false;
            let mut line_timing_violation = false;
            let mut line_max_cps = 0u32;
            let mut next_sub_cues = 0u32;
            let mut next_lip_cues = 0u32;

            for (locale, track) in &line_entry.tracks {
                let locale_locked = locked_locales.contains(locale);
                let (track_viol, track_max_cps) = inspect_assets_track_timing(track);
                let sub_count = u32::try_from(track.subtitle_cues.len()).unwrap_or(u32::MAX);
                let lip_count = u32::try_from(track.lip_sync_cues.len()).unwrap_or(u32::MAX);
                line_locked_locale |= locale_locked;
                line_timing_violation |= track_viol;
                line_max_cps = line_max_cps.max(track_max_cps);
                next_sub_cues = next_sub_cues.saturating_add(sub_count);
                next_lip_cues = next_lip_cues.saturating_add(lip_count);

                entries.push(I18nSubtitleTimingDeltaEntryInput {
                    domain: I18nSubtitleTimingDeltaEntryDomainView::SubtitleTrack,
                    key: format!("{line_key}@{locale}"),
                    op: I18nSubtitleTimingDeltaOpKindView::Add,
                    scene_id: Some(line_entry.scene_id.clone()),
                    locale_tag: Some(locale.clone()),
                    protected_scene_affected: scene_protected,
                    locked_locale_affected: locale_locked,
                    default_locale_affected: !default_locale.is_empty()
                        && locale == &default_locale,
                    timing_violation: track_viol,
                    max_reading_speed_cps_bps: track_max_cps,
                    previous_subtitle_cue_count: 0,
                    next_subtitle_cue_count: sub_count,
                    previous_lip_sync_cue_count: 0,
                    next_lip_sync_cue_count: lip_count,
                    summary: format!(
                        "track `{line_key}@{locale}` added (sub={sub_count}, lip={lip_count}, max_cps_bps={track_max_cps})"
                    ),
                });
            }

            entries.push(I18nSubtitleTimingDeltaEntryInput {
                domain: I18nSubtitleTimingDeltaEntryDomainView::SubtitleLine,
                key: line_key.clone(),
                op: I18nSubtitleTimingDeltaOpKindView::Add,
                scene_id: Some(line_entry.scene_id.clone()),
                locale_tag: None,
                protected_scene_affected: scene_protected,
                locked_locale_affected: line_locked_locale,
                default_locale_affected: false,
                timing_violation: line_timing_violation,
                max_reading_speed_cps_bps: line_max_cps,
                previous_subtitle_cue_count: 0,
                next_subtitle_cue_count: next_sub_cues,
                previous_lip_sync_cue_count: 0,
                next_lip_sync_cue_count: next_lip_cues,
                summary: format!(
                    "line `{line_key}` (scene `{}`) added with {} track(s)",
                    line_entry.scene_id,
                    line_entry.tracks.len()
                ),
            });
        }

        for line_key in &patch.payload.remove_lines {
            let prev_line = base_snapshot.and_then(|s| s.lines.get(line_key));
            let scene_id = prev_line.map(|l| l.scene_id.clone());
            let scene_protected = scene_id
                .as_deref()
                .is_some_and(|s| protected_scene_ids.contains(s));
            let mut line_locked_locale = false;
            let mut prev_sub_cues = 0u32;
            let mut prev_lip_cues = 0u32;

            if let Some(prev) = prev_line {
                for (locale, track) in &prev.tracks {
                    let locale_locked = locked_locales.contains(locale);
                    let sub_count = u32::try_from(track.subtitle_cues.len()).unwrap_or(u32::MAX);
                    let lip_count = u32::try_from(track.lip_sync_cues.len()).unwrap_or(u32::MAX);
                    line_locked_locale |= locale_locked;
                    prev_sub_cues = prev_sub_cues.saturating_add(sub_count);
                    prev_lip_cues = prev_lip_cues.saturating_add(lip_count);

                    entries.push(I18nSubtitleTimingDeltaEntryInput {
                        domain: I18nSubtitleTimingDeltaEntryDomainView::SubtitleTrack,
                        key: format!("{line_key}@{locale}"),
                        op: I18nSubtitleTimingDeltaOpKindView::Remove,
                        scene_id: Some(prev.scene_id.clone()),
                        locale_tag: Some(locale.clone()),
                        protected_scene_affected: scene_protected,
                        locked_locale_affected: locale_locked,
                        default_locale_affected: !default_locale.is_empty()
                            && locale == &default_locale,
                        timing_violation: false,
                        max_reading_speed_cps_bps: 0,
                        previous_subtitle_cue_count: sub_count,
                        next_subtitle_cue_count: 0,
                        previous_lip_sync_cue_count: lip_count,
                        next_lip_sync_cue_count: 0,
                        summary: format!(
                            "track `{line_key}@{locale}` removed (prev_sub={sub_count}, prev_lip={lip_count})"
                        ),
                    });
                }
            }

            entries.push(I18nSubtitleTimingDeltaEntryInput {
                domain: I18nSubtitleTimingDeltaEntryDomainView::SubtitleLine,
                key: line_key.clone(),
                op: I18nSubtitleTimingDeltaOpKindView::Remove,
                scene_id: scene_id.clone(),
                locale_tag: None,
                protected_scene_affected: scene_protected,
                locked_locale_affected: line_locked_locale,
                default_locale_affected: false,
                timing_violation: false,
                max_reading_speed_cps_bps: 0,
                previous_subtitle_cue_count: prev_sub_cues,
                next_subtitle_cue_count: 0,
                previous_lip_sync_cue_count: prev_lip_cues,
                next_lip_sync_cue_count: 0,
                summary: format!("line `{line_key}` removed"),
            });
        }

        for (line_key, line_delta) in &patch.payload.modify_lines {
            let prev_line = base_snapshot.and_then(|s| s.lines.get(line_key));
            let prev_scene = prev_line.map(|l| l.scene_id.clone());
            let next_scene = line_delta.scene_id.clone().or_else(|| prev_scene.clone());
            let scene_protected = prev_scene
                .as_deref()
                .is_some_and(|s| protected_scene_ids.contains(s))
                || next_scene
                    .as_deref()
                    .is_some_and(|s| protected_scene_ids.contains(s));

            let mut line_locked_locale = false;
            let mut line_timing_violation = false;
            let mut line_max_cps = 0u32;
            let mut prev_sub_total = 0u32;
            let mut next_sub_total = 0u32;
            let mut prev_lip_total = 0u32;
            let mut next_lip_total = 0u32;

            for (locale, track) in &line_delta.upsert_tracks {
                let prev_track = prev_line.and_then(|l| l.tracks.get(locale));
                let op = if prev_track.is_some() {
                    I18nSubtitleTimingDeltaOpKindView::Update
                } else {
                    I18nSubtitleTimingDeltaOpKindView::Add
                };
                let locale_locked = locked_locales.contains(locale);
                let (track_viol, track_max_cps) = inspect_assets_track_timing(track);
                let prev_sub = prev_track.map_or(0, |t| {
                    u32::try_from(t.subtitle_cues.len()).unwrap_or(u32::MAX)
                });
                let next_sub = u32::try_from(track.subtitle_cues.len()).unwrap_or(u32::MAX);
                let prev_lip = prev_track.map_or(0, |t| {
                    u32::try_from(t.lip_sync_cues.len()).unwrap_or(u32::MAX)
                });
                let next_lip = u32::try_from(track.lip_sync_cues.len()).unwrap_or(u32::MAX);

                line_locked_locale |= locale_locked;
                line_timing_violation |= track_viol;
                line_max_cps = line_max_cps.max(track_max_cps);
                prev_sub_total = prev_sub_total.saturating_add(prev_sub);
                next_sub_total = next_sub_total.saturating_add(next_sub);
                prev_lip_total = prev_lip_total.saturating_add(prev_lip);
                next_lip_total = next_lip_total.saturating_add(next_lip);

                entries.push(I18nSubtitleTimingDeltaEntryInput {
                    domain: I18nSubtitleTimingDeltaEntryDomainView::SubtitleTrack,
                    key: format!("{line_key}@{locale}"),
                    op,
                    scene_id: next_scene.clone(),
                    locale_tag: Some(locale.clone()),
                    protected_scene_affected: scene_protected,
                    locked_locale_affected: locale_locked,
                    default_locale_affected: !default_locale.is_empty()
                        && locale == &default_locale,
                    timing_violation: track_viol,
                    max_reading_speed_cps_bps: track_max_cps,
                    previous_subtitle_cue_count: prev_sub,
                    next_subtitle_cue_count: next_sub,
                    previous_lip_sync_cue_count: prev_lip,
                    next_lip_sync_cue_count: next_lip,
                    summary: format!(
                        "track `{line_key}@{locale}` {} (sub {prev_sub}->{next_sub}, lip {prev_lip}->{next_lip}, max_cps_bps={track_max_cps})",
                        op.as_str()
                    ),
                });
            }

            for locale in &line_delta.remove_tracks {
                let prev_track = prev_line.and_then(|l| l.tracks.get(locale));
                let locale_locked = locked_locales.contains(locale);
                let prev_sub = prev_track.map_or(0, |t| {
                    u32::try_from(t.subtitle_cues.len()).unwrap_or(u32::MAX)
                });
                let prev_lip = prev_track.map_or(0, |t| {
                    u32::try_from(t.lip_sync_cues.len()).unwrap_or(u32::MAX)
                });

                line_locked_locale |= locale_locked;
                prev_sub_total = prev_sub_total.saturating_add(prev_sub);
                prev_lip_total = prev_lip_total.saturating_add(prev_lip);

                entries.push(I18nSubtitleTimingDeltaEntryInput {
                    domain: I18nSubtitleTimingDeltaEntryDomainView::SubtitleTrack,
                    key: format!("{line_key}@{locale}"),
                    op: I18nSubtitleTimingDeltaOpKindView::Remove,
                    scene_id: next_scene.clone(),
                    locale_tag: Some(locale.clone()),
                    protected_scene_affected: scene_protected,
                    locked_locale_affected: locale_locked,
                    default_locale_affected: !default_locale.is_empty()
                        && locale == &default_locale,
                    timing_violation: false,
                    max_reading_speed_cps_bps: 0,
                    previous_subtitle_cue_count: prev_sub,
                    next_subtitle_cue_count: 0,
                    previous_lip_sync_cue_count: prev_lip,
                    next_lip_sync_cue_count: 0,
                    summary: format!(
                        "track `{line_key}@{locale}` removed (prev_sub={prev_sub}, prev_lip={prev_lip})"
                    ),
                });
            }

            entries.push(I18nSubtitleTimingDeltaEntryInput {
                domain: I18nSubtitleTimingDeltaEntryDomainView::SubtitleLine,
                key: line_key.clone(),
                op: I18nSubtitleTimingDeltaOpKindView::Update,
                scene_id: next_scene,
                locale_tag: None,
                protected_scene_affected: scene_protected,
                locked_locale_affected: line_locked_locale,
                default_locale_affected: false,
                timing_violation: line_timing_violation,
                max_reading_speed_cps_bps: line_max_cps,
                previous_subtitle_cue_count: prev_sub_total,
                next_subtitle_cue_count: next_sub_total,
                previous_lip_sync_cue_count: prev_lip_total,
                next_lip_sync_cue_count: next_lip_total,
                summary: format!(
                    "line `{line_key}` updated (upsert_tracks={}, remove_tracks={})",
                    line_delta.upsert_tracks.len(),
                    line_delta.remove_tracks.len()
                ),
            });
        }

        let claimed_payload_hex = encode_hex32(&patch.payload_digest_blake3);
        let claimed_patch_hex = encode_hex32(&patch.patch_digest_blake3);
        let (expected_content_blake3_hex, expected_audit_hash, integrity_err_msg) =
            match patch.validate_integrity() {
                Ok(()) => (
                    Some(claimed_payload_hex.clone()),
                    Some(claimed_patch_hex.clone()),
                    None,
                ),
                Err(err) => {
                    let msg = err.to_string();
                    let lower = msg.to_ascii_lowercase();
                    if lower.contains("payload") {
                        (
                            Some(invert_hex_prefix(&claimed_payload_hex)),
                            Some(claimed_patch_hex.clone()),
                            Some(msg),
                        )
                    } else if lower.contains("patch_digest") || lower.contains("patch digest") {
                        (
                            Some(claimed_payload_hex.clone()),
                            Some(invert_hex_prefix(&claimed_patch_hex)),
                            Some(msg),
                        )
                    } else {
                        (
                            Some(invert_hex_prefix(&claimed_payload_hex)),
                            Some(invert_hex_prefix(&claimed_patch_hex)),
                            Some(msg),
                        )
                    }
                }
            };

        let verdict = if let Some(snapshot) = base_snapshot {
            let preflight =
                preflight_i18n_subtitle_timing_delta_with_options(snapshot, patch, options);
            for issue in &preflight.issues {
                findings.push(I18nSubtitleTimingDeltaAuditFindingInput {
                    code: issue.code.as_str().to_owned(),
                    severity: I18nSubtitleTimingDeltaAuditSeverityView::Blocked,
                    target: issue.subject.clone(),
                    message: issue.message.clone(),
                });
            }
            match preflight.status {
                I18nSubtitleTimingPreflightStatus::Blocked => {
                    I18nSubtitleTimingDeltaPreflightVerdictView::Blocked
                }
                I18nSubtitleTimingPreflightStatus::Ready
                | I18nSubtitleTimingPreflightStatus::IdempotentReplay => {
                    if !preflight.touches_protected_scenes.is_empty()
                        || !preflight.touches_locked_locales.is_empty()
                        || patch.payload.default_locale_change.is_some()
                    {
                        I18nSubtitleTimingDeltaPreflightVerdictView::Warning
                    } else {
                        I18nSubtitleTimingDeltaPreflightVerdictView::Approved
                    }
                }
            }
        } else {
            let mut blocked = false;
            if let Some(msg) = integrity_err_msg {
                blocked = true;
                findings.push(I18nSubtitleTimingDeltaAuditFindingInput {
                    code: I18nSubtitleTimingIssueCode::InvalidPatchIntegrity
                        .as_str()
                        .to_owned(),
                    severity: I18nSubtitleTimingDeltaAuditSeverityView::Blocked,
                    target: patch.patch_id.clone(),
                    message: msg,
                });
            }
            if entries.iter().any(|e| e.timing_violation) {
                blocked = true;
                findings.push(I18nSubtitleTimingDeltaAuditFindingInput {
                    code: I18nSubtitleTimingIssueCode::InvalidTrackTiming
                        .as_str()
                        .to_owned(),
                    severity: I18nSubtitleTimingDeltaAuditSeverityView::Blocked,
                    target: patch.workspace_id.clone(),
                    message: "subtitle or lip-sync track violates timing constraints".to_owned(),
                });
            }
            if !options.allow_protected_scene_mutation
                && entries.iter().any(|e| e.protected_scene_affected)
            {
                blocked = true;
                findings.push(I18nSubtitleTimingDeltaAuditFindingInput {
                    code: I18nSubtitleTimingIssueCode::ProtectedSceneMutationBlocked
                        .as_str()
                        .to_owned(),
                    severity: I18nSubtitleTimingDeltaAuditSeverityView::Blocked,
                    target: patch.workspace_id.clone(),
                    message: "protected scene mutation blocked by policy".to_owned(),
                });
            }
            if !options.allow_locked_locale_mutation
                && entries.iter().any(|e| e.locked_locale_affected)
            {
                blocked = true;
                findings.push(I18nSubtitleTimingDeltaAuditFindingInput {
                    code: I18nSubtitleTimingIssueCode::LockedLocaleMutationBlocked
                        .as_str()
                        .to_owned(),
                    severity: I18nSubtitleTimingDeltaAuditSeverityView::Blocked,
                    target: patch.workspace_id.clone(),
                    message: "locked locale mutation blocked by policy".to_owned(),
                });
            }

            if blocked {
                I18nSubtitleTimingDeltaPreflightVerdictView::Blocked
            } else if entries.iter().any(|e| {
                e.protected_scene_affected || e.locked_locale_affected || e.default_locale_affected
            }) {
                I18nSubtitleTimingDeltaPreflightVerdictView::Warning
            } else {
                I18nSubtitleTimingDeltaPreflightVerdictView::Approved
            }
        };

        let approval_notes = options
            .approval_token
            .as_ref()
            .map(|token| vec![format!("approval_token:{token}")])
            .unwrap_or_default();

        Self {
            schema_version: patch.schema_version,
            patch_id: patch.patch_id.clone(),
            sequence,
            workspace_id: patch.workspace_id.clone(),
            default_locale,
            protected_scene_ids,
            locked_locales,
            base_revision: patch.base_revision,
            target_revision: patch.target_revision,
            base_snapshot_blake3_hex: encode_hex32(&patch.base_snapshot_digest_blake3),
            target_snapshot_blake3_hex: encode_hex32(&patch.target_snapshot_digest_blake3),
            prev_audit_hash: None,
            author: author.into(),
            reason: reason.into(),
            default_locale_changed: patch.payload.default_locale_change.is_some(),
            next_default_locale: patch.payload.default_locale_change.clone(),
            entries,
            approval_notes,
            verdict,
            findings,
            content_blake3_hex: claimed_payload_hex,
            expected_content_blake3_hex,
            audit_hash: claimed_patch_hex,
            expected_audit_hash,
        }
    }
}

#[cfg(feature = "debug-overlay")]
impl From<&PersistPatchSnapshot> for I18nSubtitleTimingDeltaPatchSnapshotInput {
    fn from(snapshot: &PersistPatchSnapshot) -> Self {
        let mut entries = Vec::new();
        let default_locale = snapshot
            .default_locale_delta
            .as_ref()
            .map(|d| d.before.clone())
            .unwrap_or_default();

        if let Some(default_delta) = &snapshot.default_locale_delta {
            let locked = snapshot.locked_locales.contains(&default_delta.before)
                || snapshot.locked_locales.contains(&default_delta.after);
            entries.push(I18nSubtitleTimingDeltaEntryInput {
                domain: I18nSubtitleTimingDeltaEntryDomainView::DefaultLocale,
                key: format!("{} -> {}", default_delta.before, default_delta.after),
                op: I18nSubtitleTimingDeltaOpKindView::Update,
                scene_id: None,
                locale_tag: Some(default_delta.after.clone()),
                protected_scene_affected: false,
                locked_locale_affected: locked,
                default_locale_affected: true,
                timing_violation: false,
                max_reading_speed_cps_bps: 0,
                previous_subtitle_cue_count: 0,
                next_subtitle_cue_count: 0,
                previous_lip_sync_cue_count: 0,
                next_lip_sync_cue_count: 0,
                summary: format!(
                    "default_locale changed from `{}` to `{}`",
                    default_delta.before, default_delta.after
                ),
            });
        }

        for (scene_id, delta) in &snapshot.protected_scene_deltas {
            let op = I18nSubtitleTimingDeltaOpKindView::from(delta.kind);
            entries.push(I18nSubtitleTimingDeltaEntryInput {
                domain: I18nSubtitleTimingDeltaEntryDomainView::ProtectedScene,
                key: scene_id.clone(),
                op,
                scene_id: Some(scene_id.clone()),
                locale_tag: None,
                protected_scene_affected: true,
                locked_locale_affected: false,
                default_locale_affected: false,
                timing_violation: false,
                max_reading_speed_cps_bps: 0,
                previous_subtitle_cue_count: 0,
                next_subtitle_cue_count: 0,
                previous_lip_sync_cue_count: 0,
                next_lip_sync_cue_count: 0,
                summary: format!("protected scene `{scene_id}` ({})", op.as_str()),
            });
        }

        for (locale, delta) in &snapshot.locked_locale_deltas {
            let op = I18nSubtitleTimingDeltaOpKindView::from(delta.kind);
            entries.push(I18nSubtitleTimingDeltaEntryInput {
                domain: I18nSubtitleTimingDeltaEntryDomainView::LockedLocale,
                key: locale.clone(),
                op,
                scene_id: None,
                locale_tag: Some(locale.clone()),
                protected_scene_affected: false,
                locked_locale_affected: true,
                default_locale_affected: !default_locale.is_empty() && locale == &default_locale,
                timing_violation: false,
                max_reading_speed_cps_bps: 0,
                previous_subtitle_cue_count: 0,
                next_subtitle_cue_count: 0,
                previous_lip_sync_cue_count: 0,
                next_lip_sync_cue_count: 0,
                summary: format!("locked locale `{locale}` ({})", op.as_str()),
            });
        }

        for (line_key, delta) in &snapshot.line_deltas {
            let op = I18nSubtitleTimingDeltaOpKindView::from(delta.kind);
            let scene_id = delta
                .after
                .as_ref()
                .or(delta.before.as_ref())
                .map(|l| l.scene_id.clone());
            let scene_protected = delta
                .before
                .as_ref()
                .is_some_and(|l| snapshot.protected_scene_ids.contains(&l.scene_id))
                || delta
                    .after
                    .as_ref()
                    .is_some_and(|l| snapshot.protected_scene_ids.contains(&l.scene_id));

            let mut all_locales = BTreeSet::new();
            if let Some(before) = &delta.before {
                all_locales.extend(before.tracks.keys().cloned());
            }
            if let Some(after) = &delta.after {
                all_locales.extend(after.tracks.keys().cloned());
            }

            let mut line_locked_locale = false;
            let mut line_timing_violation = false;
            let mut line_max_cps = 0u32;
            let mut prev_sub_total = 0u32;
            let mut next_sub_total = 0u32;
            let mut prev_lip_total = 0u32;
            let mut next_lip_total = 0u32;

            for locale in all_locales {
                let before_track = delta.before.as_ref().and_then(|l| l.tracks.get(&locale));
                let after_track = delta.after.as_ref().and_then(|l| l.tracks.get(&locale));
                if before_track == after_track {
                    continue;
                }
                let track_op = match (before_track, after_track) {
                    (None, Some(_)) => I18nSubtitleTimingDeltaOpKindView::Add,
                    (Some(_), None) => I18nSubtitleTimingDeltaOpKindView::Remove,
                    (Some(_), Some(_)) => I18nSubtitleTimingDeltaOpKindView::Update,
                    (None, None) => continue,
                };
                let locale_locked = snapshot.locked_locales.contains(&locale);
                let (track_viol, track_max_cps) = after_track
                    .map(inspect_persist_track_timing)
                    .unwrap_or((false, 0));
                let prev_sub = before_track.map_or(0, |t| {
                    u32::try_from(t.subtitle_cues.len()).unwrap_or(u32::MAX)
                });
                let next_sub = after_track.map_or(0, |t| {
                    u32::try_from(t.subtitle_cues.len()).unwrap_or(u32::MAX)
                });
                let prev_lip = before_track.map_or(0, |t| {
                    u32::try_from(t.lip_sync_cues.len()).unwrap_or(u32::MAX)
                });
                let next_lip = after_track.map_or(0, |t| {
                    u32::try_from(t.lip_sync_cues.len()).unwrap_or(u32::MAX)
                });

                line_locked_locale |= locale_locked;
                line_timing_violation |= track_viol;
                line_max_cps = line_max_cps.max(track_max_cps);
                prev_sub_total = prev_sub_total.saturating_add(prev_sub);
                next_sub_total = next_sub_total.saturating_add(next_sub);
                prev_lip_total = prev_lip_total.saturating_add(prev_lip);
                next_lip_total = next_lip_total.saturating_add(next_lip);

                entries.push(I18nSubtitleTimingDeltaEntryInput {
                    domain: I18nSubtitleTimingDeltaEntryDomainView::SubtitleTrack,
                    key: format!("{line_key}@{locale}"),
                    op: track_op,
                    scene_id: scene_id.clone(),
                    locale_tag: Some(locale.clone()),
                    protected_scene_affected: scene_protected,
                    locked_locale_affected: locale_locked,
                    default_locale_affected: !default_locale.is_empty()
                        && locale == default_locale,
                    timing_violation: track_viol,
                    max_reading_speed_cps_bps: track_max_cps,
                    previous_subtitle_cue_count: prev_sub,
                    next_subtitle_cue_count: next_sub,
                    previous_lip_sync_cue_count: prev_lip,
                    next_lip_sync_cue_count: next_lip,
                    summary: format!(
                        "track `{line_key}@{locale}` {} (sub {prev_sub}->{next_sub}, lip {prev_lip}->{next_lip}, max_cps_bps={track_max_cps})",
                        track_op.as_str()
                    ),
                });
            }

            entries.push(I18nSubtitleTimingDeltaEntryInput {
                domain: I18nSubtitleTimingDeltaEntryDomainView::SubtitleLine,
                key: line_key.clone(),
                op,
                scene_id,
                locale_tag: None,
                protected_scene_affected: scene_protected,
                locked_locale_affected: line_locked_locale,
                default_locale_affected: false,
                timing_violation: line_timing_violation,
                max_reading_speed_cps_bps: line_max_cps,
                previous_subtitle_cue_count: prev_sub_total,
                next_subtitle_cue_count: next_sub_total,
                previous_lip_sync_cue_count: prev_lip_total,
                next_lip_sync_cue_count: next_lip_total,
                summary: format!(
                    "line `{line_key}` {} (sub {prev_sub_total}->{next_sub_total}, lip {prev_lip_total}->{next_lip_total})",
                    op.as_str()
                ),
            });
        }

        let findings = snapshot
            .preflight_audit
            .findings
            .iter()
            .map(|f| I18nSubtitleTimingDeltaAuditFindingInput {
                code: f.code.clone(),
                severity: I18nSubtitleTimingDeltaAuditSeverityView::from(f.severity),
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
            default_locale,
            protected_scene_ids: snapshot.protected_scene_ids.clone(),
            locked_locales: snapshot.locked_locales.clone(),
            base_revision: snapshot.base_revision,
            target_revision: snapshot.target_revision,
            base_snapshot_blake3_hex: snapshot.base_snapshot_blake3_hex.clone(),
            target_snapshot_blake3_hex: snapshot.target_snapshot_blake3_hex.clone(),
            prev_audit_hash: snapshot.prev_audit_hash.clone(),
            author: snapshot.author.clone(),
            reason: snapshot.reason.clone(),
            default_locale_changed: snapshot.default_locale_delta.is_some(),
            next_default_locale: snapshot
                .default_locale_delta
                .as_ref()
                .map(|d| d.after.clone()),
            entries,
            approval_notes: snapshot
                .approval_notes
                .iter()
                .map(|(k, v)| format!("{k}: {v}"))
                .collect(),
            verdict: I18nSubtitleTimingDeltaPreflightVerdictView::from(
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
pub struct I18nSubtitleTimingDeltaPatchQuarantineInput {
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
pub struct I18nSubtitleTimingDeltaPatchRecoveryInput {
    /// 清理的临时文件列表。
    pub removed_temp_files: Vec<String>,
    /// 清理的备份文件列表。
    pub cleaned_backups: Vec<String>,
    /// 隔离的损坏文件记录。
    pub quarantined_files: Vec<I18nSubtitleTimingDeltaPatchQuarantineInput>,
    /// 裁剪的历史隔离文件。
    pub pruned_quarantine_files: Vec<String>,
    /// 恢复来源。
    pub restored_from: Option<I18nSubtitleTimingDeltaPatchRecoverySourceView>,
    /// 恢复后的活动序号。
    pub active_sequence: Option<u64>,
}

#[cfg(feature = "debug-overlay")]
impl From<&PersistRecoveryReport> for I18nSubtitleTimingDeltaPatchRecoveryInput {
    fn from(report: &PersistRecoveryReport) -> Self {
        Self {
            removed_temp_files: report.removed_temp_files.clone(),
            cleaned_backups: report.cleaned_backups.clone(),
            quarantined_files: report
                .quarantined_files
                .iter()
                .map(|item| I18nSubtitleTimingDeltaPatchQuarantineInput {
                    original_path: item.original_path.clone(),
                    quarantined_path: item.quarantined_path.clone(),
                    reason: item.reason.clone(),
                })
                .collect(),
            pruned_quarantine_files: report.pruned_quarantine_files.clone(),
            restored_from: report
                .restored_from
                .map(I18nSubtitleTimingDeltaPatchRecoverySourceView::from),
            active_sequence: report.active_sequence,
        }
    }
}

/// 面板顶层构建输入。
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nSubtitleTimingDeltaPatchPanelInput {
    /// 当前活动补丁序号（若存在）。
    pub active_sequence: Option<u64>,
    /// 补丁快照集合（可无序，内部按确定性排序归一化）。
    pub snapshots: Vec<I18nSubtitleTimingDeltaPatchSnapshotInput>,
    /// 可选崩溃恢复报告。
    pub recovery: Option<I18nSubtitleTimingDeltaPatchRecoveryInput>,
    /// 隔离目录中的文件名清单。
    pub quarantine_files: Vec<String>,
}

// ============================================================================
// 过滤条件、分页元数据与展示行模型
// ============================================================================

/// 面板多维过滤、排序与分页参数。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nSubtitleTimingDeltaPatchFilter {
    /// 按工作区 ID 精确过滤。
    pub workspace_id: Option<String>,
    /// 按基线默认语种精确过滤。
    pub default_locale: Option<String>,
    /// 按场景 ID 精确过滤（仅保留包含该场景条目的快照与条目）。
    pub scene_id: Option<String>,
    /// 按语种标签精确过滤（仅保留包含该语种条目的快照与条目）。
    pub locale_tag: Option<String>,
    /// 按预检裁决过滤。
    pub verdict: Option<I18nSubtitleTimingDeltaPreflightVerdictView>,
    /// 按最低严重度过滤。
    pub min_severity: Option<I18nSubtitleTimingDeltaPatchSeverity>,
    /// 仅保留包含受保护场景/锁定语种/默认语种变更的快照与条目。
    pub only_protected_mutations: bool,
    /// 仅保留发生摘要篡改或审计链异常的快照。
    pub only_tampered: bool,
    /// 仅保留存在字幕/口型时序违规的快照与条目。
    pub only_timing_violations: bool,
    /// 大小写不敏感关键字搜索（匹配 patch_id、author、reason、条目 key/scene/locale/summary）。
    pub search_query: Option<String>,
    /// 快照列表排序策略。
    pub patch_sort: I18nSubtitleTimingDeltaPatchSortOrder,
    /// 条目列表排序策略。
    pub entry_sort: I18nSubtitleTimingDeltaEntrySortOrder,
    /// 页码（0-based）。
    pub page_index: usize,
    /// 每页最大补丁数；`None` 或 `Some(0)` 表示返回全部匹配项。
    pub page_size: Option<usize>,
}

impl Default for I18nSubtitleTimingDeltaPatchFilter {
    fn default() -> Self {
        Self {
            workspace_id: None,
            default_locale: None,
            scene_id: None,
            locale_tag: None,
            verdict: None,
            min_severity: None,
            only_protected_mutations: false,
            only_tampered: false,
            only_timing_violations: false,
            search_query: None,
            patch_sort: I18nSubtitleTimingDeltaPatchSortOrder::SequenceDesc,
            entry_sort: I18nSubtitleTimingDeltaEntrySortOrder::ProtectedFirst,
            page_index: 0,
            page_size: None,
        }
    }
}

/// 分页元数据。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nSubtitleTimingDeltaPaginationMeta {
    /// 当前页码（0-based）。
    pub page_index: usize,
    /// 每页大小（`None` 或 `Some(0)` 表示不分页）。
    pub page_size: Option<usize>,
    /// 过滤后总匹配补丁数。
    pub total_matched_patches: usize,
    /// 总页数。
    pub total_pages: usize,
    /// 当前页实际返回补丁数。
    pub returned_patches: usize,
    /// 是否存在上一页。
    pub has_prev_page: bool,
    /// 是否存在下一页。
    pub has_next_page: bool,
}

/// 面板增量条目行。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nSubtitleTimingDeltaEntryRow {
    /// 变更领域。
    pub domain: I18nSubtitleTimingDeltaEntryDomainView,
    /// 变更键。
    pub key: String,
    /// 操作类型。
    pub op: I18nSubtitleTimingDeltaOpKindView,
    /// 关联场景 ID。
    pub scene_id: Option<String>,
    /// 关联语种标签。
    pub locale_tag: Option<String>,
    /// 是否命中受保护场景。
    pub protected_scene_affected: bool,
    /// 是否命中锁定语种。
    pub locked_locale_affected: bool,
    /// 是否影响默认语种。
    pub default_locale_affected: bool,
    /// 是否存在时序约束违规。
    pub timing_violation: bool,
    /// 最大阅读速率（`bps`）。
    pub max_reading_speed_cps_bps: u32,
    /// 变更前字幕条目数。
    pub previous_subtitle_cue_count: u32,
    /// 变更后字幕条目数。
    pub next_subtitle_cue_count: u32,
    /// 变更前口型条目数。
    pub previous_lip_sync_cue_count: u32,
    /// 变更后口型条目数。
    pub next_lip_sync_cue_count: u32,
    /// 条目严重度。
    pub severity: I18nSubtitleTimingDeltaPatchSeverity,
    /// 简明摘要。
    pub summary: String,
}

impl I18nSubtitleTimingDeltaEntryRow {
    /// 是否触及任意受保护/锁定/默认语种范围。
    #[must_use]
    pub const fn is_protected_or_locked(&self) -> bool {
        self.protected_scene_affected || self.locked_locale_affected || self.default_locale_affected
    }
}

/// 面板审计发现行。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nSubtitleTimingDeltaAuditFindingRow {
    /// 诊断编码。
    pub code: String,
    /// 审计严重度。
    pub audit_severity: I18nSubtitleTimingDeltaAuditSeverityView,
    /// 面板映射严重度。
    pub panel_severity: I18nSubtitleTimingDeltaPatchSeverity,
    /// 目标标识。
    pub target: String,
    /// 说明文本。
    pub message: String,
}

/// 单个补丁快照展示行。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nSubtitleTimingDeltaPatchSnapshotRow {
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
    pub default_locale: String,
    /// 受保护场景清单（确定性有序）。
    pub protected_scene_ids: BTreeSet<String>,
    /// 锁定语种清单（确定性有序）。
    pub locked_locales: BTreeSet<String>,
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
    /// 是否变更了 `default_locale`。
    pub default_locale_changed: bool,
    /// 新 `default_locale`（若有）。
    pub next_default_locale: Option<String>,
    /// 预检裁决。
    pub verdict: I18nSubtitleTimingDeltaPreflightVerdictView,
    /// 快照综合严重度。
    pub severity: I18nSubtitleTimingDeltaPatchSeverity,
    /// 内容/载荷摘要是否通过校验。
    pub content_digest_valid: bool,
    /// 审计链/补丁哈希是否通过校验。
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
    /// 受保护/锁定条目数。
    pub protected_entry_count: u32,
    /// 存在时序约束违规的条目数。
    pub timing_violation_count: u32,
    /// 快照内最大字幕阅读速率（`bps`）。
    pub max_reading_speed_cps_bps: u32,
    /// 受保护/锁定变更占比（`bps`，`10_000 = 100.00%`）。
    pub protected_entry_ratio_bps: u32,
    /// 排序后的变更条目行。
    pub entries: Vec<I18nSubtitleTimingDeltaEntryRow>,
    /// 排序后的审计发现行。
    pub findings: Vec<I18nSubtitleTimingDeltaAuditFindingRow>,
}

/// 面板诊断告警行。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nSubtitleTimingDeltaPatchAlert {
    /// 告警类别。
    pub kind: I18nSubtitleTimingDeltaPatchAlertKind,
    /// 告警严重度。
    pub severity: I18nSubtitleTimingDeltaPatchSeverity,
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
pub struct I18nSubtitleTimingDeltaPatchQuarantineRow {
    /// 隔离文件名或路径。
    pub path: String,
    /// 隔离原因。
    pub reason: String,
}

/// 面板统计摘要（所有比率与速率均为整数 `bps`）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nSubtitleTimingDeltaPatchSummary {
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
    /// 默认语种变更条目数。
    pub default_locale_mutations: u32,
    /// 受保护场景相关变更条目数。
    pub protected_scene_mutations: u32,
    /// 锁定语种相关变更条目数。
    pub locked_locale_mutations: u32,
    /// 字幕/口型时序违规条目数。
    pub timing_violation_entries: u32,
    /// 全局峰值字幕阅读速率（`bps`）。
    pub peak_reading_speed_cps_bps: u32,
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
    /// 受保护/锁定目标变更占比（`bps`）。
    pub protected_mutation_ratio_bps: u32,
    /// 综合健康分（`bps`，`0..=10_000`）。
    pub health_score_bps: u32,
    /// 综合健康状态。
    pub health_status: I18nSubtitleTimingDeltaPatchHealthStatus,
}

// ============================================================================
// 沙盒试演与回滚对比结果
// ============================================================================

/// 零副作用沙盒试演应用与回滚一致性结果。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nSubtitleTimingDeltaSimulationOutcome {
    /// 工作区 ID。
    pub workspace_id: String,
    /// 补丁 ID。
    pub patch_id: String,
    /// 基线版本。
    pub base_revision: u64,
    /// 目标版本。
    pub target_revision: u64,
    /// 试演应用是否成功。
    pub simulated_applied: bool,
    /// 是否命中幂等重放（Idempotent Replay）。
    pub was_idempotent_replay: bool,
    /// 回滚是否执行成功。
    pub rollback_succeeded: bool,
    /// 回滚后快照与原始基线是否按字节/BLAKE3 完全一致。
    pub rollback_roundtrip_exact: bool,
    /// 补丁双层 BLAKE3 完整性是否有效。
    pub patch_integrity_valid: bool,
    /// 回滚计划自校验摘要是否有效。
    pub rollback_digest_valid: bool,
    /// 是否因受保护场景/锁定语种/审批口令门禁被拦截。
    pub protected_gate_blocked: bool,
    /// 触及的受保护场景集合。
    pub touches_protected_scenes: BTreeSet<String>,
    /// 触及的锁定语种集合。
    pub touches_locked_locales: BTreeSet<String>,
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
    pub verdict: I18nSubtitleTimingDeltaPreflightVerdictView,
    /// 预检问题数。
    pub issue_count: u32,
    /// 诊断发现列表。
    pub findings: Vec<I18nSubtitleTimingDeltaAuditFindingRow>,
    /// 综合严重度。
    pub severity: I18nSubtitleTimingDeltaPatchSeverity,
    /// 失败错误文本（若有）。
    pub error_message: Option<String>,
}

/// 在只读沙盒中试演应用补丁并立即生成与验证回滚计划（对 `current` 零副作用）。
#[must_use]
pub fn simulate_i18n_subtitle_timing_delta_apply_and_rollback(
    current: &I18nSubtitleTimingSnapshot,
    patch: &I18nSubtitleTimingDeltaPatch,
    options: &I18nSubtitleTimingApplyOptions,
) -> I18nSubtitleTimingDeltaSimulationOutcome {
    let patch_integrity_valid = patch.validate_integrity().is_ok();
    let preflight = preflight_i18n_subtitle_timing_delta_with_options(current, patch, options);

    let protected_gate_blocked = preflight.issues.iter().any(|issue| {
        matches!(
            issue.code,
            I18nSubtitleTimingIssueCode::ProtectedSceneMutationBlocked
                | I18nSubtitleTimingIssueCode::LockedLocaleMutationBlocked
                | I18nSubtitleTimingIssueCode::InvalidApprovalToken
        )
    });

    let findings: Vec<I18nSubtitleTimingDeltaAuditFindingRow> = preflight
        .issues
        .iter()
        .map(|issue| I18nSubtitleTimingDeltaAuditFindingRow {
            code: issue.code.as_str().to_owned(),
            audit_severity: I18nSubtitleTimingDeltaAuditSeverityView::Blocked,
            panel_severity: I18nSubtitleTimingDeltaPatchSeverity::Critical,
            target: issue.subject.clone(),
            message: issue.message.clone(),
        })
        .collect();

    let issue_count = u32::try_from(findings.len()).unwrap_or(u32::MAX);
    let verdict = match preflight.status {
        I18nSubtitleTimingPreflightStatus::Blocked => {
            I18nSubtitleTimingDeltaPreflightVerdictView::Blocked
        }
        I18nSubtitleTimingPreflightStatus::Ready
        | I18nSubtitleTimingPreflightStatus::IdempotentReplay => {
            if !preflight.touches_protected_scenes.is_empty()
                || !preflight.touches_locked_locales.is_empty()
                || patch.payload.default_locale_change.is_some()
            {
                I18nSubtitleTimingDeltaPreflightVerdictView::Warning
            } else {
                I18nSubtitleTimingDeltaPreflightVerdictView::Approved
            }
        }
    };

    let base_digest_hex = encode_hex32(&current.snapshot_digest_blake3);
    let patch_digest_hex = encode_hex32(&patch.patch_digest_blake3);

    match apply_i18n_subtitle_timing_delta_cloned_with_options(current, patch, options) {
        Ok((next_snapshot, outcome)) => {
            let simulated_target_digest_hex =
                Some(encode_hex32(&next_snapshot.snapshot_digest_blake3));

            if outcome.status == I18nSubtitleTimingApplyStatus::IdempotentReplay {
                let exact = next_snapshot.snapshot_digest_blake3 == current.snapshot_digest_blake3
                    && next_snapshot == *current;
                let severity = if exact && patch_integrity_valid {
                    classify_subtitle_timing_delta_verdict_severity(verdict)
                } else {
                    I18nSubtitleTimingDeltaPatchSeverity::Critical
                };
                return I18nSubtitleTimingDeltaSimulationOutcome {
                    workspace_id: patch.workspace_id.clone(),
                    patch_id: patch.patch_id.clone(),
                    base_revision: patch.base_revision,
                    target_revision: patch.target_revision,
                    simulated_applied: true,
                    was_idempotent_replay: true,
                    rollback_succeeded: true,
                    rollback_roundtrip_exact: exact,
                    patch_integrity_valid,
                    rollback_digest_valid: true,
                    protected_gate_blocked,
                    touches_protected_scenes: preflight.touches_protected_scenes,
                    touches_locked_locales: preflight.touches_locked_locales,
                    base_digest_hex: base_digest_hex.clone(),
                    simulated_target_digest_hex,
                    rollback_restored_digest_hex: Some(base_digest_hex),
                    patch_digest_hex,
                    rollback_digest_hex: None,
                    verdict,
                    issue_count,
                    findings,
                    severity,
                    error_message: None,
                };
            }

            match build_i18n_subtitle_timing_rollback_plan(current, &next_snapshot, patch) {
                Ok(rollback_plan) => {
                    let rollback_digest_valid = rollback_plan.validate_integrity().is_ok();
                    let rollback_digest_hex =
                        Some(encode_hex32(&rollback_plan.rollback_plan_digest_blake3));
                    match apply_i18n_subtitle_timing_delta_rollback_cloned(
                        &next_snapshot,
                        &rollback_plan,
                        options,
                    ) {
                        Ok((restored, _rollback_outcome)) => {
                            let rollback_restored_digest_hex =
                                Some(encode_hex32(&restored.snapshot_digest_blake3));
                            let rollback_roundtrip_exact = restored.snapshot_digest_blake3
                                == current.snapshot_digest_blake3
                                && restored == *current;
                            let severity = if rollback_roundtrip_exact
                                && patch_integrity_valid
                                && rollback_digest_valid
                            {
                                classify_subtitle_timing_delta_verdict_severity(verdict)
                            } else {
                                I18nSubtitleTimingDeltaPatchSeverity::Critical
                            };
                            I18nSubtitleTimingDeltaSimulationOutcome {
                                workspace_id: patch.workspace_id.clone(),
                                patch_id: patch.patch_id.clone(),
                                base_revision: patch.base_revision,
                                target_revision: patch.target_revision,
                                simulated_applied: true,
                                was_idempotent_replay: false,
                                rollback_succeeded: true,
                                rollback_roundtrip_exact,
                                patch_integrity_valid,
                                rollback_digest_valid,
                                protected_gate_blocked,
                                touches_protected_scenes: preflight.touches_protected_scenes,
                                touches_locked_locales: preflight.touches_locked_locales,
                                base_digest_hex,
                                simulated_target_digest_hex,
                                rollback_restored_digest_hex,
                                patch_digest_hex,
                                rollback_digest_hex,
                                verdict,
                                issue_count,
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
                        Err(err) => I18nSubtitleTimingDeltaSimulationOutcome {
                            workspace_id: patch.workspace_id.clone(),
                            patch_id: patch.patch_id.clone(),
                            base_revision: patch.base_revision,
                            target_revision: patch.target_revision,
                            simulated_applied: true,
                            was_idempotent_replay: false,
                            rollback_succeeded: false,
                            rollback_roundtrip_exact: false,
                            patch_integrity_valid,
                            rollback_digest_valid,
                            protected_gate_blocked,
                            touches_protected_scenes: preflight.touches_protected_scenes,
                            touches_locked_locales: preflight.touches_locked_locales,
                            base_digest_hex,
                            simulated_target_digest_hex,
                            rollback_restored_digest_hex: None,
                            patch_digest_hex,
                            rollback_digest_hex,
                            verdict: I18nSubtitleTimingDeltaPreflightVerdictView::Blocked,
                            issue_count,
                            findings,
                            severity: I18nSubtitleTimingDeltaPatchSeverity::Critical,
                            error_message: Some(err.to_string()),
                        },
                    }
                }
                Err(err) => I18nSubtitleTimingDeltaSimulationOutcome {
                    workspace_id: patch.workspace_id.clone(),
                    patch_id: patch.patch_id.clone(),
                    base_revision: patch.base_revision,
                    target_revision: patch.target_revision,
                    simulated_applied: true,
                    was_idempotent_replay: false,
                    rollback_succeeded: false,
                    rollback_roundtrip_exact: false,
                    patch_integrity_valid,
                    rollback_digest_valid: false,
                    protected_gate_blocked,
                    touches_protected_scenes: preflight.touches_protected_scenes,
                    touches_locked_locales: preflight.touches_locked_locales,
                    base_digest_hex,
                    simulated_target_digest_hex,
                    rollback_restored_digest_hex: None,
                    patch_digest_hex,
                    rollback_digest_hex: None,
                    verdict: I18nSubtitleTimingDeltaPreflightVerdictView::Blocked,
                    issue_count,
                    findings,
                    severity: I18nSubtitleTimingDeltaPatchSeverity::Critical,
                    error_message: Some(err.to_string()),
                },
            }
        }
        Err(err) => I18nSubtitleTimingDeltaSimulationOutcome {
            workspace_id: patch.workspace_id.clone(),
            patch_id: patch.patch_id.clone(),
            base_revision: patch.base_revision,
            target_revision: patch.target_revision,
            simulated_applied: false,
            was_idempotent_replay: false,
            rollback_succeeded: false,
            rollback_roundtrip_exact: false,
            patch_integrity_valid,
            rollback_digest_valid: false,
            protected_gate_blocked,
            touches_protected_scenes: preflight.touches_protected_scenes,
            touches_locked_locales: preflight.touches_locked_locales,
            base_digest_hex,
            simulated_target_digest_hex: None,
            rollback_restored_digest_hex: None,
            patch_digest_hex,
            rollback_digest_hex: None,
            verdict: I18nSubtitleTimingDeltaPreflightVerdictView::Blocked,
            issue_count,
            findings,
            severity: I18nSubtitleTimingDeltaPatchSeverity::Critical,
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
pub struct I18nSubtitleTimingDeltaEntryDiffRow {
    /// 变更领域。
    pub domain: I18nSubtitleTimingDeltaEntryDomainView,
    /// 条目键。
    pub key: String,
    /// 差异类别。
    pub diff_kind: I18nSubtitleTimingDeltaDiffKindView,
    /// 旧版本操作（若有）。
    pub left_op: Option<I18nSubtitleTimingDeltaOpKindView>,
    /// 新版本操作（若有）。
    pub right_op: Option<I18nSubtitleTimingDeltaOpKindView>,
    /// 旧版本是否涉及受保护/锁定范围。
    pub left_protected: bool,
    /// 新版本是否涉及受保护/锁定范围。
    pub right_protected: bool,
    /// 旧版本是否存在时序违规。
    pub left_timing_violation: bool,
    /// 新版本是否存在时序违规。
    pub right_timing_violation: bool,
}

/// 两个补丁快照版本间的确定性差异报告。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nSubtitleTimingDeltaPatchVersionDiff {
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
    pub left_verdict: I18nSubtitleTimingDeltaPreflightVerdictView,
    /// 右侧裁决。
    pub right_verdict: I18nSubtitleTimingDeltaPreflightVerdictView,
    /// 新增条目数。
    pub added_entries: u32,
    /// 移除条目数。
    pub removed_entries: u32,
    /// 变更条目数。
    pub modified_entries: u32,
    /// 差异条目明细（按领域与键名有序）。
    pub entry_diffs: Vec<I18nSubtitleTimingDeltaEntryDiffRow>,
    /// 差异报告 BLAKE3 摘要。
    pub diff_digest_blake3_hex: String,
}

impl I18nSubtitleTimingDeltaPatchVersionDiff {
    /// 重算差异报告 BLAKE3 摘要。
    #[must_use]
    pub fn compute_diff_digest(&self) -> String {
        let mut hasher = blake3::Hasher::new();
        hasher.update(I18N_SUBTITLE_TIMING_DELTA_PATCH_DIFF_DIGEST_DOMAIN);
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
                row.left_op.map(I18nSubtitleTimingDeltaOpKindView::as_str),
            );
            hash_opt_str(
                &mut hasher,
                row.right_op.map(I18nSubtitleTimingDeltaOpKindView::as_str),
            );
            hasher.update(&[
                u8::from(row.left_protected),
                u8::from(row.right_protected),
                u8::from(row.left_timing_violation),
                u8::from(row.right_timing_violation),
            ]);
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
pub fn diff_i18n_subtitle_timing_delta_patch_snapshots(
    left: &I18nSubtitleTimingDeltaPatchSnapshotRow,
    right: &I18nSubtitleTimingDeltaPatchSnapshotRow,
) -> I18nSubtitleTimingDeltaPatchVersionDiff {
    let mut left_map: BTreeMap<
        (I18nSubtitleTimingDeltaEntryDomainView, String),
        &I18nSubtitleTimingDeltaEntryRow,
    > = BTreeMap::new();
    for entry in &left.entries {
        left_map.insert((entry.domain, entry.key.clone()), entry);
    }

    let mut right_map: BTreeMap<
        (I18nSubtitleTimingDeltaEntryDomainView, String),
        &I18nSubtitleTimingDeltaEntryRow,
    > = BTreeMap::new();
    for entry in &right.entries {
        right_map.insert((entry.domain, entry.key.clone()), entry);
    }

    let mut all_keys: BTreeSet<(I18nSubtitleTimingDeltaEntryDomainView, String)> = BTreeSet::new();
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
                entry_diffs.push(I18nSubtitleTimingDeltaEntryDiffRow {
                    domain: key.0,
                    key: key.1,
                    diff_kind: I18nSubtitleTimingDeltaDiffKindView::Added,
                    left_op: None,
                    right_op: Some(r.op),
                    left_protected: false,
                    right_protected: r.is_protected_or_locked(),
                    left_timing_violation: false,
                    right_timing_violation: r.timing_violation,
                });
            }
            (Some(l), None) => {
                removed_entries = removed_entries.saturating_add(1);
                entry_diffs.push(I18nSubtitleTimingDeltaEntryDiffRow {
                    domain: key.0,
                    key: key.1,
                    diff_kind: I18nSubtitleTimingDeltaDiffKindView::Removed,
                    left_op: Some(l.op),
                    right_op: None,
                    left_protected: l.is_protected_or_locked(),
                    right_protected: false,
                    left_timing_violation: l.timing_violation,
                    right_timing_violation: false,
                });
            }
            (Some(l), Some(r)) => {
                if l.op != r.op
                    || l.is_protected_or_locked() != r.is_protected_or_locked()
                    || l.timing_violation != r.timing_violation
                    || l.next_subtitle_cue_count != r.next_subtitle_cue_count
                    || l.next_lip_sync_cue_count != r.next_lip_sync_cue_count
                    || l.max_reading_speed_cps_bps != r.max_reading_speed_cps_bps
                    || l.summary != r.summary
                {
                    modified_entries = modified_entries.saturating_add(1);
                    entry_diffs.push(I18nSubtitleTimingDeltaEntryDiffRow {
                        domain: key.0,
                        key: key.1,
                        diff_kind: I18nSubtitleTimingDeltaDiffKindView::Modified,
                        left_op: Some(l.op),
                        right_op: Some(r.op),
                        left_protected: l.is_protected_or_locked(),
                        right_protected: r.is_protected_or_locked(),
                        left_timing_violation: l.timing_violation,
                        right_timing_violation: r.timing_violation,
                    });
                }
            }
            (None, None) => {}
        }
    }

    let mut diff = I18nSubtitleTimingDeltaPatchVersionDiff {
        schema_version: I18N_SUBTITLE_TIMING_DELTA_PATCH_PANEL_SCHEMA_VERSION,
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
pub struct I18nSubtitleTimingDeltaPatchValidationReport {
    /// 模式版本。
    pub schema_version: u32,
    /// 是否通过全部硬门禁（零阻断、零篡改、零严重告警）。
    pub passed: bool,
    /// 健康状态。
    pub health_status: I18nSubtitleTimingDeltaPatchHealthStatus,
    /// 健康分（`bps`）。
    pub health_score_bps: u32,
    /// 完整性通过率（`bps`）。
    pub integrity_pass_bps: u32,
    /// 关联的面板状态哈希。
    pub panel_state_hash: String,
    /// 全部告警。
    pub alerts: Vec<I18nSubtitleTimingDeltaPatchAlert>,
    /// 报告自身 BLAKE3 摘要。
    pub report_digest_blake3_hex: String,
}

impl I18nSubtitleTimingDeltaPatchValidationReport {
    /// 重算校验报告 BLAKE3 摘要。
    #[must_use]
    pub fn compute_report_digest(&self) -> String {
        let mut hasher = blake3::Hasher::new();
        hasher.update(I18N_SUBTITLE_TIMING_DELTA_PATCH_REPORT_DIGEST_DOMAIN);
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

/// 不可变面板状态快照（支持过滤/分页视图、BLAKE3 状态哈希与 RON/JSON 确定性导出）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nSubtitleTimingDeltaPatchPanelSnapshot {
    /// 模式版本。
    pub schema_version: u32,
    /// 上游增量补丁模式版本。
    pub upstream_delta_schema_version: u32,
    /// 当前活动序号。
    pub active_sequence: Option<u64>,
    /// 分页元数据。
    pub pagination: I18nSubtitleTimingDeltaPaginationMeta,
    /// 统计摘要。
    pub summary: I18nSubtitleTimingDeltaPatchSummary,
    /// 快照展示行列表。
    pub snapshots: Vec<I18nSubtitleTimingDeltaPatchSnapshotRow>,
    /// 诊断告警列表。
    pub alerts: Vec<I18nSubtitleTimingDeltaPatchAlert>,
    /// 隔离文件列表。
    pub quarantine_rows: Vec<I18nSubtitleTimingDeltaPatchQuarantineRow>,
    /// 恢复来源（若有）。
    pub recovery_source: Option<I18nSubtitleTimingDeltaPatchRecoverySourceView>,
    /// 面板快照 BLAKE3 状态哈希。
    pub state_hash: String,
}

impl I18nSubtitleTimingDeltaPatchPanelSnapshot {
    /// 从解耦输入构建确定性面板快照。
    #[must_use]
    pub fn from_input(input: &I18nSubtitleTimingDeltaPatchPanelInput) -> Self {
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
                alerts.push(I18nSubtitleTimingDeltaPatchAlert {
                    kind: I18nSubtitleTimingDeltaPatchAlertKind::ContentDigestTampered,
                    severity: classify_subtitle_timing_delta_alert_severity(
                        I18nSubtitleTimingDeltaPatchAlertKind::ContentDigestTampered,
                    ),
                    sequence: Some(item.sequence),
                    patch_id: Some(item.patch_id.clone()),
                    target: item.workspace_id.clone(),
                    message: format!("patch `{}` content BLAKE3 digest mismatch", item.patch_id),
                });
            }
            if !audit_hash_valid {
                alerts.push(I18nSubtitleTimingDeltaPatchAlert {
                    kind: I18nSubtitleTimingDeltaPatchAlertKind::AuditHashTampered,
                    severity: classify_subtitle_timing_delta_alert_severity(
                        I18nSubtitleTimingDeltaPatchAlertKind::AuditHashTampered,
                    ),
                    sequence: Some(item.sequence),
                    patch_id: Some(item.patch_id.clone()),
                    target: item.workspace_id.clone(),
                    message: format!("patch `{}` audit hash mismatch", item.patch_id),
                });
            }
            if !audit_chain_valid {
                alerts.push(I18nSubtitleTimingDeltaPatchAlert {
                    kind: I18nSubtitleTimingDeltaPatchAlertKind::AuditChainBroken,
                    severity: classify_subtitle_timing_delta_alert_severity(
                        I18nSubtitleTimingDeltaPatchAlertKind::AuditChainBroken,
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
                I18nSubtitleTimingDeltaPreflightVerdictView::Blocked => {
                    alerts.push(I18nSubtitleTimingDeltaPatchAlert {
                        kind: I18nSubtitleTimingDeltaPatchAlertKind::AuditBlocked,
                        severity: classify_subtitle_timing_delta_alert_severity(
                            I18nSubtitleTimingDeltaPatchAlertKind::AuditBlocked,
                        ),
                        sequence: Some(item.sequence),
                        patch_id: Some(item.patch_id.clone()),
                        target: item.workspace_id.clone(),
                        message: format!("patch `{}` blocked by preflight audit", item.patch_id),
                    });
                }
                I18nSubtitleTimingDeltaPreflightVerdictView::Warning => {
                    alerts.push(I18nSubtitleTimingDeltaPatchAlert {
                        kind: I18nSubtitleTimingDeltaPatchAlertKind::AuditWarning,
                        severity: classify_subtitle_timing_delta_alert_severity(
                            I18nSubtitleTimingDeltaPatchAlertKind::AuditWarning,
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
                I18nSubtitleTimingDeltaPreflightVerdictView::Approved => {}
            }

            let mut entry_rows = Vec::with_capacity(item.entries.len());
            let mut protected_entry_count = 0u32;
            let mut timing_violation_count = 0u32;
            let mut max_reading_speed_cps_bps = 0u32;
            let mut has_protected_mutation = false;

            for entry in &item.entries {
                let is_protected = entry.protected_scene_affected
                    || entry.locked_locale_affected
                    || entry.default_locale_affected;
                if is_protected {
                    protected_entry_count = protected_entry_count.saturating_add(1);
                    has_protected_mutation = true;
                }
                max_reading_speed_cps_bps =
                    max_reading_speed_cps_bps.max(entry.max_reading_speed_cps_bps);

                if entry.timing_violation {
                    timing_violation_count = timing_violation_count.saturating_add(1);
                    alerts.push(I18nSubtitleTimingDeltaPatchAlert {
                        kind: I18nSubtitleTimingDeltaPatchAlertKind::SubtitleTimingConstraintViolation,
                        severity: classify_subtitle_timing_delta_alert_severity(
                            I18nSubtitleTimingDeltaPatchAlertKind::SubtitleTimingConstraintViolation,
                        ),
                        sequence: Some(item.sequence),
                        patch_id: Some(item.patch_id.clone()),
                        target: entry.key.clone(),
                        message: format!(
                            "subtitle/lip-sync timing constraint violated on `{}` (max_cps_bps={})",
                            entry.key, entry.max_reading_speed_cps_bps
                        ),
                    });
                }

                if entry.domain == I18nSubtitleTimingDeltaEntryDomainView::DefaultLocale
                    || entry.default_locale_affected
                {
                    alerts.push(I18nSubtitleTimingDeltaPatchAlert {
                        kind: I18nSubtitleTimingDeltaPatchAlertKind::DefaultLocaleMutation,
                        severity: classify_subtitle_timing_delta_alert_severity(
                            I18nSubtitleTimingDeltaPatchAlertKind::DefaultLocaleMutation,
                        ),
                        sequence: Some(item.sequence),
                        patch_id: Some(item.patch_id.clone()),
                        target: entry.key.clone(),
                        message: format!("default_locale affected by `{}`", entry.key),
                    });
                }
                if entry.protected_scene_affected {
                    alerts.push(I18nSubtitleTimingDeltaPatchAlert {
                        kind: I18nSubtitleTimingDeltaPatchAlertKind::ProtectedSceneMutation,
                        severity: classify_subtitle_timing_delta_alert_severity(
                            I18nSubtitleTimingDeltaPatchAlertKind::ProtectedSceneMutation,
                        ),
                        sequence: Some(item.sequence),
                        patch_id: Some(item.patch_id.clone()),
                        target: entry.key.clone(),
                        message: format!(
                            "protected scene `{}` affected by `{}`",
                            entry.scene_id.as_deref().unwrap_or(entry.key.as_str()),
                            entry.key
                        ),
                    });
                }
                if entry.locked_locale_affected {
                    alerts.push(I18nSubtitleTimingDeltaPatchAlert {
                        kind: I18nSubtitleTimingDeltaPatchAlertKind::LockedLocaleMutation,
                        severity: classify_subtitle_timing_delta_alert_severity(
                            I18nSubtitleTimingDeltaPatchAlertKind::LockedLocaleMutation,
                        ),
                        sequence: Some(item.sequence),
                        patch_id: Some(item.patch_id.clone()),
                        target: entry.key.clone(),
                        message: format!(
                            "locked locale `{}` affected by `{}`",
                            entry.locale_tag.as_deref().unwrap_or(entry.key.as_str()),
                            entry.key
                        ),
                    });
                }

                let entry_severity = if entry.timing_violation {
                    I18nSubtitleTimingDeltaPatchSeverity::Critical
                } else if is_protected {
                    I18nSubtitleTimingDeltaPatchSeverity::Warning
                } else {
                    I18nSubtitleTimingDeltaPatchSeverity::Info
                };

                entry_rows.push(I18nSubtitleTimingDeltaEntryRow {
                    domain: entry.domain,
                    key: entry.key.clone(),
                    op: entry.op,
                    scene_id: entry.scene_id.clone(),
                    locale_tag: entry.locale_tag.clone(),
                    protected_scene_affected: entry.protected_scene_affected,
                    locked_locale_affected: entry.locked_locale_affected,
                    default_locale_affected: entry.default_locale_affected,
                    timing_violation: entry.timing_violation,
                    max_reading_speed_cps_bps: entry.max_reading_speed_cps_bps,
                    previous_subtitle_cue_count: entry.previous_subtitle_cue_count,
                    next_subtitle_cue_count: entry.next_subtitle_cue_count,
                    previous_lip_sync_cue_count: entry.previous_lip_sync_cue_count,
                    next_lip_sync_cue_count: entry.next_lip_sync_cue_count,
                    severity: entry_severity,
                    summary: entry.summary.clone(),
                });
            }

            if has_protected_mutation
                && item.approval_notes.is_empty()
                && item.verdict == I18nSubtitleTimingDeltaPreflightVerdictView::Blocked
            {
                alerts.push(I18nSubtitleTimingDeltaPatchAlert {
                    kind: I18nSubtitleTimingDeltaPatchAlertKind::ApprovalGateUnmet,
                    severity: classify_subtitle_timing_delta_alert_severity(
                        I18nSubtitleTimingDeltaPatchAlertKind::ApprovalGateUnmet,
                    ),
                    sequence: Some(item.sequence),
                    patch_id: Some(item.patch_id.clone()),
                    target: item.workspace_id.clone(),
                    message: format!(
                        "patch `{}` modifies protected scene or locked locale without approval notes",
                        item.patch_id
                    ),
                });
            }

            sort_entry_rows(
                &mut entry_rows,
                I18nSubtitleTimingDeltaEntrySortOrder::ProtectedFirst,
            );

            let mut finding_rows: Vec<I18nSubtitleTimingDeltaAuditFindingRow> = item
                .findings
                .iter()
                .map(|f| I18nSubtitleTimingDeltaAuditFindingRow {
                    code: f.code.clone(),
                    audit_severity: f.severity,
                    panel_severity: classify_subtitle_timing_delta_audit_severity(f.severity),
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

            let mut row_severity = classify_subtitle_timing_delta_verdict_severity(item.verdict);
            if !content_digest_valid
                || !audit_hash_valid
                || !audit_chain_valid
                || timing_violation_count > 0
            {
                row_severity = I18nSubtitleTimingDeltaPatchSeverity::Critical;
            } else if protected_entry_count > 0
                && row_severity < I18nSubtitleTimingDeltaPatchSeverity::Warning
            {
                row_severity = I18nSubtitleTimingDeltaPatchSeverity::Warning;
            }

            let total_entries = u32::try_from(entry_rows.len()).unwrap_or(u32::MAX);
            let protected_entry_ratio_bps = compute_ratio_bps(protected_entry_count, total_entries);

            rows.push(I18nSubtitleTimingDeltaPatchSnapshotRow {
                schema_version: item.schema_version,
                patch_id: item.patch_id.clone(),
                sequence: item.sequence,
                is_active: input.active_sequence == Some(item.sequence),
                workspace_id: item.workspace_id.clone(),
                default_locale: item.default_locale.clone(),
                protected_scene_ids: item.protected_scene_ids.clone(),
                locked_locales: item.locked_locales.clone(),
                base_revision: item.base_revision,
                target_revision: item.target_revision,
                base_snapshot_blake3_hex: item.base_snapshot_blake3_hex.clone(),
                target_snapshot_blake3_hex: item.target_snapshot_blake3_hex.clone(),
                prev_audit_hash: item.prev_audit_hash.clone(),
                author: item.author.clone(),
                reason: item.reason.clone(),
                default_locale_changed: item.default_locale_changed,
                next_default_locale: item.next_default_locale.clone(),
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
                timing_violation_count,
                max_reading_speed_cps_bps,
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
            let rec_severity = classify_subtitle_timing_delta_recovery_severity(
                recovery.quarantined_files.len(),
                recovery.restored_from,
                recovery.removed_temp_files.len(),
            );
            if rec_severity >= I18nSubtitleTimingDeltaPatchSeverity::Warning {
                alerts.push(I18nSubtitleTimingDeltaPatchAlert {
                    kind: I18nSubtitleTimingDeltaPatchAlertKind::RecoveryTriggered,
                    severity: rec_severity,
                    sequence: recovery.active_sequence,
                    patch_id: None,
                    target: "persist_store".to_owned(),
                    message: format!(
                        "store recovery actions: removed_temp={}, quarantined={}, restored_from={}",
                        recovery.removed_temp_files.len(),
                        recovery.quarantined_files.len(),
                        recovery.restored_from.map_or(
                            "none",
                            I18nSubtitleTimingDeltaPatchRecoverySourceView::as_str
                        )
                    ),
                });
            }
        }

        let quarantine_rows: Vec<I18nSubtitleTimingDeltaPatchQuarantineRow> = quarantine_map
            .into_iter()
            .map(|(path, reason)| I18nSubtitleTimingDeltaPatchQuarantineRow { path, reason })
            .collect();

        if !quarantine_rows.is_empty() {
            alerts.push(I18nSubtitleTimingDeltaPatchAlert {
                kind: I18nSubtitleTimingDeltaPatchAlertKind::QuarantinePresent,
                severity: classify_subtitle_timing_delta_alert_severity(
                    I18nSubtitleTimingDeltaPatchAlertKind::QuarantinePresent,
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

        sort_snapshot_rows(
            &mut rows,
            I18nSubtitleTimingDeltaPatchSortOrder::SequenceDesc,
        );
        sort_alerts(&mut alerts);

        let pagination = build_pagination_meta(rows.len(), rows.len(), 0, None);
        let summary = build_summary(&rows, &alerts, quarantine_rows.len());
        let mut snapshot = Self {
            schema_version: I18N_SUBTITLE_TIMING_DELTA_PATCH_PANEL_SCHEMA_VERSION,
            upstream_delta_schema_version: I18N_SUBTITLE_TIMING_DELTA_SCHEMA_VERSION,
            active_sequence: input.active_sequence,
            pagination,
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

    /// 应用多维过滤、排序与分页策略，返回新的确定性快照视图。
    #[must_use]
    pub fn apply_filter(&self, filter: &I18nSubtitleTimingDeltaPatchFilter) -> Self {
        let query_lower = filter
            .search_query
            .as_deref()
            .map(str::trim)
            .filter(|q| !q.is_empty())
            .map(str::to_ascii_lowercase);

        let mut matched_rows = Vec::new();
        for row in &self.snapshots {
            if let Some(ws) = &filter.workspace_id
                && &row.workspace_id != ws
            {
                continue;
            }
            if let Some(locale) = &filter.default_locale
                && &row.default_locale != locale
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
            if filter.only_timing_violations && row.timing_violation_count == 0 {
                continue;
            }

            let mut cloned = row.clone();
            if filter.only_protected_mutations {
                cloned.entries.retain(|e| e.is_protected_or_locked());
            }
            if filter.only_timing_violations {
                cloned.entries.retain(|e| e.timing_violation);
            }
            if let Some(scene) = &filter.scene_id {
                cloned.entries.retain(|e| {
                    e.scene_id.as_deref() == Some(scene.as_str())
                        || (e.domain == I18nSubtitleTimingDeltaEntryDomainView::ProtectedScene
                            && &e.key == scene)
                });
                if cloned.entries.is_empty() {
                    continue;
                }
            }
            if let Some(locale) = &filter.locale_tag {
                cloned.entries.retain(|e| {
                    e.locale_tag.as_deref() == Some(locale.as_str())
                        || (e.domain == I18nSubtitleTimingDeltaEntryDomainView::LockedLocale
                            && &e.key == locale)
                });
                if cloned.entries.is_empty() {
                    continue;
                }
            }
            if let Some(q) = &query_lower {
                let row_match = cloned.patch_id.to_ascii_lowercase().contains(q)
                    || cloned.author.to_ascii_lowercase().contains(q)
                    || cloned.reason.to_ascii_lowercase().contains(q)
                    || cloned.workspace_id.to_ascii_lowercase().contains(q)
                    || cloned.default_locale.to_ascii_lowercase().contains(q);
                if !row_match {
                    cloned.entries.retain(|e| {
                        e.key.to_ascii_lowercase().contains(q)
                            || e.summary.to_ascii_lowercase().contains(q)
                            || e.scene_id
                                .as_deref()
                                .is_some_and(|s| s.to_ascii_lowercase().contains(q))
                            || e.locale_tag
                                .as_deref()
                                .is_some_and(|l| l.to_ascii_lowercase().contains(q))
                    });
                    if cloned.entries.is_empty() {
                        continue;
                    }
                }
            }
            sort_entry_rows(&mut cloned.entries, filter.entry_sort);
            matched_rows.push(cloned);
        }

        sort_snapshot_rows(&mut matched_rows, filter.patch_sort);

        let total_matched = matched_rows.len();
        let page_rows = match filter.page_size {
            Some(sz) if sz > 0 => {
                let start = filter.page_index.saturating_mul(sz);
                if start >= matched_rows.len() {
                    Vec::new()
                } else {
                    let end = start.saturating_add(sz).min(matched_rows.len());
                    matched_rows[start..end].to_vec()
                }
            }
            _ => matched_rows,
        };
        let pagination = build_pagination_meta(
            total_matched,
            page_rows.len(),
            filter.page_index,
            filter.page_size,
        );

        let kept_sequences: BTreeSet<u64> = page_rows.iter().map(|r| r.sequence).collect();
        let mut filtered_alerts: Vec<I18nSubtitleTimingDeltaPatchAlert> = self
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

        let summary = build_summary(&page_rows, &filtered_alerts, self.quarantine_rows.len());
        let mut snapshot = Self {
            schema_version: self.schema_version,
            upstream_delta_schema_version: self.upstream_delta_schema_version,
            active_sequence: self.active_sequence,
            pagination,
            summary,
            snapshots: page_rows,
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
        hasher.update(I18N_SUBTITLE_TIMING_DELTA_PATCH_PANEL_DIGEST_DOMAIN);
        hasher.update(&self.schema_version.to_le_bytes());
        hasher.update(&self.upstream_delta_schema_version.to_le_bytes());
        hash_opt_u64(&mut hasher, self.active_sequence);
        hasher.update(&(self.pagination.page_index as u64).to_le_bytes());
        hash_opt_u64(&mut hasher, self.pagination.page_size.map(|v| v as u64));
        hasher.update(&(self.pagination.total_matched_patches as u64).to_le_bytes());
        hash_str(&mut hasher, self.summary.health_status.as_str());
        hasher.update(&self.summary.health_score_bps.to_le_bytes());
        hasher.update(&self.summary.integrity_pass_bps.to_le_bytes());
        hasher.update(&self.summary.total_snapshots.to_le_bytes());
        hasher.update(&self.summary.total_entries.to_le_bytes());
        for row in &self.snapshots {
            hasher.update(&row.sequence.to_le_bytes());
            hash_str(&mut hasher, &row.patch_id);
            hash_str(&mut hasher, &row.workspace_id);
            hash_str(&mut hasher, &row.default_locale);
            hash_str(&mut hasher, row.verdict.as_str());
            hash_str(&mut hasher, row.severity.as_str());
            hasher.update(&[
                u8::from(row.content_digest_valid),
                u8::from(row.audit_hash_valid),
                u8::from(row.audit_chain_valid),
            ]);
            hash_str(&mut hasher, &row.content_blake3_hex);
            hash_str(&mut hasher, &row.audit_hash);
            for scene in &row.protected_scene_ids {
                hash_str(&mut hasher, scene);
            }
            for locale in &row.locked_locales {
                hash_str(&mut hasher, locale);
            }
            for entry in &row.entries {
                hash_str(&mut hasher, entry.domain.as_str());
                hash_str(&mut hasher, &entry.key);
                hash_str(&mut hasher, entry.op.as_str());
                hasher.update(&[
                    u8::from(entry.protected_scene_affected),
                    u8::from(entry.locked_locale_affected),
                    u8::from(entry.default_locale_affected),
                    u8::from(entry.timing_violation),
                ]);
                hasher.update(&entry.max_reading_speed_cps_bps.to_le_bytes());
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
    pub fn export_validation_report(&self) -> I18nSubtitleTimingDeltaPatchValidationReport {
        let passed = self.summary.blocked_snapshots == 0
            && self.summary.tampered_snapshots == 0
            && self.summary.audit_chain_breaks == 0
            && self.summary.timing_violation_entries == 0
            && self.summary.critical_alerts == 0;
        let mut report = I18nSubtitleTimingDeltaPatchValidationReport {
            schema_version: I18N_SUBTITLE_TIMING_DELTA_PATCH_PANEL_SCHEMA_VERSION,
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
            "i18n_subtitle_timing_delta_patch_panel v{} status={} health_bps={} integrity_bps={}",
            self.schema_version,
            self.summary.health_status.as_str(),
            self.summary.health_score_bps,
            self.summary.integrity_pass_bps
        );
        let _ = writeln!(
            buf,
            "snapshots={} (page {}/{}, matched={}) approved={} warning={} blocked={} tampered={} chain_breaks={}",
            self.summary.total_snapshots,
            self.pagination.page_index,
            self.pagination.total_pages,
            self.pagination.total_matched_patches,
            self.summary.approved_snapshots,
            self.summary.warning_snapshots,
            self.summary.blocked_snapshots,
            self.summary.tampered_snapshots,
            self.summary.audit_chain_breaks
        );
        let _ = writeln!(
            buf,
            "entries={} default_locale_mut={} protected_scene_mut={} locked_locale_mut={} timing_violations={} peak_cps_bps={}",
            self.summary.total_entries,
            self.summary.default_locale_mutations,
            self.summary.protected_scene_mutations,
            self.summary.locked_locale_mutations,
            self.summary.timing_violation_entries,
            self.summary.peak_reading_speed_cps_bps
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

/// 面板有状态控制器（持有未过滤快照、当前过滤条件与派生过滤/分页视图）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nSubtitleTimingDeltaPatchPanel {
    unfiltered: I18nSubtitleTimingDeltaPatchPanelSnapshot,
    filter: I18nSubtitleTimingDeltaPatchFilter,
    filtered: I18nSubtitleTimingDeltaPatchPanelSnapshot,
}

impl I18nSubtitleTimingDeltaPatchPanel {
    /// 从解耦面板输入创建控制器。
    #[must_use]
    pub fn from_input(input: &I18nSubtitleTimingDeltaPatchPanelInput) -> Self {
        let unfiltered = I18nSubtitleTimingDeltaPatchPanelSnapshot::from_input(input);
        let filter = I18nSubtitleTimingDeltaPatchFilter::default();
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
        patch: &I18nSubtitleTimingDeltaPatch,
        base_snapshot: Option<&I18nSubtitleTimingSnapshot>,
        sequence: u64,
        author: impl Into<String>,
        reason: impl Into<String>,
        options: &I18nSubtitleTimingApplyOptions,
    ) -> Self {
        let snapshot_input = I18nSubtitleTimingDeltaPatchSnapshotInput::from_assets_patch(
            patch,
            base_snapshot,
            sequence,
            author,
            reason,
            options,
        );
        let panel_input = I18nSubtitleTimingDeltaPatchPanelInput {
            active_sequence: Some(sequence),
            snapshots: vec![snapshot_input],
            recovery: None,
            quarantine_files: Vec::new(),
        };
        Self::from_input(&panel_input)
    }

    /// 在 `debug-overlay` 特性下只读桥接 `unbound_engine_persist::i18n_subtitle_timing_delta_patch_store`。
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

        let mut snapshots_by_seq: BTreeMap<u64, I18nSubtitleTimingDeltaPatchSnapshotInput> =
            BTreeMap::new();
        for summary in &history_summaries {
            if let Some(hist_snapshot) = store
                .load_history_sequence(summary.sequence)
                .map_err(|err| InspectorError::Asset(err.to_string()))?
            {
                snapshots_by_seq.insert(
                    hist_snapshot.sequence,
                    I18nSubtitleTimingDeltaPatchSnapshotInput::from(&hist_snapshot),
                );
            }
        }

        let active_sequence = active.as_ref().map(|snap| snap.sequence);
        if let Some(active_snap) = &active {
            snapshots_by_seq
                .entry(active_snap.sequence)
                .or_insert_with(|| I18nSubtitleTimingDeltaPatchSnapshotInput::from(active_snap));
        }

        let input = I18nSubtitleTimingDeltaPatchPanelInput {
            active_sequence,
            snapshots: snapshots_by_seq.into_values().collect(),
            recovery: recovery.map(I18nSubtitleTimingDeltaPatchRecoveryInput::from),
            quarantine_files,
        };
        Ok(Self::from_input(&input))
    }

    /// 零副作用沙盒试演应用与回滚对比。
    #[must_use]
    pub fn simulate_apply_and_rollback(
        &self,
        current: &I18nSubtitleTimingSnapshot,
        patch: &I18nSubtitleTimingDeltaPatch,
        options: &I18nSubtitleTimingApplyOptions,
    ) -> I18nSubtitleTimingDeltaSimulationOutcome {
        let _ = self.unfiltered.schema_version;
        simulate_i18n_subtitle_timing_delta_apply_and_rollback(current, patch, options)
    }

    /// 更新过滤条件并重算当前派生视图。
    pub fn set_filter(&mut self, filter: I18nSubtitleTimingDeltaPatchFilter) {
        self.filter = filter;
        self.filtered = self.unfiltered.apply_filter(&self.filter);
    }

    /// 重置过滤条件为默认值。
    pub fn reset_filter(&mut self) {
        self.set_filter(I18nSubtitleTimingDeltaPatchFilter::default());
    }

    /// 获取当前过滤条件。
    #[must_use]
    pub fn filter(&self) -> &I18nSubtitleTimingDeltaPatchFilter {
        &self.filter
    }

    /// 获取未过滤的完整快照。
    #[must_use]
    pub fn unfiltered_snapshot(&self) -> &I18nSubtitleTimingDeltaPatchPanelSnapshot {
        &self.unfiltered
    }

    /// 获取当前过滤/分页后的快照视图。
    #[must_use]
    pub fn snapshot(&self) -> &I18nSubtitleTimingDeltaPatchPanelSnapshot {
        &self.filtered
    }

    /// 按序号对比未过滤历史中的两个补丁快照。
    #[must_use]
    pub fn compare_sequences(
        &self,
        left_sequence: u64,
        right_sequence: u64,
    ) -> Option<I18nSubtitleTimingDeltaPatchVersionDiff> {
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
        Some(diff_i18n_subtitle_timing_delta_patch_snapshots(left, right))
    }

    /// 导出当前过滤视图的校验报告。
    #[must_use]
    pub fn export_validation_report(&self) -> I18nSubtitleTimingDeltaPatchValidationReport {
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

fn inspect_assets_track_timing(track: &SubtitleTrackTimingSpec) -> (bool, u32) {
    let mut violation = track.track_duration_ms == 0 || track.max_lines == 0;
    let mut max_cps_bps = 0u32;
    let mut prev_end_ms: Option<u32> = None;

    for cue_entry in &track.subtitle_cues {
        let start = cue_entry.cue.start_ms;
        let end = cue_entry.cue.end_ms;
        if end <= start || end > track.track_duration_ms {
            violation = true;
        }
        if cue_entry.line_count == 0 || cue_entry.line_count > track.max_lines {
            violation = true;
        }
        if let Some(prev_end) = prev_end_ms
            && start < prev_end.saturating_add(track.min_gap_ms)
        {
            violation = true;
        }
        prev_end_ms = Some(end);

        if let Some(cps_bps) = cue_entry.reading_speed_cps_bps() {
            max_cps_bps = max_cps_bps.max(cps_bps);
            if cps_bps > track.max_cps_bps {
                violation = true;
            }
        } else {
            violation = true;
        }
    }

    for lip in &track.lip_sync_cues {
        if lip.duration_ms == 0
            || lip.at_ms.saturating_add(lip.duration_ms) > track.track_duration_ms
            || lip.weight_permille > MAX_LIP_SYNC_WEIGHT_PERMILLE
        {
            violation = true;
        }
    }

    (violation, max_cps_bps)
}

#[cfg(feature = "debug-overlay")]
fn inspect_persist_track_timing(track: &PersistTrackTimingSpec) -> (bool, u32) {
    let mut violation = track.track_duration_ms == 0 || track.max_lines == 0;
    let mut max_cps_bps = 0u32;
    let mut prev_end_ms: Option<u32> = None;

    for cue in &track.subtitle_cues {
        if cue.end_ms <= cue.start_ms || cue.end_ms > track.track_duration_ms {
            violation = true;
        }
        if cue.line_count == 0 || cue.line_count > track.max_lines {
            violation = true;
        }
        if let Some(prev_end) = prev_end_ms
            && cue.start_ms < prev_end.saturating_add(track.min_gap_ms)
        {
            violation = true;
        }
        prev_end_ms = Some(cue.end_ms);

        if let Some(cps_bps) = cue.reading_speed_cps_bps() {
            max_cps_bps = max_cps_bps.max(cps_bps);
            if cps_bps > track.max_cps_bps {
                violation = true;
            }
        } else {
            violation = true;
        }
    }

    for lip in &track.lip_sync_cues {
        if lip.duration_ms == 0
            || lip.at_ms.saturating_add(lip.duration_ms) > track.track_duration_ms
            || lip.weight_permille > PERSIST_MAX_LIP_SYNC_WEIGHT_PERMILLE
        {
            violation = true;
        }
    }

    (violation, max_cps_bps)
}

fn invert_hex_prefix(hex: &str) -> String {
    if let Some(rest) = hex.strip_prefix("ff") {
        format!("00{rest}")
    } else if hex.len() >= 2 {
        format!("ff{}", &hex[2..])
    } else {
        "ff".to_owned()
    }
}

fn build_pagination_meta(
    total_matched_patches: usize,
    returned_patches: usize,
    page_index: usize,
    page_size: Option<usize>,
) -> I18nSubtitleTimingDeltaPaginationMeta {
    match page_size {
        Some(sz) if sz > 0 => {
            let total_pages = if total_matched_patches == 0 {
                1
            } else {
                total_matched_patches.div_ceil(sz)
            };
            I18nSubtitleTimingDeltaPaginationMeta {
                page_index,
                page_size: Some(sz),
                total_matched_patches,
                total_pages,
                returned_patches,
                has_prev_page: page_index > 0 && total_matched_patches > 0,
                has_next_page: page_index.saturating_add(1) < total_pages,
            }
        }
        _ => I18nSubtitleTimingDeltaPaginationMeta {
            page_index: 0,
            page_size,
            total_matched_patches,
            total_pages: 1,
            returned_patches,
            has_prev_page: false,
            has_next_page: false,
        },
    }
}

fn compute_ratio_bps(numerator: u32, denominator: u32) -> u32 {
    if denominator == 0 {
        return I18N_SUBTITLE_TIMING_DELTA_PATCH_PANEL_BPS_SCALE;
    }
    let scaled = u64::from(numerator)
        .saturating_mul(u64::from(I18N_SUBTITLE_TIMING_DELTA_PATCH_PANEL_BPS_SCALE));
    let ratio = scaled / u64::from(denominator);
    u32::try_from(ratio.min(u64::from(I18N_SUBTITLE_TIMING_DELTA_PATCH_PANEL_BPS_SCALE)))
        .unwrap_or(I18N_SUBTITLE_TIMING_DELTA_PATCH_PANEL_BPS_SCALE)
}

fn build_summary(
    rows: &[I18nSubtitleTimingDeltaPatchSnapshotRow],
    alerts: &[I18nSubtitleTimingDeltaPatchAlert],
    quarantine_count: usize,
) -> I18nSubtitleTimingDeltaPatchSummary {
    let total_snapshots = u32::try_from(rows.len()).unwrap_or(u32::MAX);
    let mut approved_snapshots = 0u32;
    let mut warning_snapshots = 0u32;
    let mut blocked_snapshots = 0u32;
    let mut tampered_snapshots = 0u32;
    let mut audit_chain_breaks = 0u32;
    let mut total_entries = 0u32;
    let mut default_locale_mutations = 0u32;
    let mut protected_scene_mutations = 0u32;
    let mut locked_locale_mutations = 0u32;
    let mut timing_violation_entries = 0u32;
    let mut peak_reading_speed_cps_bps = 0u32;
    let mut protected_entry_total = 0u32;

    for row in rows {
        match row.verdict {
            I18nSubtitleTimingDeltaPreflightVerdictView::Approved => {
                approved_snapshots = approved_snapshots.saturating_add(1);
            }
            I18nSubtitleTimingDeltaPreflightVerdictView::Warning => {
                warning_snapshots = warning_snapshots.saturating_add(1);
            }
            I18nSubtitleTimingDeltaPreflightVerdictView::Blocked => {
                blocked_snapshots = blocked_snapshots.saturating_add(1);
            }
        }
        if !row.content_digest_valid || !row.audit_hash_valid {
            tampered_snapshots = tampered_snapshots.saturating_add(1);
        }
        if !row.audit_chain_valid {
            audit_chain_breaks = audit_chain_breaks.saturating_add(1);
        }
        peak_reading_speed_cps_bps = peak_reading_speed_cps_bps.max(row.max_reading_speed_cps_bps);
        for entry in &row.entries {
            total_entries = total_entries.saturating_add(1);
            if entry.is_protected_or_locked() {
                protected_entry_total = protected_entry_total.saturating_add(1);
            }
            if entry.default_locale_affected
                || entry.domain == I18nSubtitleTimingDeltaEntryDomainView::DefaultLocale
            {
                default_locale_mutations = default_locale_mutations.saturating_add(1);
            }
            if entry.protected_scene_affected {
                protected_scene_mutations = protected_scene_mutations.saturating_add(1);
            }
            if entry.locked_locale_affected {
                locked_locale_mutations = locked_locale_mutations.saturating_add(1);
            }
            if entry.timing_violation {
                timing_violation_entries = timing_violation_entries.saturating_add(1);
            }
        }
    }

    let mut critical_alerts = 0u32;
    let mut warning_alerts = 0u32;
    let mut info_alerts = 0u32;
    for alert in alerts {
        match alert.severity {
            I18nSubtitleTimingDeltaPatchSeverity::Critical => {
                critical_alerts = critical_alerts.saturating_add(1);
            }
            I18nSubtitleTimingDeltaPatchSeverity::Warning => {
                warning_alerts = warning_alerts.saturating_add(1);
            }
            I18nSubtitleTimingDeltaPatchSeverity::Info => {
                info_alerts = info_alerts.saturating_add(1);
            }
        }
    }

    let quarantine_u32 = u32::try_from(quarantine_count).unwrap_or(u32::MAX);
    let integrity_passed = total_snapshots
        .saturating_sub(tampered_snapshots)
        .saturating_sub(audit_chain_breaks);

    let approved_ratio_bps = compute_ratio_bps(approved_snapshots, total_snapshots);
    let integrity_pass_bps = compute_ratio_bps(integrity_passed, total_snapshots);
    let protected_mutation_ratio_bps = if total_entries == 0 {
        0
    } else {
        compute_ratio_bps(protected_entry_total, total_entries)
    };

    let penalty = critical_alerts
        .saturating_mul(2_500)
        .saturating_add(warning_alerts.saturating_mul(600))
        .saturating_add(quarantine_u32.saturating_mul(1_000));
    let health_score_bps = I18N_SUBTITLE_TIMING_DELTA_PATCH_PANEL_BPS_SCALE.saturating_sub(penalty);

    let health_status = if blocked_snapshots > 0
        || tampered_snapshots > 0
        || audit_chain_breaks > 0
        || timing_violation_entries > 0
        || critical_alerts > 0
    {
        I18nSubtitleTimingDeltaPatchHealthStatus::Blocked
    } else if quarantine_u32 > 0 || warning_alerts >= 3 {
        I18nSubtitleTimingDeltaPatchHealthStatus::Degraded
    } else if warning_snapshots > 0 || warning_alerts > 0 {
        I18nSubtitleTimingDeltaPatchHealthStatus::Warning
    } else {
        I18nSubtitleTimingDeltaPatchHealthStatus::Healthy
    };

    I18nSubtitleTimingDeltaPatchSummary {
        total_snapshots,
        approved_snapshots,
        warning_snapshots,
        blocked_snapshots,
        tampered_snapshots,
        audit_chain_breaks,
        total_entries,
        default_locale_mutations,
        protected_scene_mutations,
        locked_locale_mutations,
        timing_violation_entries,
        peak_reading_speed_cps_bps,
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
    entries: &mut [I18nSubtitleTimingDeltaEntryRow],
    order: I18nSubtitleTimingDeltaEntrySortOrder,
) {
    match order {
        I18nSubtitleTimingDeltaEntrySortOrder::DomainAndKeyAsc => {
            entries.sort_by(|a, b| {
                a.domain
                    .cmp(&b.domain)
                    .then_with(|| a.key.cmp(&b.key))
                    .then_with(|| a.op.cmp(&b.op))
            });
        }
        I18nSubtitleTimingDeltaEntrySortOrder::ProtectedFirst => {
            entries.sort_by(|a, b| {
                b.timing_violation
                    .cmp(&a.timing_violation)
                    .then_with(|| b.is_protected_or_locked().cmp(&a.is_protected_or_locked()))
                    .then_with(|| b.severity.cmp(&a.severity))
                    .then_with(|| a.domain.cmp(&b.domain))
                    .then_with(|| a.key.cmp(&b.key))
            });
        }
        I18nSubtitleTimingDeltaEntrySortOrder::OpKindThenKey => {
            entries.sort_by(|a, b| {
                a.op.cmp(&b.op)
                    .then_with(|| a.domain.cmp(&b.domain))
                    .then_with(|| a.key.cmp(&b.key))
            });
        }
    }
}

fn sort_snapshot_rows(
    rows: &mut [I18nSubtitleTimingDeltaPatchSnapshotRow],
    order: I18nSubtitleTimingDeltaPatchSortOrder,
) {
    match order {
        I18nSubtitleTimingDeltaPatchSortOrder::SequenceAsc => {
            rows.sort_by(|a, b| {
                a.sequence
                    .cmp(&b.sequence)
                    .then_with(|| a.patch_id.cmp(&b.patch_id))
            });
        }
        I18nSubtitleTimingDeltaPatchSortOrder::SequenceDesc => {
            rows.sort_by(|a, b| {
                b.sequence
                    .cmp(&a.sequence)
                    .then_with(|| a.patch_id.cmp(&b.patch_id))
            });
        }
        I18nSubtitleTimingDeltaPatchSortOrder::SeverityDesc => {
            rows.sort_by(|a, b| {
                b.severity
                    .cmp(&a.severity)
                    .then_with(|| b.sequence.cmp(&a.sequence))
                    .then_with(|| a.patch_id.cmp(&b.patch_id))
            });
        }
        I18nSubtitleTimingDeltaPatchSortOrder::ChangeCountDesc => {
            rows.sort_by(|a, b| {
                b.total_entries
                    .cmp(&a.total_entries)
                    .then_with(|| b.sequence.cmp(&a.sequence))
                    .then_with(|| a.patch_id.cmp(&b.patch_id))
            });
        }
        I18nSubtitleTimingDeltaPatchSortOrder::PatchIdAsc => {
            rows.sort_by(|a, b| {
                a.patch_id
                    .cmp(&b.patch_id)
                    .then_with(|| a.sequence.cmp(&b.sequence))
            });
        }
    }
}

fn sort_alerts(alerts: &mut [I18nSubtitleTimingDeltaPatchAlert]) {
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
pub const fn upstream_subtitle_timing_delta_schema_version() -> u32 {
    I18N_SUBTITLE_TIMING_DELTA_SCHEMA_VERSION
}

#[cfg(test)]
mod tests {
    use super::*;
    use unbound_engine_assets::i18n_subtitle_timing_delta_patch::{
        I18nSubtitleTimingSnapshotBuilder, SubtitleCueEntry, SubtitleTimingLineEntry,
        plan_i18n_subtitle_timing_delta,
    };
    use unbound_engine_assets::narrative_media_bundle::{LipSyncCue, LipSyncViseme};

    fn make_track(locale: &str, char_count: u32) -> SubtitleTrackTimingSpec {
        let mut track = SubtitleTrackTimingSpec::new(locale, 4_000);
        track.subtitle_cues.push(SubtitleCueEntry::new(
            100,
            2_100,
            format!("sub.{locale}.001"),
            1,
            char_count,
        ));
        track.lip_sync_cues.push(LipSyncCue {
            at_ms: 150,
            duration_ms: 250,
            viseme: LipSyncViseme::AA,
            weight_permille: 750,
        });
        track
    }

    fn make_line(
        line_key: &str,
        scene_id: &str,
        locales: &[(&str, u32)],
    ) -> SubtitleTimingLineEntry {
        let mut tracks = BTreeMap::new();
        for &(locale, chars) in locales {
            tracks.insert(locale.to_owned(), make_track(locale, chars));
        }
        SubtitleTimingLineEntry {
            line_key: line_key.to_owned(),
            scene_id: scene_id.to_owned(),
            speaker_id: Some("hero".to_owned()),
            tracks,
        }
    }

    fn build_base_snapshot() -> I18nSubtitleTimingSnapshot {
        I18nSubtitleTimingSnapshotBuilder::new("ws.i18n.subtitle", "en-US")
            .with_revision(1)
            .protect_scene("scene.opening")
            .lock_locale("en-US")
            .insert_line(make_line(
                "dlg.opening.001",
                "scene.opening",
                &[("en-US", 20)],
            ))
            .insert_line(make_line(
                "dlg.tavern.001",
                "scene.tavern",
                &[("en-US", 18), ("ja-JP", 16)],
            ))
            .build()
            .expect("valid base snapshot")
    }

    #[test]
    fn simulate_apply_and_rollback_roundtrip_and_protected_gate() {
        let base = build_base_snapshot();

        // 1. Safe non-protected scene & unlocked locale addition
        let target_safe = I18nSubtitleTimingSnapshotBuilder::new("ws.i18n.subtitle", "en-US")
            .with_revision(2)
            .protect_scene("scene.opening")
            .lock_locale("en-US")
            .insert_line(make_line(
                "dlg.opening.001",
                "scene.opening",
                &[("en-US", 20)],
            ))
            .insert_line(make_line(
                "dlg.tavern.001",
                "scene.tavern",
                &[("en-US", 18), ("ja-JP", 16), ("ko-KR", 18)],
            ))
            .build()
            .expect("valid safe target");

        let safe_patch =
            plan_i18n_subtitle_timing_delta("patch-safe-001", &base, &target_safe).expect("plan");
        let opts = I18nSubtitleTimingApplyOptions::default();
        let panel = I18nSubtitleTimingDeltaPatchPanel::from_assets_patch(
            &safe_patch,
            Some(&base),
            1,
            "alice",
            "add ko-KR subtitle track",
            &opts,
        );

        let sim = panel.simulate_apply_and_rollback(&base, &safe_patch, &opts);
        assert!(sim.simulated_applied);
        assert!(sim.rollback_succeeded);
        assert!(sim.rollback_roundtrip_exact);
        assert!(sim.patch_integrity_valid);
        assert!(sim.rollback_digest_valid);
        assert!(!sim.protected_gate_blocked);
        assert_eq!(
            sim.verdict,
            I18nSubtitleTimingDeltaPreflightVerdictView::Approved
        );

        // 2. Protected scene modification blocked by default gate
        let target_protected = I18nSubtitleTimingSnapshotBuilder::new("ws.i18n.subtitle", "en-US")
            .with_revision(2)
            .protect_scene("scene.opening")
            .lock_locale("en-US")
            .insert_line(make_line(
                "dlg.opening.001",
                "scene.opening",
                &[("en-US", 20), ("ja-JP", 14)],
            ))
            .insert_line(make_line(
                "dlg.tavern.001",
                "scene.tavern",
                &[("en-US", 18), ("ja-JP", 16)],
            ))
            .build()
            .expect("valid protected target");

        let protected_patch =
            plan_i18n_subtitle_timing_delta("patch-prot-001", &base, &target_protected)
                .expect("plan protected");
        let blocked_sim =
            simulate_i18n_subtitle_timing_delta_apply_and_rollback(&base, &protected_patch, &opts);
        assert!(!blocked_sim.simulated_applied);
        assert!(blocked_sim.protected_gate_blocked);
        assert_eq!(
            blocked_sim.verdict,
            I18nSubtitleTimingDeltaPreflightVerdictView::Blocked
        );
        assert_eq!(
            blocked_sim.severity,
            I18nSubtitleTimingDeltaPatchSeverity::Critical
        );

        // 3. Approved protected scene mutation succeeds and rolls back exactly
        let approved_opts =
            I18nSubtitleTimingApplyOptions::with_approval("APPROVE-297-SUBTITLE", true, false);
        let approved_sim = simulate_i18n_subtitle_timing_delta_apply_and_rollback(
            &base,
            &protected_patch,
            &approved_opts,
        );
        assert!(approved_sim.simulated_applied);
        assert!(approved_sim.rollback_succeeded);
        assert!(approved_sim.rollback_roundtrip_exact);
        assert!(!approved_sim.protected_gate_blocked);
    }

    #[test]
    fn detects_blake3_tampering_and_exports_lf_ron_json() {
        let base = build_base_snapshot();
        let target = I18nSubtitleTimingSnapshotBuilder::new("ws.i18n.subtitle", "en-US")
            .with_revision(2)
            .protect_scene("scene.opening")
            .lock_locale("en-US")
            .insert_line(make_line(
                "dlg.opening.001",
                "scene.opening",
                &[("en-US", 20)],
            ))
            .insert_line(make_line(
                "dlg.tavern.001",
                "scene.tavern",
                &[("en-US", 18), ("ja-JP", 22)],
            ))
            .build()
            .expect("valid target");

        let mut tampered_patch =
            plan_i18n_subtitle_timing_delta("patch-tampered", &base, &target).expect("plan");
        tampered_patch.payload_digest_blake3[0] ^= 0xff;

        let opts = I18nSubtitleTimingApplyOptions::default();
        let panel = I18nSubtitleTimingDeltaPatchPanel::from_assets_patch(
            &tampered_patch,
            Some(&base),
            1,
            "mallory",
            "tampered payload digest",
            &opts,
        );

        let snap = panel.snapshot();
        assert_eq!(snap.summary.tampered_snapshots, 1);
        assert_eq!(snap.summary.integrity_pass_bps, 0);
        assert_eq!(
            snap.summary.health_status,
            I18nSubtitleTimingDeltaPatchHealthStatus::Blocked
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
        use unbound_engine_persist::i18n_subtitle_timing_delta_patch_store::{
            I18nSubtitleCueSpec as PersistCueSpec, I18nSubtitleLipSyncCueSpec as PersistLipCueSpec,
            I18nSubtitleLipSyncViseme as PersistViseme,
            I18nSubtitleTimingBaselineSnapshot as PersistBaselineSnapshot,
            I18nSubtitleTimingDeltaPatchFaultInjection, I18nSubtitleTimingDeltaPatchSnapshot,
            I18nSubtitleTimingDeltaPatchStore, I18nSubtitleTimingLineSpec as PersistLineSpec,
            I18nSubtitleTrackTimingSpec as PersistTrackSpec,
        };

        static SEQ: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "unbound_inspector_subtitle_unit_{}_{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");

        let make_persist_track = |locale: &str, chars: u32| {
            let mut track = PersistTrackSpec::new(locale, 4_000);
            track.subtitle_cues.push(PersistCueSpec::new(
                100,
                2_100,
                format!("sub.{locale}.001"),
                1,
                chars,
            ));
            track
                .lip_sync_cues
                .push(PersistLipCueSpec::new(150, 250, PersistViseme::AA, 750));
            track
        };

        let mut protected_scene_ids = BTreeSet::new();
        protected_scene_ids.insert("scene.opening".to_owned());
        let mut locked_locales = BTreeSet::new();
        locked_locales.insert("en-US".to_owned());

        let mut tracks_v1 = BTreeMap::new();
        tracks_v1.insert("en-US".to_owned(), make_persist_track("en-US", 18));
        tracks_v1.insert("ja-JP".to_owned(), make_persist_track("ja-JP", 16));

        let mut lines_v1 = BTreeMap::new();
        lines_v1.insert(
            "dlg.tavern.001".to_owned(),
            PersistLineSpec {
                line_key: "dlg.tavern.001".to_owned(),
                scene_id: "scene.tavern".to_owned(),
                speaker_id: Some("hero".to_owned()),
                tracks: tracks_v1.clone(),
            },
        );

        let base_v1 = PersistBaselineSnapshot {
            workspace_id: "ws.i18n.subtitle".to_owned(),
            default_locale: "en-US".to_owned(),
            revision: 1,
            protected_scene_ids: protected_scene_ids.clone(),
            locked_locales: locked_locales.clone(),
            lines: lines_v1,
        };

        let mut tracks_v2 = tracks_v1;
        tracks_v2.insert("ko-KR".to_owned(), make_persist_track("ko-KR", 18));
        let mut lines_v2 = BTreeMap::new();
        lines_v2.insert(
            "dlg.tavern.001".to_owned(),
            PersistLineSpec {
                line_key: "dlg.tavern.001".to_owned(),
                scene_id: "scene.tavern".to_owned(),
                speaker_id: Some("hero".to_owned()),
                tracks: tracks_v2,
            },
        );

        let base_v2 = PersistBaselineSnapshot {
            workspace_id: "ws.i18n.subtitle".to_owned(),
            default_locale: "en-US".to_owned(),
            revision: 2,
            protected_scene_ids,
            locked_locales,
            lines: lines_v2,
        };

        let store = I18nSubtitleTimingDeltaPatchStore::open(&dir).expect("open store");
        let snap1 = I18nSubtitleTimingDeltaPatchSnapshot::from_baselines(
            "patch-unit-1",
            1,
            "alice",
            "add ko-KR subtitle track",
            None,
            &base_v1,
            &base_v2,
            BTreeMap::new(),
        )
        .expect("build snap1");
        store.save_snapshot(&snap1).expect("save snap1");

        let fault = store.save_snapshot_with_fault(
            &snap1,
            I18nSubtitleTimingDeltaPatchFaultInjection::SimulateHalfWriteCrash,
        );
        assert!(fault.is_err());
        let recovery = store.recover().expect("recover");

        let panel = I18nSubtitleTimingDeltaPatchPanel::from_persist_store_with_recovery_readonly(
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
