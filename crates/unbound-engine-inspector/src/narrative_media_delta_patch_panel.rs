//! 叙事多语言媒体增量补丁审计无头检视面板（Spec #297 Inspector 轨道）。
//!
//! 本模块提供纯无头、零浮点、零墙钟、输入顺序无关的叙事多语言媒体增量补丁审计投影层：
//! - 消费来自持久化层 `narrative_media_delta_patch_store` 或解耦输入模型的多版本补丁快照与恢复报告；
//! - 输出健康概览、覆盖率/风险基点投影、分语种与分媒体类别汇总；
//! - 检测并分级告警：缺失/失效媒体引用、阻断级风控/未审批预检、双层 BLAKE3 摘要篡改与隔离恢复事件；
//! - 支持按语种、媒体类别、变更操作、严重度/审批状态的多维确定性筛选、稳定排序与任意两版差异对比及风险跃迁检测；
//! - 提供输入顺序无关的域分离 BLAKE3 状态哈希、规范 LF RON 与确定性 JSON 往返及 `*_into(&mut String)` 缓冲复用；
//! - 在 `#[cfg(feature = "debug-overlay")]` 特性下提供 `NarrativeMediaDeltaPatchStore` 只读投影桥接。

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

use crate::error::InspectorError;

/// 叙事多语言媒体增量补丁审计无头检视面板快照 schema 版本。
pub const NARRATIVE_MEDIA_DELTA_PATCH_PANEL_SCHEMA_VERSION: u32 = 1;

/// 叙事多语言媒体增量补丁审计面板快照 BLAKE3 状态哈希域分隔前缀。
pub const NARRATIVE_MEDIA_DELTA_PATCH_PANEL_DIGEST_DOMAIN: &str =
    "unbound-engine.inspector.narrative-media-delta-patch-panel.v1";

/// 叙事多语言媒体增量补丁版本差异 BLAKE3 摘要域分隔前缀。
pub const NARRATIVE_MEDIA_DELTA_PATCH_DIFF_DIGEST_DOMAIN: &str =
    "unbound-engine.inspector.narrative-media-delta-patch-diff.v1";

/// 基点百分比定点数分母（10_000 = 100.00%）。
pub const NARRATIVE_MEDIA_DELTA_PATCH_PANEL_BPS_SCALE: u32 = 10_000;

/// 叙事媒体增量操作类型检视枚举（与持久化层 `NarrativeMediaDeltaOpKind` 对齐且解耦）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum NarrativeMediaDeltaOpKindView {
    /// 新增条目。
    Add,
    /// 修改已有条目。
    Modify,
    /// 移除已有条目。
    Remove,
}

impl NarrativeMediaDeltaOpKindView {
    /// 返回稳定机器可读标识符。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Add => "add",
            Self::Modify => "modify",
            Self::Remove => "remove",
        }
    }

    /// 返回用于确定性排序的数值等级。
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::Add => 0,
            Self::Modify => 1,
            Self::Remove => 2,
        }
    }
}

/// 叙事媒体覆盖层级检视枚举（与持久化层 `NarrativeMediaDeltaLayerTier` 对齐且解耦）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum NarrativeMediaDeltaLayerTierView {
    /// 基础游戏包层。
    Base,
    /// 官方增量补丁层。
    Patch,
    /// 第三方 Mod 覆盖层。
    Mod,
}

impl NarrativeMediaDeltaLayerTierView {
    /// 返回稳定机器可读标识符。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Base => "base",
            Self::Patch => "patch",
            Self::Mod => "mod",
        }
    }

    /// 返回用于确定性排序的数值等级。
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::Base => 0,
            Self::Patch => 1,
            Self::Mod => 2,
        }
    }
}

/// 叙事媒体变体类型检视枚举（与持久化层 `NarrativeMediaDeltaAssetVariantKind` 对齐且解耦）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum NarrativeMediaDeltaAssetVariantKindView {
    /// 角色立绘变体。
    Portrait,
    /// 过场演出视频/序列帧变体。
    Cutscene,
    /// 剧情 CG 插画变体。
    CgIllustration,
    /// 叙事场景提示音/氛围音变体。
    AudioStinger,
}

impl NarrativeMediaDeltaAssetVariantKindView {
    /// 返回稳定机器可读标识符。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Portrait => "portrait",
            Self::Cutscene => "cutscene",
            Self::CgIllustration => "cg_illustration",
            Self::AudioStinger => "audio_stinger",
        }
    }

    /// 返回用于确定性排序的数值等级。
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::Portrait => 0,
            Self::Cutscene => 1,
            Self::CgIllustration => 2,
            Self::AudioStinger => 3,
        }
    }
}

/// 叙事媒体增量条目所属媒体类别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum NarrativeMediaDeltaCategoryView {
    /// 语音配音轨。
    Voiceover,
    /// 本地化字幕轨。
    Subtitle,
    /// 立绘/过场/CG/氛围音等媒体变体。
    AssetVariant,
}

impl NarrativeMediaDeltaCategoryView {
    /// 返回稳定机器可读标识符。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Voiceover => "voiceover",
            Self::Subtitle => "subtitle",
            Self::AssetVariant => "asset_variant",
        }
    }

    /// 返回用于确定性排序的数值等级。
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::Voiceover => 0,
            Self::Subtitle => 1,
            Self::AssetVariant => 2,
        }
    }
}

/// 叙事媒体补丁预检审计审批状态检视枚举（与持久化层 `NarrativeMediaDeltaAuditStatus` 对齐且解耦）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum NarrativeMediaDeltaAuditStatusView {
    /// 预检全部通过（零阻断、零告警）。
    Passed,
    /// 存在非阻断告警，可按策略继续。
    Warning,
    /// 尚未完成预检/待审批。
    Pending,
    /// 存在阻断性问题，禁止应用。
    Failed,
}

impl NarrativeMediaDeltaAuditStatusView {
    /// 返回稳定机器可读标识符。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Passed => "passed",
            Self::Warning => "warning",
            Self::Pending => "pending",
            Self::Failed => "failed",
        }
    }

    /// 返回风险递增等级（数值越大风险越高）。
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::Passed => 0,
            Self::Warning => 1,
            Self::Pending => 2,
            Self::Failed => 3,
        }
    }
}

/// 版本差异条目变更类别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum NarrativeMediaDeltaPatchDiffKindView {
    /// 目标版本新增。
    Added,
    /// 基准版本移除。
    Removed,
    /// 字段发生变化。
    Modified,
}

impl NarrativeMediaDeltaPatchDiffKindView {
    /// 返回稳定机器可读标识符。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Added => "added",
            Self::Removed => "removed",
            Self::Modified => "modified",
        }
    }

    /// 返回用于确定性排序的数值等级。
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::Added => 0,
            Self::Modified => 1,
            Self::Removed => 2,
        }
    }
}

/// 隔离恢复（SafeRecover）来源检视枚举（与持久化层 `NarrativeMediaDeltaPatchRecoverySource` 对齐且解耦）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum NarrativeMediaDeltaPatchRecoverySourceView {
    /// 存储目录为空，无需恢复。
    Empty,
    /// 主激活快照完好，直接加载。
    PrimaryIntact,
    /// 主文件损坏，已从 `.bak` 备份恢复。
    BackupFile,
    /// 主文件与 `.bak` 均不可用，已从最近有效历史快照降级恢复。
    LatestValidHistory,
    /// 所有主文件/备份/历史快照均损坏，已安全降级为空状态。
    DegradedToEmpty,
}

impl NarrativeMediaDeltaPatchRecoverySourceView {
    /// 返回稳定机器可读标识符。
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

    /// 返回用于确定性排序的数值等级。
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::Empty => 0,
            Self::PrimaryIntact => 1,
            Self::BackupFile => 2,
            Self::LatestValidHistory => 3,
            Self::DegradedToEmpty => 4,
        }
    }
}

/// 叙事多语言媒体增量补丁面板总体健康状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum NarrativeMediaDeltaPatchHealthStatus {
    /// 全部快照完整性校验通过、无阻断风控或缺失引用。
    Healthy,
    /// 存在待审批/非阻断告警、低覆盖率或备份恢复事件。
    Warning,
    /// 存在阻断级风控失败、双层 BLAKE3 篡改、缺失/失效媒体引用或隔离降级。
    Critical,
}

impl NarrativeMediaDeltaPatchHealthStatus {
    /// 返回稳定机器可读标识符。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::Warning => "warning",
            Self::Critical => "critical",
        }
    }

    /// 返回用于确定性排序的数值等级。
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::Healthy => 0,
            Self::Warning => 1,
            Self::Critical => 2,
        }
    }
}

/// 叙事多语言媒体增量补丁审计告警严重度。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum NarrativeMediaDeltaPatchSeverity {
    /// 提示性信息。
    Info,
    /// 非阻断告警。
    Warning,
    /// 严重错误（媒体引用失效、隔离文件、历史回退等）。
    Error,
    /// 阻断级危急事件（双层 BLAKE3 篡改、阻断级审计失败、降级为空库）。
    Critical,
}

impl NarrativeMediaDeltaPatchSeverity {
    /// 返回稳定机器可读标识符。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Error => "error",
            Self::Critical => "critical",
        }
    }

    /// 返回严重度递增等级（数值越大越严重）。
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

/// 叙事多语言媒体增量补丁审计告警类别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum NarrativeMediaDeltaPatchAlertKind {
    /// 补丁存储为空，尚无快照。
    EmptyStore,
    /// 补丁预检审计处于未审批/待审状态。
    AuditPending,
    /// 补丁预检审计带有非阻断告警。
    AuditWarning,
    /// 补丁预检审计失败（阻断应用）。
    AuditFailed,
    /// 存在显式阻断级风控发现项。
    BlockingFindingDetected,
    /// 媒体增量条目缺失必需路径/字幕键或路径非法。
    MissingMediaReference,
    /// 媒体增量条目内容 BLAKE3 摘要格式非法或缺失。
    InvalidMediaDigest,
    /// 语种语音或字幕覆盖率未达 100%。
    LowLocaleCoverage,
    /// 第一层载荷 BLAKE3 摘要篡改不匹配。
    PayloadDigestMismatch,
    /// 第二层存储信封 BLAKE3 摘要篡改不匹配。
    EnvelopeDigestMismatch,
    /// 多版本历史中检测到重复的 `patch_id`。
    DuplicatePatchIdDetected,
    /// SafeRecover 全部副本损坏，已安全降级为空状态。
    RecoveryDegradedToEmpty,
    /// SafeRecover 主文件与 `.bak` 损坏，已回退到最近有效历史快照。
    RecoveryFromHistoryFallback,
    /// SafeRecover 主文件损坏，已从 `.bak` 备份文件恢复。
    RecoveryFromBackupFile,
    /// SafeRecover 隔离了损坏或篡改的文件。
    QuarantinedCorruptFiles,
    /// 历史快照保留数已达上限。
    HistoryRetentionAtLimit,
    /// 隔离区保留数已达上限。
    QuarantineRetentionAtLimit,
}

impl NarrativeMediaDeltaPatchAlertKind {
    /// 返回稳定机器可读标识符。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EmptyStore => "empty_store",
            Self::AuditPending => "audit_pending",
            Self::AuditWarning => "audit_warning",
            Self::AuditFailed => "audit_failed",
            Self::BlockingFindingDetected => "blocking_finding_detected",
            Self::MissingMediaReference => "missing_media_reference",
            Self::InvalidMediaDigest => "invalid_media_digest",
            Self::LowLocaleCoverage => "low_locale_coverage",
            Self::PayloadDigestMismatch => "payload_digest_mismatch",
            Self::EnvelopeDigestMismatch => "envelope_digest_mismatch",
            Self::DuplicatePatchIdDetected => "duplicate_patch_id_detected",
            Self::RecoveryDegradedToEmpty => "recovery_degraded_to_empty",
            Self::RecoveryFromHistoryFallback => "recovery_from_history_fallback",
            Self::RecoveryFromBackupFile => "recovery_from_backup_file",
            Self::QuarantinedCorruptFiles => "quarantined_corrupt_files",
            Self::HistoryRetentionAtLimit => "history_retention_at_limit",
            Self::QuarantineRetentionAtLimit => "quarantine_retention_at_limit",
        }
    }
}

/// 版本差异中的风险跃迁方向。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum NarrativeMediaDeltaRiskTransitionKind {
    /// 风险降低（如阻断项减少、审计状态好转、篡改修复）。
    Improved,
    /// 风险等级无变化。
    Unchanged,
    /// 风险升高（如新增阻断项、审计退化、引入缺失引用或篡改）。
    Regressed,
}

impl NarrativeMediaDeltaRiskTransitionKind {
    /// 返回稳定机器可读标识符。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Improved => "improved",
            Self::Unchanged => "unchanged",
            Self::Regressed => "regressed",
        }
    }
}

/// 快照列表确定性排序方式。
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
pub enum NarrativeMediaDeltaPatchSortOrder {
    /// 按 `snapshot_seq` 降序（最新在前，默认）。
    #[default]
    SequenceDesc,
    /// 按 `snapshot_seq` 升序。
    SequenceAsc,
    /// 按 `logical_patch_version` 降序。
    LogicalVersionDesc,
    /// 按 `patch_id` 字典序升序。
    PatchIdAsc,
    /// 按最高严重度降序（危急在前）。
    SeverityDesc,
    /// 按阻断发现数降序。
    BlockingCountDesc,
    /// 按总增量条目数降序。
    DeltaCountDesc,
}

/// 单快照内媒体增量条目确定性排序方式。
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
pub enum NarrativeMediaDeltaEntrySortOrder {
    /// 按媒体类别再按目标键与语种升序（默认）。
    #[default]
    CategoryThenKeyAsc,
    /// 按语种再按媒体类别与目标键升序。
    LocaleThenKeyAsc,
    /// 按变更操作类型再按目标键与语种升序。
    OpKindThenKeyAsc,
    /// 按净字节变化绝对值降序。
    ByteDeltaDesc,
    /// 缺失引用与摘要异常条目优先置顶。
    MissingRefFirst,
}

/// 将预检审计状态映射为面板严重度。
#[must_use]
pub const fn classify_narrative_media_audit_severity(
    status: NarrativeMediaDeltaAuditStatusView,
) -> NarrativeMediaDeltaPatchSeverity {
    match status {
        NarrativeMediaDeltaAuditStatusView::Passed => NarrativeMediaDeltaPatchSeverity::Info,
        NarrativeMediaDeltaAuditStatusView::Warning
        | NarrativeMediaDeltaAuditStatusView::Pending => NarrativeMediaDeltaPatchSeverity::Warning,
        NarrativeMediaDeltaAuditStatusView::Failed => NarrativeMediaDeltaPatchSeverity::Critical,
    }
}

/// 将 SafeRecover 恢复来源映射为面板严重度。
#[must_use]
pub const fn classify_narrative_media_recovery_severity(
    source: NarrativeMediaDeltaPatchRecoverySourceView,
) -> NarrativeMediaDeltaPatchSeverity {
    match source {
        NarrativeMediaDeltaPatchRecoverySourceView::Empty
        | NarrativeMediaDeltaPatchRecoverySourceView::PrimaryIntact => {
            NarrativeMediaDeltaPatchSeverity::Info
        }
        NarrativeMediaDeltaPatchRecoverySourceView::BackupFile => {
            NarrativeMediaDeltaPatchSeverity::Warning
        }
        NarrativeMediaDeltaPatchRecoverySourceView::LatestValidHistory => {
            NarrativeMediaDeltaPatchSeverity::Error
        }
        NarrativeMediaDeltaPatchRecoverySourceView::DegradedToEmpty => {
            NarrativeMediaDeltaPatchSeverity::Critical
        }
    }
}

/// 将告警类别映射为面板严重度。
#[must_use]
pub const fn classify_narrative_media_delta_alert_severity(
    kind: NarrativeMediaDeltaPatchAlertKind,
) -> NarrativeMediaDeltaPatchSeverity {
    match kind {
        NarrativeMediaDeltaPatchAlertKind::EmptyStore => NarrativeMediaDeltaPatchSeverity::Info,
        NarrativeMediaDeltaPatchAlertKind::AuditPending
        | NarrativeMediaDeltaPatchAlertKind::AuditWarning
        | NarrativeMediaDeltaPatchAlertKind::LowLocaleCoverage
        | NarrativeMediaDeltaPatchAlertKind::RecoveryFromBackupFile
        | NarrativeMediaDeltaPatchAlertKind::HistoryRetentionAtLimit
        | NarrativeMediaDeltaPatchAlertKind::QuarantineRetentionAtLimit => {
            NarrativeMediaDeltaPatchSeverity::Warning
        }
        NarrativeMediaDeltaPatchAlertKind::MissingMediaReference
        | NarrativeMediaDeltaPatchAlertKind::InvalidMediaDigest
        | NarrativeMediaDeltaPatchAlertKind::DuplicatePatchIdDetected
        | NarrativeMediaDeltaPatchAlertKind::RecoveryFromHistoryFallback
        | NarrativeMediaDeltaPatchAlertKind::QuarantinedCorruptFiles => {
            NarrativeMediaDeltaPatchSeverity::Error
        }
        NarrativeMediaDeltaPatchAlertKind::AuditFailed
        | NarrativeMediaDeltaPatchAlertKind::BlockingFindingDetected
        | NarrativeMediaDeltaPatchAlertKind::PayloadDigestMismatch
        | NarrativeMediaDeltaPatchAlertKind::EnvelopeDigestMismatch
        | NarrativeMediaDeltaPatchAlertKind::RecoveryDegradedToEmpty => {
            NarrativeMediaDeltaPatchSeverity::Critical
        }
    }
}

/// 语音轨道增量条目输入模型。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NarrativeMediaVoiceoverDeltaInput {
    /// 对话台词唯一标识。
    pub line_id: String,
    /// BCP-47 语种标识。
    pub locale: String,
    /// 增量操作类型。
    pub op_kind: NarrativeMediaDeltaOpKindView,
    /// 资源所属层级。
    pub layer_tier: NarrativeMediaDeltaLayerTierView,
    /// 变更前音频虚拟路径（`Add` 时为 `None`）。
    pub previous_audio_path: Option<String>,
    /// 变更后音频虚拟路径（`Remove` 时为 `None`）。
    pub next_audio_path: Option<String>,
    /// 变更前音频 BLAKE3 十六进制指纹。
    pub previous_audio_blake3_hex: Option<String>,
    /// 变更后音频 BLAKE3 十六进制指纹。
    pub next_audio_blake3_hex: Option<String>,
    /// 变更前音频字节大小。
    pub previous_byte_len: u64,
    /// 变更后音频字节大小。
    pub next_byte_len: u64,
    /// 变更前音频时长（毫秒）。
    pub previous_duration_ms: u64,
    /// 变更后音频时长（毫秒）。
    pub next_duration_ms: u64,
    /// 变更前口型同步关键帧数量。
    pub previous_lip_sync_cues: u32,
    /// 变更后口型同步关键帧数量。
    pub next_lip_sync_cues: u32,
}

/// 字幕轨道增量条目输入模型。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NarrativeMediaSubtitleDeltaInput {
    /// 对话台词唯一标识。
    pub line_id: String,
    /// BCP-47 语种标识。
    pub locale: String,
    /// 增量操作类型。
    pub op_kind: NarrativeMediaDeltaOpKindView,
    /// 变更前本地化字幕键（`Add` 时为 `None`）。
    pub previous_subtitle_key: Option<String>,
    /// 变更后本地化字幕键（`Remove` 时为 `None`）。
    pub next_subtitle_key: Option<String>,
    /// 变更前字幕内容 BLAKE3 十六进制指纹。
    pub previous_text_blake3_hex: Option<String>,
    /// 变更后字幕内容 BLAKE3 十六进制指纹。
    pub next_text_blake3_hex: Option<String>,
    /// 变更前字幕分片条数。
    pub previous_cue_count: u32,
    /// 变更后字幕分片条数。
    pub next_cue_count: u32,
    /// 变更前字幕总时长（毫秒）。
    pub previous_duration_ms: u64,
    /// 变更后字幕总时长（毫秒）。
    pub next_duration_ms: u64,
}

/// 立绘/过场/CG/氛围音等媒体变体增量条目输入模型。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NarrativeMediaAssetVariantDeltaInput {
    /// 媒体变体唯一标识。
    pub variant_id: String,
    /// BCP-47 语种标识。
    pub locale: String,
    /// 媒体变体类型。
    pub variant_kind: NarrativeMediaDeltaAssetVariantKindView,
    /// 增量操作类型。
    pub op_kind: NarrativeMediaDeltaOpKindView,
    /// 资源所属层级。
    pub layer_tier: NarrativeMediaDeltaLayerTierView,
    /// 变更前资源虚拟路径（`Add` 时为 `None`）。
    pub previous_asset_path: Option<String>,
    /// 变更后资源虚拟路径（`Remove` 时为 `None`）。
    pub next_asset_path: Option<String>,
    /// 变更前资源 BLAKE3 十六进制指纹。
    pub previous_asset_blake3_hex: Option<String>,
    /// 变更后资源 BLAKE3 十六进制指纹。
    pub next_asset_blake3_hex: Option<String>,
    /// 变更前资源字节大小。
    pub previous_byte_len: u64,
    /// 变更后资源字节大小。
    pub next_byte_len: u64,
}

/// 语种覆盖率与体积指标输入模型。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NarrativeMediaLocaleCoverageInput {
    /// BCP-47 语种标识。
    pub locale: String,
    /// 目标清单中该语种的叙事台词总数。
    pub total_lines: u32,
    /// 已覆盖语音轨的台词数。
    pub voiceover_covered_lines: u32,
    /// 已覆盖字幕轨的台词数。
    pub subtitle_covered_lines: u32,
    /// 已覆盖立绘/过场变体条目数。
    pub variant_covered_entries: u32,
    /// 语音覆盖率基点（`0..=10_000`）。
    pub voiceover_coverage_bps: u32,
    /// 字幕覆盖率基点（`0..=10_000`）。
    pub subtitle_coverage_bps: u32,
    /// 本次补丁净新增字节数。
    pub net_added_bytes: u64,
    /// 本次补丁净移除字节数。
    pub net_removed_bytes: u64,
    /// 该语种增量载荷内容指纹（64 位小写十六进制 BLAKE3）。
    pub content_blake3_hex: String,
}

/// 预检审计阻断项输入模型。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NarrativeMediaAuditFindingInput {
    /// 稳定机器可读诊断码。
    pub code: String,
    /// 关联 BCP-47 语种标识（全局问题可为 `None`）。
    pub locale: Option<String>,
    /// 受影响的台词 ID 或变体 ID。
    pub target_id: String,
    /// 人类可读的详细说明。
    pub detail: String,
}

/// 预检审计状态与明细输入模型。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NarrativeMediaPreflightAuditInput {
    /// 审计器标识。
    pub auditor: String,
    /// 确定性逻辑审计刻度（非墙上时间）。
    pub audit_logical_tick: u64,
    /// 预检审计最终状态。
    pub audit_status: NarrativeMediaDeltaAuditStatusView,
    /// 语音轨增量条目数。
    pub voiceover_delta_count: u32,
    /// 字幕轨增量条目数。
    pub subtitle_delta_count: u32,
    /// 媒体变体增量条目数。
    pub asset_variant_delta_count: u32,
    /// 受影响语种数。
    pub affected_locale_count: u32,
    /// 阻断项数量。
    pub blocking_issue_count: u32,
    /// 告警数量。
    pub warning_count: u32,
    /// 阻断项明细列表。
    pub blocking_issues: Vec<NarrativeMediaAuditFindingInput>,
    /// 告警明细列表。
    pub warnings: Vec<String>,
}

/// 单版本叙事媒体增量补丁快照输入模型。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NarrativeMediaDeltaPatchSnapshotInput {
    /// 快照 Schema 版本号。
    pub schema_version: u32,
    /// 存储层单调递增序号（从 1 开始）。
    pub snapshot_seq: u64,
    /// 逻辑补丁版本号（从 1 开始）。
    pub logical_patch_version: u64,
    /// 补丁唯一标识。
    pub patch_id: String,
    /// 基准清单默认语种（BCP-47）。
    pub base_default_locale: String,
    /// 目标清单默认语种（BCP-47）。
    pub target_default_locale: String,
    /// 基准叙事媒体清单 BLAKE3 指纹。
    pub base_manifest_blake3_hex: String,
    /// 目标叙事媒体清单 BLAKE3 指纹。
    pub target_manifest_blake3_hex: String,
    /// 语音轨道增量条目列表。
    pub voiceover_deltas: Vec<NarrativeMediaVoiceoverDeltaInput>,
    /// 字幕轨道增量条目列表。
    pub subtitle_deltas: Vec<NarrativeMediaSubtitleDeltaInput>,
    /// 立绘/过场等媒体变体增量条目列表。
    pub asset_variant_deltas: Vec<NarrativeMediaAssetVariantDeltaInput>,
    /// 按 BCP-47 语种索引的覆盖率与体积指标表。
    pub locale_coverage: BTreeMap<String, NarrativeMediaLocaleCoverageInput>,
    /// 预检审计状态与明细。
    pub preflight_audit: NarrativeMediaPreflightAuditInput,
    /// 自定义确定性标签集合。
    pub tags: BTreeSet<String>,
    /// 自定义确定性键值元数据。
    pub metadata: BTreeMap<String, String>,
    /// 第一层：声明的载荷 BLAKE3 摘要。
    pub payload_blake3_hex: String,
    /// 第二层：声明的存储信封完整性 BLAKE3 摘要。
    pub content_blake3_hex: String,
    /// 第一层重算期望载荷摘要（若为 `Some` 且与 `payload_blake3_hex` 不一致则标记载荷篡改）。
    pub expected_payload_blake3_hex: Option<String>,
    /// 第二层重算期望信封摘要（若为 `Some` 且与 `content_blake3_hex` 不一致则标记信封篡改）。
    pub expected_content_blake3_hex: Option<String>,
}

/// 隔离损坏文件记录输入模型。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NarrativeMediaDeltaPatchQuarantineInput {
    /// 原始文件路径（规范化为 `/` 分隔）。
    pub original_path: String,
    /// 隔离后的归档路径（规范化为 `/` 分隔）。
    pub quarantined_path: String,
    /// 触发隔离的原因描述。
    pub reason: String,
}

/// SafeRecover 恢复报告输入模型。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NarrativeMediaDeltaPatchRecoveryInput {
    /// 激活快照最终恢复来源。
    pub active_recovery_source: NarrativeMediaDeltaPatchRecoverySourceView,
    /// 恢复后的激活快照序号（若降级为空则为 `None`）。
    pub active_seq: Option<u64>,
    /// 本次清理的孤儿临时文件路径列表。
    pub removed_temp_files: Vec<String>,
    /// 本次隔离的损坏/篡改文件记录列表。
    pub quarantined_files: Vec<NarrativeMediaDeltaPatchQuarantineInput>,
    /// 因超过 `max_quarantine_files` 上限而被裁剪的旧隔离文件路径列表。
    pub pruned_quarantine_files: Vec<String>,
}

/// 叙事多语言媒体增量补丁面板总输入结构。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NarrativeMediaDeltaPatchPanelInput {
    /// 当前激活快照序号（`None` 时自动回退到最大序号）。
    pub active_snapshot_seq: Option<u64>,
    /// 多版本叙事媒体增量补丁快照列表（输入顺序无关）。
    pub snapshots: Vec<NarrativeMediaDeltaPatchSnapshotInput>,
    /// 可选的 SafeRecover 恢复报告。
    pub recovery: Option<NarrativeMediaDeltaPatchRecoveryInput>,
    /// 可选的历史保留上限（用于检测保留区是否触顶）。
    pub max_history_retention: Option<usize>,
    /// 可选的隔离区保留上限（用于检测隔离区是否触顶）。
    pub max_quarantine_retention: Option<usize>,
    /// 可选的默认版本对比基准快照序号。
    pub compare_before_seq: Option<u64>,
    /// 可选的默认版本对比目标快照序号。
    pub compare_after_seq: Option<u64>,
}

impl NarrativeMediaDeltaPatchPanelInput {
    /// 创建空输入容器。
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// 设置当前激活快照序号。
    #[must_use]
    pub const fn with_active_snapshot_seq(mut self, seq: u64) -> Self {
        self.active_snapshot_seq = Some(seq);
        self
    }

    /// 追加单条快照输入。
    #[must_use]
    pub fn with_snapshot(mut self, snapshot: NarrativeMediaDeltaPatchSnapshotInput) -> Self {
        self.snapshots.push(snapshot);
        self
    }

    /// 批量追加快照输入。
    #[must_use]
    pub fn with_snapshots(
        mut self,
        snapshots: impl IntoIterator<Item = NarrativeMediaDeltaPatchSnapshotInput>,
    ) -> Self {
        self.snapshots.extend(snapshots);
        self
    }

    /// 附加 SafeRecover 恢复报告。
    #[must_use]
    pub fn with_recovery(mut self, recovery: NarrativeMediaDeltaPatchRecoveryInput) -> Self {
        self.recovery = Some(recovery);
        self
    }

    /// 设置历史与隔离区保留上限。
    #[must_use]
    pub const fn with_retention_limits(
        mut self,
        max_history: usize,
        max_quarantine: usize,
    ) -> Self {
        self.max_history_retention = Some(max_history);
        self.max_quarantine_retention = Some(max_quarantine);
        self
    }

    /// 指定默认版本差异对比对 `(before_seq, after_seq)`。
    #[must_use]
    pub const fn with_compare_pair(mut self, before_seq: u64, after_seq: u64) -> Self {
        self.compare_before_seq = Some(before_seq);
        self.compare_after_seq = Some(after_seq);
        self
    }
}

/// 叙事多语言媒体增量补丁多维筛选与排序条件。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NarrativeMediaDeltaPatchFilter {
    /// 补丁 ID 子串匹配（忽略 ASCII 大小写）。
    pub patch_id_contains: Option<String>,
    /// 精确筛选语种（忽略 ASCII 大小写）。
    pub locale: Option<String>,
    /// 精确筛选媒体类别。
    pub media_category: Option<NarrativeMediaDeltaCategoryView>,
    /// 精确筛选增量操作类型。
    pub op_kind: Option<NarrativeMediaDeltaOpKindView>,
    /// 精确筛选覆盖层级。
    pub layer_tier: Option<NarrativeMediaDeltaLayerTierView>,
    /// 精确筛选媒体变体子类型。
    pub variant_kind: Option<NarrativeMediaDeltaAssetVariantKindView>,
    /// 精确筛选预检审计审批状态。
    pub audit_status: Option<NarrativeMediaDeltaAuditStatusView>,
    /// 最低快照严重度阈值。
    pub min_severity: Option<NarrativeMediaDeltaPatchSeverity>,
    /// 审计器名称子串匹配（忽略 ASCII 大小写）。
    pub auditor_contains: Option<String>,
    /// 必须包含的标签。
    pub tag: Option<String>,
    /// 仅保留存在阻断级发现或审计失败的快照。
    pub blocking_only: bool,
    /// 仅保留存在缺失/失效媒体引用或非法摘要的快照与条目。
    pub missing_ref_only: bool,
    /// 仅保留存在双层 BLAKE3 摘要篡改的快照。
    pub digest_mismatch_only: bool,
    /// 仅保留当前激活快照。
    pub active_only: bool,
    /// 最低告警严重度阈值。
    pub min_alert_severity: Option<NarrativeMediaDeltaPatchSeverity>,
    /// 快照列表排序策略。
    pub snapshot_sort: NarrativeMediaDeltaPatchSortOrder,
    /// 媒体增量条目排序策略。
    pub entry_sort: NarrativeMediaDeltaEntrySortOrder,
}

impl NarrativeMediaDeltaPatchFilter {
    /// 创建默认空筛选器。
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// 判断是否未启用任何过滤条件（忽略排序选项）。
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.patch_id_contains.is_none()
            && self.locale.is_none()
            && self.media_category.is_none()
            && self.op_kind.is_none()
            && self.layer_tier.is_none()
            && self.variant_kind.is_none()
            && self.audit_status.is_none()
            && self.min_severity.is_none()
            && self.auditor_contains.is_none()
            && self.tag.is_none()
            && !self.blocking_only
            && !self.missing_ref_only
            && !self.digest_mismatch_only
            && !self.active_only
            && self.min_alert_severity.is_none()
    }

    /// 按补丁 ID 子串筛选。
    #[must_use]
    pub fn with_patch_id_contains(mut self, needle: impl Into<String>) -> Self {
        self.patch_id_contains = Some(needle.into());
        self
    }

    /// 按 BCP-47 语种筛选。
    #[must_use]
    pub fn with_locale(mut self, locale: impl Into<String>) -> Self {
        self.locale = Some(locale.into());
        self
    }

    /// 按媒体类别筛选。
    #[must_use]
    pub const fn with_media_category(mut self, category: NarrativeMediaDeltaCategoryView) -> Self {
        self.media_category = Some(category);
        self
    }

    /// 按变更操作类型筛选。
    #[must_use]
    pub const fn with_op_kind(mut self, op_kind: NarrativeMediaDeltaOpKindView) -> Self {
        self.op_kind = Some(op_kind);
        self
    }

    /// 按资源覆盖层级筛选。
    #[must_use]
    pub const fn with_layer_tier(mut self, layer_tier: NarrativeMediaDeltaLayerTierView) -> Self {
        self.layer_tier = Some(layer_tier);
        self
    }

    /// 按媒体变体类型筛选。
    #[must_use]
    pub const fn with_variant_kind(
        mut self,
        variant_kind: NarrativeMediaDeltaAssetVariantKindView,
    ) -> Self {
        self.variant_kind = Some(variant_kind);
        self
    }

    /// 按预检审计审批状态筛选。
    #[must_use]
    pub const fn with_audit_status(mut self, status: NarrativeMediaDeltaAuditStatusView) -> Self {
        self.audit_status = Some(status);
        self
    }

    /// 按最低快照严重度筛选。
    #[must_use]
    pub const fn with_min_severity(mut self, severity: NarrativeMediaDeltaPatchSeverity) -> Self {
        self.min_severity = Some(severity);
        self
    }

    /// 按审计器名称子串筛选。
    #[must_use]
    pub fn with_auditor_contains(mut self, needle: impl Into<String>) -> Self {
        self.auditor_contains = Some(needle.into());
        self
    }

    /// 按标签筛选。
    #[must_use]
    pub fn with_tag(mut self, tag: impl Into<String>) -> Self {
        self.tag = Some(tag.into());
        self
    }

    /// 仅保留阻断级快照。
    #[must_use]
    pub const fn with_blocking_only(mut self, enabled: bool) -> Self {
        self.blocking_only = enabled;
        self
    }

    /// 仅保留存在缺失/失效媒体引用或非法摘要的快照与条目。
    #[must_use]
    pub const fn with_missing_ref_only(mut self, enabled: bool) -> Self {
        self.missing_ref_only = enabled;
        self
    }

    /// 仅保留双层 BLAKE3 摘要篡改的快照。
    #[must_use]
    pub const fn with_digest_mismatch_only(mut self, enabled: bool) -> Self {
        self.digest_mismatch_only = enabled;
        self
    }

    /// 仅保留当前激活快照。
    #[must_use]
    pub const fn with_active_only(mut self, enabled: bool) -> Self {
        self.active_only = enabled;
        self
    }

    /// 按最低告警严重度筛选告警列表。
    #[must_use]
    pub const fn with_min_alert_severity(
        mut self,
        severity: NarrativeMediaDeltaPatchSeverity,
    ) -> Self {
        self.min_alert_severity = Some(severity);
        self
    }

    /// 设置快照列表排序方式。
    #[must_use]
    pub const fn with_snapshot_sort(mut self, sort: NarrativeMediaDeltaPatchSortOrder) -> Self {
        self.snapshot_sort = sort;
        self
    }

    /// 设置媒体增量条目排序方式。
    #[must_use]
    pub const fn with_entry_sort(mut self, sort: NarrativeMediaDeltaEntrySortOrder) -> Self {
        self.entry_sort = sort;
        self
    }
}

/// 统一投影后的单条叙事媒体增量记录（涵盖语音、字幕与媒体变体）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NarrativeMediaDeltaEntryRow {
    /// 媒体类别（语音/字幕/媒体变体）。
    pub category: NarrativeMediaDeltaCategoryView,
    /// 目标标识（`line_id` 或 `variant_id`）。
    pub target_id: String,
    /// BCP-47 语种标识。
    pub locale: String,
    /// 增量操作类型。
    pub op_kind: NarrativeMediaDeltaOpKindView,
    /// 覆盖层级（字幕轨无层级时为 `None`）。
    pub layer_tier: Option<NarrativeMediaDeltaLayerTierView>,
    /// 媒体变体类型（仅 `AssetVariant` 时为 `Some`）。
    pub variant_kind: Option<NarrativeMediaDeltaAssetVariantKindView>,
    /// 变更前媒体引用（路径或字幕键）。
    pub previous_ref: Option<String>,
    /// 变更后媒体引用（路径或字幕键）。
    pub next_ref: Option<String>,
    /// 变更前内容 BLAKE3 摘要。
    pub previous_digest_hex: Option<String>,
    /// 变更后内容 BLAKE3 摘要。
    pub next_digest_hex: Option<String>,
    /// 变更前字节大小。
    pub previous_byte_len: u64,
    /// 变更后字节大小。
    pub next_byte_len: u64,
    /// 净字节变化量（`next - prev`）。
    pub net_byte_delta: i64,
    /// 变更前时长（毫秒）。
    pub previous_duration_ms: u64,
    /// 变更后时长（毫秒）。
    pub next_duration_ms: u64,
    /// 净时长变化量（毫秒）。
    pub net_duration_delta_ms: i64,
    /// 是否缺失必需媒体引用或引用路径非法。
    pub has_missing_media_ref: bool,
    /// 是否存在非法或缺失的内容摘要格式。
    pub has_invalid_digest: bool,
}

/// 分语种覆盖率与增量汇总行。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NarrativeMediaLocaleCoverageRow {
    /// BCP-47 语种标识。
    pub locale: String,
    /// 目标清单中该语种的叙事台词总数。
    pub total_lines: u32,
    /// 已覆盖语音轨的台词数。
    pub voiceover_covered_lines: u32,
    /// 已覆盖字幕轨的台词数。
    pub subtitle_covered_lines: u32,
    /// 已覆盖立绘/过场变体条目数。
    pub variant_covered_entries: u32,
    /// 语音覆盖率基点（`0..=10_000`）。
    pub voiceover_coverage_bps: u32,
    /// 字幕覆盖率基点（`0..=10_000`）。
    pub subtitle_coverage_bps: u32,
    /// 本次补丁净新增字节数。
    pub net_added_bytes: u64,
    /// 本次补丁净移除字节数。
    pub net_removed_bytes: u64,
    /// 本次补丁净字节差（`net_added - net_removed`）。
    pub net_byte_delta: i64,
    /// 该语种语音增量条目数。
    pub voiceover_delta_count: usize,
    /// 该语种字幕增量条目数。
    pub subtitle_delta_count: usize,
    /// 该语种变体增量条目数。
    pub variant_delta_count: usize,
    /// 该语种缺失/失效媒体引用条目数。
    pub missing_ref_count: usize,
    /// 该语种增量载荷内容指纹。
    pub content_blake3_hex: String,
}

/// 分媒体类别汇总行。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NarrativeMediaCategorySummaryRow {
    /// 媒体类别。
    pub category: NarrativeMediaDeltaCategoryView,
    /// 该类别增量条目总数。
    pub total_count: usize,
    /// 新增条目数。
    pub add_count: usize,
    /// 修改条目数。
    pub modify_count: usize,
    /// 移除条目数。
    pub remove_count: usize,
    /// 缺失/失效媒体引用条目数。
    pub missing_ref_count: usize,
    /// 摘要格式异常条目数。
    pub invalid_digest_count: usize,
    /// 净字节变化总计。
    pub net_byte_delta: i64,
}

/// 预检审计阻断项投影行。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NarrativeMediaAuditFindingRow {
    /// 稳定机器可读诊断码。
    pub code: String,
    /// 关联语种标识。
    pub locale: Option<String>,
    /// 受影响目标标识。
    pub target_id: String,
    /// 详细说明。
    pub detail: String,
}

/// 单版本叙事多语言媒体增量补丁快照投影行。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NarrativeMediaDeltaPatchSnapshotRow {
    /// 快照 Schema 版本号。
    pub schema_version: u32,
    /// 存储层序号。
    pub snapshot_seq: u64,
    /// 逻辑补丁版本号。
    pub logical_patch_version: u64,
    /// 补丁唯一标识。
    pub patch_id: String,
    /// 是否为当前激活快照。
    pub is_active: bool,
    /// 基准默认语种。
    pub base_default_locale: String,
    /// 目标默认语种。
    pub target_default_locale: String,
    /// 基准清单 BLAKE3 指纹。
    pub base_manifest_blake3_hex: String,
    /// 目标清单 BLAKE3 指纹。
    pub target_manifest_blake3_hex: String,
    /// 审计器标识。
    pub auditor: String,
    /// 确定性逻辑审计刻度。
    pub audit_logical_tick: u64,
    /// 预检审计审批状态。
    pub audit_status: NarrativeMediaDeltaAuditStatusView,
    /// 该快照综合最高严重度。
    pub highest_severity: NarrativeMediaDeltaPatchSeverity,
    /// 语音轨增量条目数。
    pub voiceover_delta_count: usize,
    /// 字幕轨增量条目数。
    pub subtitle_delta_count: usize,
    /// 媒体变体增量条目数。
    pub asset_variant_delta_count: usize,
    /// 总增量条目数。
    pub total_delta_count: usize,
    /// 受影响语种数。
    pub affected_locale_count: usize,
    /// 阻断发现数。
    pub blocking_issue_count: usize,
    /// 非阻断告警数。
    pub warning_count: usize,
    /// 缺失/失效媒体引用条目数。
    pub missing_media_ref_count: usize,
    /// 非法媒体摘要条目数。
    pub invalid_digest_count: usize,
    /// 净新增字节总计。
    pub total_net_added_bytes: u64,
    /// 净移除字节总计。
    pub total_net_removed_bytes: u64,
    /// 净字节变化总计。
    pub total_net_byte_delta: i64,
    /// 语种平均语音覆盖率基点（`0..=10_000`）。
    pub avg_voiceover_coverage_bps: u32,
    /// 语种平均字幕覆盖率基点（`0..=10_000`）。
    pub avg_subtitle_coverage_bps: u32,
    /// 语种最低语音覆盖率基点（`0..=10_000`）。
    pub min_voiceover_coverage_bps: u32,
    /// 语种最低字幕覆盖率基点（`0..=10_000`）。
    pub min_subtitle_coverage_bps: u32,
    /// 声明载荷 BLAKE3 摘要。
    pub payload_blake3_hex: String,
    /// 声明信封 BLAKE3 摘要。
    pub content_blake3_hex: String,
    /// 第一层载荷 BLAKE3 校验是否通过。
    pub payload_digest_valid: bool,
    /// 第二层信封 BLAKE3 校验是否通过。
    pub envelope_digest_valid: bool,
    /// 是否存在任意层级 BLAKE3 摘要篡改。
    pub integrity_tampered: bool,
    /// 统一媒体增量条目列表。
    pub entries: Vec<NarrativeMediaDeltaEntryRow>,
    /// 分语种覆盖率与增量汇总列表。
    pub locale_coverage: Vec<NarrativeMediaLocaleCoverageRow>,
    /// 分媒体类别汇总列表。
    pub category_summaries: Vec<NarrativeMediaCategorySummaryRow>,
    /// 阻断项明细列表。
    pub blocking_issues: Vec<NarrativeMediaAuditFindingRow>,
    /// 非阻断告警文本列表。
    pub warnings: Vec<String>,
    /// 自定义标签集合。
    pub tags: BTreeSet<String>,
    /// 自定义键值元数据。
    pub metadata: BTreeMap<String, String>,
}

/// SafeRecover 隔离文件投影行。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NarrativeMediaDeltaPatchQuarantineRow {
    /// 原始文件路径。
    pub original_path: String,
    /// 隔离归档路径。
    pub quarantined_path: String,
    /// 触发隔离的原因描述。
    pub reason: String,
}

/// 叙事多语言媒体增量补丁审计告警条目。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NarrativeMediaDeltaPatchAlert {
    /// 告警类别。
    pub kind: NarrativeMediaDeltaPatchAlertKind,
    /// 告警严重度。
    pub severity: NarrativeMediaDeltaPatchSeverity,
    /// 关联快照序号（全局或恢复告警可为 `None`）。
    pub snapshot_seq: Option<u64>,
    /// 关联补丁 ID。
    pub patch_id: Option<String>,
    /// 关联语种标识。
    pub locale: Option<String>,
    /// 关联目标标识（台词 ID / 变体 ID / 文件路径）。
    pub target_id: Option<String>,
    /// 稳定诊断码。
    pub code: String,
    /// 人类可读告警说明。
    pub message: String,
}

/// 面板顶层健康与基点投影概览。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NarrativeMediaDeltaPatchSummary {
    /// 总体健康状态。
    pub health: NarrativeMediaDeltaPatchHealthStatus,
    /// 输入总快照数。
    pub total_snapshot_count: usize,
    /// 筛选后可见快照数。
    pub visible_snapshot_count: usize,
    /// 当前激活快照序号。
    pub active_snapshot_seq: Option<u64>,
    /// 当前激活补丁 ID。
    pub active_patch_id: Option<String>,
    /// 当前激活快照预检审计状态。
    pub active_audit_status: Option<NarrativeMediaDeltaAuditStatusView>,
    /// 可见快照中的语音增量总数。
    pub total_voiceover_delta_count: usize,
    /// 可见快照中的字幕增量总数。
    pub total_subtitle_delta_count: usize,
    /// 可见快照中的媒体变体增量总数。
    pub total_asset_variant_delta_count: usize,
    /// 可见快照中的总增量条目数。
    pub total_delta_count: usize,
    /// 可见快照涉及的去重语种总数。
    pub distinct_locale_count: usize,
    /// 可见快照阻断级发现总数。
    pub total_blocking_issue_count: usize,
    /// 可见快照缺失/失效媒体引用总数。
    pub total_missing_media_ref_count: usize,
    /// 可见快照非法摘要总数。
    pub total_invalid_digest_count: usize,
    /// 双层 BLAKE3 摘要篡改快照数。
    pub digest_mismatch_snapshot_count: usize,
    /// 审计未通过或待审批的快照数。
    pub unapproved_snapshot_count: usize,
    /// SafeRecover 恢复来源（如有恢复报告）。
    pub recovery_source: Option<NarrativeMediaDeltaPatchRecoverySourceView>,
    /// 隔离损坏文件数。
    pub quarantined_file_count: usize,
    /// 危急告警数。
    pub critical_alert_count: usize,
    /// 错误告警数。
    pub error_alert_count: usize,
    /// 警告告警数。
    pub warning_alert_count: usize,
    /// 信息告警数。
    pub info_alert_count: usize,
    /// 审计通过快照占比基点（`0..=10_000`）。
    pub passed_audit_bps: u32,
    /// 双层摘要完整快照占比基点（`0..=10_000`）。
    pub digest_verified_bps: u32,
    /// 风险暴露基点（基于阻断/篡改/缺失引用快照占比，`0..=10_000`）。
    pub risk_exposure_bps: u32,
    /// 激活快照平均语音覆盖率基点（`0..=10_000`）。
    pub active_voiceover_coverage_bps: u32,
    /// 激活快照平均字幕覆盖率基点（`0..=10_000`）。
    pub active_subtitle_coverage_bps: u32,
    /// 跨可见快照聚合的分媒体类别汇总。
    pub category_summaries: Vec<NarrativeMediaCategorySummaryRow>,
    /// 跨可见快照聚合的分语种增量与覆盖率汇总。
    pub locale_summaries: Vec<NarrativeMediaLocaleCoverageRow>,
}

/// 两个版本之间的单条媒体增量差异行。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NarrativeMediaDeltaEntryDiffRow {
    /// 媒体类别。
    pub category: NarrativeMediaDeltaCategoryView,
    /// 目标标识（`line_id` 或 `variant_id`）。
    pub target_id: String,
    /// BCP-47 语种标识。
    pub locale: String,
    /// 差异类型。
    pub diff_kind: NarrativeMediaDeltaPatchDiffKindView,
    /// 基准版本操作类型。
    pub before_op: Option<NarrativeMediaDeltaOpKindView>,
    /// 目标版本操作类型。
    pub after_op: Option<NarrativeMediaDeltaOpKindView>,
    /// 基准版本净字节差。
    pub before_net_byte_delta: Option<i64>,
    /// 目标版本净字节差。
    pub after_net_byte_delta: Option<i64>,
    /// 缺失媒体引用状态是否新引入。
    pub missing_ref_introduced: bool,
    /// 缺失媒体引用状态是否已修复。
    pub missing_ref_resolved: bool,
}

/// 两个版本之间的单语种覆盖率差异行。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NarrativeMediaLocaleCoverageDiffRow {
    /// BCP-47 语种标识。
    pub locale: String,
    /// 差异类型。
    pub diff_kind: NarrativeMediaDeltaPatchDiffKindView,
    /// 基准语音覆盖率基点。
    pub before_voiceover_coverage_bps: Option<u32>,
    /// 目标语音覆盖率基点。
    pub after_voiceover_coverage_bps: Option<u32>,
    /// 语音覆盖率基点变化量（`after - before`）。
    pub voiceover_coverage_bps_delta: i32,
    /// 基准字幕覆盖率基点。
    pub before_subtitle_coverage_bps: Option<u32>,
    /// 目标字幕覆盖率基点。
    pub after_subtitle_coverage_bps: Option<u32>,
    /// 字幕覆盖率基点变化量（`after - before`）。
    pub subtitle_coverage_bps_delta: i32,
    /// 变体覆盖条目数变化量（`after - before`）。
    pub variant_covered_entries_delta: i32,
}

/// 两个版本之间的风险跃迁评估。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NarrativeMediaDeltaRiskTransitionRow {
    /// 基准预检审计状态。
    pub before_audit_status: NarrativeMediaDeltaAuditStatusView,
    /// 目标预检审计状态。
    pub after_audit_status: NarrativeMediaDeltaAuditStatusView,
    /// 基准最高严重度。
    pub before_severity: NarrativeMediaDeltaPatchSeverity,
    /// 目标最高严重度。
    pub after_severity: NarrativeMediaDeltaPatchSeverity,
    /// 风险跃迁方向。
    pub risk_transition: NarrativeMediaDeltaRiskTransitionKind,
    /// 阻断项数量变化（`after - before`）。
    pub blocking_issue_delta: i64,
    /// 缺失媒体引用数量变化（`after - before`）。
    pub missing_ref_delta: i64,
    /// 非法摘要数量变化（`after - before`）。
    pub invalid_digest_delta: i64,
    /// 是否新引入双层 BLAKE3 篡改。
    pub tampered_introduced: bool,
    /// 是否修复双层 BLAKE3 篡改。
    pub tampered_resolved: bool,
}

/// 任意两版叙事多语言媒体增量补丁快照的结构化版本差异。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NarrativeMediaDeltaPatchVersionDiff {
    /// 基准快照序号。
    pub before_seq: u64,
    /// 目标快照序号。
    pub after_seq: u64,
    /// 基准逻辑补丁版本号。
    pub before_logical_patch_version: u64,
    /// 目标逻辑补丁版本号。
    pub after_logical_patch_version: u64,
    /// 基准补丁 ID。
    pub before_patch_id: String,
    /// 目标补丁 ID。
    pub after_patch_id: String,
    /// 基准清单指纹是否变化。
    pub base_manifest_changed: bool,
    /// 目标清单指纹是否变化。
    pub target_manifest_changed: bool,
    /// 默认语种是否变化。
    pub default_locale_changed: bool,
    /// 风险跃迁诊断。
    pub risk_transition: NarrativeMediaDeltaRiskTransitionRow,
    /// 媒体增量条目差异列表。
    pub entry_diffs: Vec<NarrativeMediaDeltaEntryDiffRow>,
    /// 语种覆盖率差异列表。
    pub locale_coverage_diffs: Vec<NarrativeMediaLocaleCoverageDiffRow>,
    /// 新增标签集合。
    pub added_tags: BTreeSet<String>,
    /// 移除标签集合。
    pub removed_tags: BTreeSet<String>,
    /// 变更的元数据键集合。
    pub changed_metadata_keys: BTreeSet<String>,
    /// 差异报告确定性域分离 BLAKE3 十六进制摘要。
    pub diff_digest_blake3_hex: String,
}

impl NarrativeMediaDeltaPatchVersionDiff {
    /// 判断两版之间是否存在任何语义差异。
    #[must_use]
    pub fn is_empty(&self) -> bool {
        !self.base_manifest_changed
            && !self.target_manifest_changed
            && !self.default_locale_changed
            && self.risk_transition.before_audit_status == self.risk_transition.after_audit_status
            && self.risk_transition.before_severity == self.risk_transition.after_severity
            && self.risk_transition.blocking_issue_delta == 0
            && self.risk_transition.missing_ref_delta == 0
            && self.risk_transition.invalid_digest_delta == 0
            && !self.risk_transition.tampered_introduced
            && !self.risk_transition.tampered_resolved
            && self.entry_diffs.is_empty()
            && self.locale_coverage_diffs.is_empty()
            && self.added_tags.is_empty()
            && self.removed_tags.is_empty()
            && self.changed_metadata_keys.is_empty()
    }

    /// 判断目标版本相对基准版本是否出现风险退化。
    #[must_use]
    pub const fn has_risk_regression(&self) -> bool {
        matches!(
            self.risk_transition.risk_transition,
            NarrativeMediaDeltaRiskTransitionKind::Regressed
        )
    }
}

/// 叙事多语言媒体增量补丁审计无头检视面板完整快照。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NarrativeMediaDeltaPatchPanelSnapshot {
    /// 面板快照 Schema 版本号。
    pub schema_version: u32,
    /// 顶层健康概览与基点汇总。
    pub summary: NarrativeMediaDeltaPatchSummary,
    /// 当前生效的筛选与排序条件。
    pub filter: NarrativeMediaDeltaPatchFilter,
    /// 筛选并确定性排序后的补丁快照行列表。
    pub snapshots: Vec<NarrativeMediaDeltaPatchSnapshotRow>,
    /// SafeRecover 隔离损坏文件列表。
    pub quarantined_files: Vec<NarrativeMediaDeltaPatchQuarantineRow>,
    /// 筛选并确定性排序后的审计告警列表。
    pub alerts: Vec<NarrativeMediaDeltaPatchAlert>,
    /// 可选的两版补丁快照差异对比结果。
    pub version_diff: Option<NarrativeMediaDeltaPatchVersionDiff>,
    /// 域分离确定性 BLAKE3 状态哈希（64 位小写十六进制）。
    pub state_hash_blake3_hex: String,
}

impl NarrativeMediaDeltaPatchPanelSnapshot {
    /// 计算域分离 BLAKE3 状态哈希并写入复用缓冲 `out`。
    pub fn compute_state_hash_into(&self, out: &mut String) {
        out.clear();
        let digest = compute_panel_state_hash_bytes(self);
        write_hex_into(out, &digest);
    }

    /// 计算域分离 BLAKE3 状态哈希字符串。
    #[must_use]
    pub fn compute_state_hash(&self) -> String {
        let mut out = String::with_capacity(64);
        self.compute_state_hash_into(&mut out);
        out
    }

    /// 校验当前 `state_hash_blake3_hex` 是否与内容重算结果一致。
    #[must_use]
    pub fn verify_state_hash(&self) -> bool {
        self.state_hash_blake3_hex == self.compute_state_hash()
    }

    /// 基于当前快照派生新的筛选与排序视图，并重新计算概览、告警与状态哈希。
    #[must_use]
    pub fn filtered(&self, filter: &NarrativeMediaDeltaPatchFilter) -> Self {
        let mut visible_snapshots: Vec<NarrativeMediaDeltaPatchSnapshotRow> = self
            .snapshots
            .iter()
            .filter_map(|row| filter_snapshot_row(row, filter))
            .collect();
        sort_snapshot_rows(&mut visible_snapshots, filter.snapshot_sort);

        let visible_seqs: BTreeSet<u64> = visible_snapshots
            .iter()
            .map(|row| row.snapshot_seq)
            .collect();
        let mut alerts: Vec<NarrativeMediaDeltaPatchAlert> = self
            .alerts
            .iter()
            .filter(|alert| alert_matches_filter(alert, filter, &visible_seqs))
            .cloned()
            .collect();
        sort_alerts(&mut alerts);

        let summary = build_summary(
            self.summary.total_snapshot_count,
            &visible_snapshots,
            self.summary.active_snapshot_seq,
            self.summary.recovery_source,
            self.quarantined_files.len(),
            &alerts,
        );

        let mut next = Self {
            schema_version: self.schema_version,
            summary,
            filter: filter.clone(),
            snapshots: visible_snapshots,
            quarantined_files: self.quarantined_files.clone(),
            alerts,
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
            "[NarrativeMediaDeltaPatchPanel] health={} snapshots={}/{} active_seq={} patch={} audit={}",
            s.health.as_str(),
            s.visible_snapshot_count,
            s.total_snapshot_count,
            s.active_snapshot_seq
                .map_or_else(|| "none".to_owned(), |seq| seq.to_string()),
            s.active_patch_id.as_deref().unwrap_or("none"),
            s.active_audit_status
                .map_or("none", NarrativeMediaDeltaAuditStatusView::as_str),
        );
        let _ = writeln!(
            out,
            "deltas={} (vo={} sub={} var={}) locales={} blocking={} missing_ref={} invalid_digest={} tampered={} quarantined={}",
            s.total_delta_count,
            s.total_voiceover_delta_count,
            s.total_subtitle_delta_count,
            s.total_asset_variant_delta_count,
            s.distinct_locale_count,
            s.total_blocking_issue_count,
            s.total_missing_media_ref_count,
            s.total_invalid_digest_count,
            s.digest_mismatch_snapshot_count,
            s.quarantined_file_count,
        );
        let _ = writeln!(
            out,
            "alerts: critical={} error={} warning={} info={} | passed_bps={} verified_bps={} risk_bps={} vo_cov_bps={} sub_cov_bps={}",
            s.critical_alert_count,
            s.error_alert_count,
            s.warning_alert_count,
            s.info_alert_count,
            s.passed_audit_bps,
            s.digest_verified_bps,
            s.risk_exposure_bps,
            s.active_voiceover_coverage_bps,
            s.active_subtitle_coverage_bps,
        );
        if let Some(diff) = &self.version_diff {
            let _ = writeln!(
                out,
                "diff: seq {}({}) -> {}({}) audit={}->{}({}) regression={} entry_diffs={} locale_diffs={}",
                diff.before_seq,
                diff.before_patch_id,
                diff.after_seq,
                diff.after_patch_id,
                diff.risk_transition.before_audit_status.as_str(),
                diff.risk_transition.after_audit_status.as_str(),
                diff.risk_transition.risk_transition.as_str(),
                diff.has_risk_regression(),
                diff.entry_diffs.len(),
                diff.locale_coverage_diffs.len(),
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

/// 叙事多语言媒体增量补丁审计无头检视面板控制器。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeMediaDeltaPatchPanel {
    unfiltered: NarrativeMediaDeltaPatchPanelSnapshot,
    current: NarrativeMediaDeltaPatchPanelSnapshot,
}

impl NarrativeMediaDeltaPatchPanel {
    /// 从输入与筛选条件直接投影出面板快照。
    #[must_use]
    pub fn project(
        input: &NarrativeMediaDeltaPatchPanelInput,
        filter: &NarrativeMediaDeltaPatchFilter,
    ) -> NarrativeMediaDeltaPatchPanelSnapshot {
        let unfiltered = project_unfiltered_snapshot(input);
        if filter.is_empty()
            && filter.snapshot_sort == NarrativeMediaDeltaPatchSortOrder::SequenceDesc
            && filter.entry_sort == NarrativeMediaDeltaEntrySortOrder::CategoryThenKeyAsc
        {
            unfiltered
        } else {
            unfiltered.filtered(filter)
        }
    }

    /// 从输入构建面板控制器（默认无筛选）。
    #[must_use]
    pub fn from_input(input: &NarrativeMediaDeltaPatchPanelInput) -> Self {
        let unfiltered = project_unfiltered_snapshot(input);
        Self {
            current: unfiltered.clone(),
            unfiltered,
        }
    }

    /// 获取当前生效快照（已应用筛选、排序与版本对比）。
    #[must_use]
    pub const fn snapshot(&self) -> &NarrativeMediaDeltaPatchPanelSnapshot {
        &self.current
    }

    /// 获取未筛选全量快照。
    #[must_use]
    pub const fn unfiltered_snapshot(&self) -> &NarrativeMediaDeltaPatchPanelSnapshot {
        &self.unfiltered
    }

    /// 获取当前筛选条件。
    #[must_use]
    pub const fn filter(&self) -> &NarrativeMediaDeltaPatchFilter {
        &self.current.filter
    }

    /// 应用新的多维筛选与排序条件并返回更新后的快照引用。
    pub fn apply_filter(
        &mut self,
        filter: NarrativeMediaDeltaPatchFilter,
    ) -> &NarrativeMediaDeltaPatchPanelSnapshot {
        let existing_diff = self.current.version_diff.clone();
        let mut next = self.unfiltered.filtered(&filter);
        if next.version_diff != existing_diff {
            next.version_diff = existing_diff;
            next.state_hash_blake3_hex = next.compute_state_hash();
        }
        self.current = next;
        &self.current
    }

    /// 重置为默认无筛选视图。
    pub fn reset_filter(&mut self) -> &NarrativeMediaDeltaPatchPanelSnapshot {
        self.apply_filter(NarrativeMediaDeltaPatchFilter::default())
    }

    /// 按快照序号对比任意两版补丁快照（基于未筛选全量集合）。
    #[must_use]
    pub fn compare_versions(
        &self,
        before_seq: u64,
        after_seq: u64,
    ) -> Option<NarrativeMediaDeltaPatchVersionDiff> {
        let before = self
            .unfiltered
            .snapshots
            .iter()
            .find(|row| row.snapshot_seq == before_seq)?;
        let after = self
            .unfiltered
            .snapshots
            .iter()
            .find(|row| row.snapshot_seq == after_seq)?;
        Some(diff_narrative_media_delta_patch_snapshots(before, after))
    }

    /// 按 `patch_id` 对比任意两版补丁快照（基于未筛选全量集合）。
    #[must_use]
    pub fn compare_patch_ids(
        &self,
        before_patch_id: &str,
        after_patch_id: &str,
    ) -> Option<NarrativeMediaDeltaPatchVersionDiff> {
        let before = self
            .unfiltered
            .snapshots
            .iter()
            .find(|row| row.patch_id == before_patch_id)?;
        let after = self
            .unfiltered
            .snapshots
            .iter()
            .find(|row| row.patch_id == after_patch_id)?;
        Some(diff_narrative_media_delta_patch_snapshots(before, after))
    }

    /// 更新当前面板选中的版本对比对并同步刷新状态哈希。
    pub fn set_compare_pair(
        &mut self,
        before_seq: u64,
        after_seq: u64,
    ) -> Option<&NarrativeMediaDeltaPatchVersionDiff> {
        let diff = self.compare_versions(before_seq, after_seq)?;
        self.current.version_diff = Some(diff);
        self.current.state_hash_blake3_hex = self.current.compute_state_hash();
        self.current.version_diff.as_ref()
    }

    /// 将当前快照规范 LF RON 写入复用缓冲。
    pub fn to_canonical_ron_into(&self, out: &mut String) -> Result<(), InspectorError> {
        self.current.to_canonical_ron_into(out)
    }

    /// 导出当前快照规范 LF RON 字符串。
    pub fn to_canonical_ron(&self) -> Result<String, InspectorError> {
        self.current.to_canonical_ron()
    }

    /// 将当前快照确定性美化 LF JSON 写入复用缓冲。
    pub fn to_deterministic_json_into(&self, out: &mut String) -> Result<(), InspectorError> {
        self.current.to_deterministic_json_into(out)
    }

    /// 导出当前快照确定性美化 LF JSON 字符串。
    pub fn to_deterministic_json(&self) -> Result<String, InspectorError> {
        self.current.to_deterministic_json()
    }

    /// 将当前快照规范紧凑 JSON 写入复用缓冲。
    pub fn to_canonical_json_into(&self, out: &mut String) -> Result<(), InspectorError> {
        self.current.to_canonical_json_into(out)
    }

    /// 导出当前快照规范紧凑 JSON 字符串。
    pub fn to_canonical_json(&self) -> Result<String, InspectorError> {
        self.current.to_canonical_json()
    }

    /// 将一键诊断摘要写入复用缓冲。
    pub fn one_click_diagnostic_summary_into(&self, out: &mut String) {
        self.current.one_click_diagnostic_summary_into(out);
    }

    /// 导出确定性一键诊断摘要。
    #[must_use]
    pub fn one_click_diagnostic_summary(&self) -> String {
        self.current.one_click_diagnostic_summary()
    }
}

/// 计算任意两版叙事多语言媒体增量补丁快照之间的结构化差异与风险跃迁。
#[must_use]
pub fn diff_narrative_media_delta_patch_snapshots(
    before: &NarrativeMediaDeltaPatchSnapshotRow,
    after: &NarrativeMediaDeltaPatchSnapshotRow,
) -> NarrativeMediaDeltaPatchVersionDiff {
    let base_manifest_changed = before.base_manifest_blake3_hex != after.base_manifest_blake3_hex;
    let target_manifest_changed =
        before.target_manifest_blake3_hex != after.target_manifest_blake3_hex;
    let default_locale_changed = before.base_default_locale != after.base_default_locale
        || before.target_default_locale != after.target_default_locale;

    let before_entries: BTreeMap<
        (NarrativeMediaDeltaCategoryView, &str, &str),
        &NarrativeMediaDeltaEntryRow,
    > = before
        .entries
        .iter()
        .map(|entry| {
            (
                (
                    entry.category,
                    entry.target_id.as_str(),
                    entry.locale.as_str(),
                ),
                entry,
            )
        })
        .collect();
    let after_entries: BTreeMap<
        (NarrativeMediaDeltaCategoryView, &str, &str),
        &NarrativeMediaDeltaEntryRow,
    > = after
        .entries
        .iter()
        .map(|entry| {
            (
                (
                    entry.category,
                    entry.target_id.as_str(),
                    entry.locale.as_str(),
                ),
                entry,
            )
        })
        .collect();

    let all_entry_keys: BTreeSet<(NarrativeMediaDeltaCategoryView, &str, &str)> = before_entries
        .keys()
        .chain(after_entries.keys())
        .copied()
        .collect();

    let mut entry_diffs = Vec::new();
    for key in all_entry_keys {
        match (before_entries.get(&key), after_entries.get(&key)) {
            (None, Some(rhs)) => {
                entry_diffs.push(NarrativeMediaDeltaEntryDiffRow {
                    category: rhs.category,
                    target_id: rhs.target_id.clone(),
                    locale: rhs.locale.clone(),
                    diff_kind: NarrativeMediaDeltaPatchDiffKindView::Added,
                    before_op: None,
                    after_op: Some(rhs.op_kind),
                    before_net_byte_delta: None,
                    after_net_byte_delta: Some(rhs.net_byte_delta),
                    missing_ref_introduced: rhs.has_missing_media_ref,
                    missing_ref_resolved: false,
                });
            }
            (Some(lhs), None) => {
                entry_diffs.push(NarrativeMediaDeltaEntryDiffRow {
                    category: lhs.category,
                    target_id: lhs.target_id.clone(),
                    locale: lhs.locale.clone(),
                    diff_kind: NarrativeMediaDeltaPatchDiffKindView::Removed,
                    before_op: Some(lhs.op_kind),
                    after_op: None,
                    before_net_byte_delta: Some(lhs.net_byte_delta),
                    after_net_byte_delta: None,
                    missing_ref_introduced: false,
                    missing_ref_resolved: lhs.has_missing_media_ref,
                });
            }
            (Some(lhs), Some(rhs)) if lhs != rhs => {
                entry_diffs.push(NarrativeMediaDeltaEntryDiffRow {
                    category: rhs.category,
                    target_id: rhs.target_id.clone(),
                    locale: rhs.locale.clone(),
                    diff_kind: NarrativeMediaDeltaPatchDiffKindView::Modified,
                    before_op: Some(lhs.op_kind),
                    after_op: Some(rhs.op_kind),
                    before_net_byte_delta: Some(lhs.net_byte_delta),
                    after_net_byte_delta: Some(rhs.net_byte_delta),
                    missing_ref_introduced: !lhs.has_missing_media_ref && rhs.has_missing_media_ref,
                    missing_ref_resolved: lhs.has_missing_media_ref && !rhs.has_missing_media_ref,
                });
            }
            _ => {}
        }
    }

    let before_locales: BTreeMap<&str, &NarrativeMediaLocaleCoverageRow> = before
        .locale_coverage
        .iter()
        .map(|row| (row.locale.as_str(), row))
        .collect();
    let after_locales: BTreeMap<&str, &NarrativeMediaLocaleCoverageRow> = after
        .locale_coverage
        .iter()
        .map(|row| (row.locale.as_str(), row))
        .collect();
    let all_locales: BTreeSet<&str> = before_locales
        .keys()
        .chain(after_locales.keys())
        .copied()
        .collect();

    let mut locale_coverage_diffs = Vec::new();
    for locale in all_locales {
        match (before_locales.get(locale), after_locales.get(locale)) {
            (None, Some(rhs)) => {
                locale_coverage_diffs.push(NarrativeMediaLocaleCoverageDiffRow {
                    locale: rhs.locale.clone(),
                    diff_kind: NarrativeMediaDeltaPatchDiffKindView::Added,
                    before_voiceover_coverage_bps: None,
                    after_voiceover_coverage_bps: Some(rhs.voiceover_coverage_bps),
                    voiceover_coverage_bps_delta: rhs.voiceover_coverage_bps as i32,
                    before_subtitle_coverage_bps: None,
                    after_subtitle_coverage_bps: Some(rhs.subtitle_coverage_bps),
                    subtitle_coverage_bps_delta: rhs.subtitle_coverage_bps as i32,
                    variant_covered_entries_delta: rhs.variant_covered_entries as i32,
                });
            }
            (Some(lhs), None) => {
                locale_coverage_diffs.push(NarrativeMediaLocaleCoverageDiffRow {
                    locale: lhs.locale.clone(),
                    diff_kind: NarrativeMediaDeltaPatchDiffKindView::Removed,
                    before_voiceover_coverage_bps: Some(lhs.voiceover_coverage_bps),
                    after_voiceover_coverage_bps: None,
                    voiceover_coverage_bps_delta: -(lhs.voiceover_coverage_bps as i32),
                    before_subtitle_coverage_bps: Some(lhs.subtitle_coverage_bps),
                    after_subtitle_coverage_bps: None,
                    subtitle_coverage_bps_delta: -(lhs.subtitle_coverage_bps as i32),
                    variant_covered_entries_delta: -(lhs.variant_covered_entries as i32),
                });
            }
            (Some(lhs), Some(rhs))
                if lhs.voiceover_coverage_bps != rhs.voiceover_coverage_bps
                    || lhs.subtitle_coverage_bps != rhs.subtitle_coverage_bps
                    || lhs.variant_covered_entries != rhs.variant_covered_entries
                    || lhs.content_blake3_hex != rhs.content_blake3_hex =>
            {
                locale_coverage_diffs.push(NarrativeMediaLocaleCoverageDiffRow {
                    locale: rhs.locale.clone(),
                    diff_kind: NarrativeMediaDeltaPatchDiffKindView::Modified,
                    before_voiceover_coverage_bps: Some(lhs.voiceover_coverage_bps),
                    after_voiceover_coverage_bps: Some(rhs.voiceover_coverage_bps),
                    voiceover_coverage_bps_delta: rhs.voiceover_coverage_bps as i32
                        - lhs.voiceover_coverage_bps as i32,
                    before_subtitle_coverage_bps: Some(lhs.subtitle_coverage_bps),
                    after_subtitle_coverage_bps: Some(rhs.subtitle_coverage_bps),
                    subtitle_coverage_bps_delta: rhs.subtitle_coverage_bps as i32
                        - lhs.subtitle_coverage_bps as i32,
                    variant_covered_entries_delta: rhs.variant_covered_entries as i32
                        - lhs.variant_covered_entries as i32,
                });
            }
            _ => {}
        }
    }

    let added_tags: BTreeSet<String> = after.tags.difference(&before.tags).cloned().collect();
    let removed_tags: BTreeSet<String> = before.tags.difference(&after.tags).cloned().collect();
    let mut changed_metadata_keys = BTreeSet::new();
    for key in before.metadata.keys().chain(after.metadata.keys()) {
        if before.metadata.get(key) != after.metadata.get(key) {
            changed_metadata_keys.insert(key.clone());
        }
    }

    let blocking_issue_delta =
        after.blocking_issue_count as i64 - before.blocking_issue_count as i64;
    let missing_ref_delta =
        after.missing_media_ref_count as i64 - before.missing_media_ref_count as i64;
    let invalid_digest_delta =
        after.invalid_digest_count as i64 - before.invalid_digest_count as i64;
    let tampered_introduced = !before.integrity_tampered && after.integrity_tampered;
    let tampered_resolved = before.integrity_tampered && !after.integrity_tampered;

    let risk_transition_kind = if tampered_introduced
        || after.highest_severity.rank() > before.highest_severity.rank()
        || after.audit_status.rank() > before.audit_status.rank()
        || blocking_issue_delta > 0
        || missing_ref_delta > 0
        || invalid_digest_delta > 0
    {
        NarrativeMediaDeltaRiskTransitionKind::Regressed
    } else if tampered_resolved
        || after.highest_severity.rank() < before.highest_severity.rank()
        || after.audit_status.rank() < before.audit_status.rank()
        || blocking_issue_delta < 0
        || missing_ref_delta < 0
        || invalid_digest_delta < 0
    {
        NarrativeMediaDeltaRiskTransitionKind::Improved
    } else {
        NarrativeMediaDeltaRiskTransitionKind::Unchanged
    };

    let risk_transition = NarrativeMediaDeltaRiskTransitionRow {
        before_audit_status: before.audit_status,
        after_audit_status: after.audit_status,
        before_severity: before.highest_severity,
        after_severity: after.highest_severity,
        risk_transition: risk_transition_kind,
        blocking_issue_delta,
        missing_ref_delta,
        invalid_digest_delta,
        tampered_introduced,
        tampered_resolved,
    };

    let mut diff = NarrativeMediaDeltaPatchVersionDiff {
        before_seq: before.snapshot_seq,
        after_seq: after.snapshot_seq,
        before_logical_patch_version: before.logical_patch_version,
        after_logical_patch_version: after.logical_patch_version,
        before_patch_id: before.patch_id.clone(),
        after_patch_id: after.patch_id.clone(),
        base_manifest_changed,
        target_manifest_changed,
        default_locale_changed,
        risk_transition,
        entry_diffs,
        locale_coverage_diffs,
        added_tags,
        removed_tags,
        changed_metadata_keys,
        diff_digest_blake3_hex: String::new(),
    };
    diff.diff_digest_blake3_hex = compute_diff_digest_hex(&diff);
    diff
}

fn project_unfiltered_snapshot(
    input: &NarrativeMediaDeltaPatchPanelInput,
) -> NarrativeMediaDeltaPatchPanelSnapshot {
    let mut deduped_by_seq = BTreeMap::<u64, &NarrativeMediaDeltaPatchSnapshotInput>::new();
    for snap in &input.snapshots {
        deduped_by_seq.insert(snap.snapshot_seq, snap);
    }

    let active_snapshot_seq = input
        .active_snapshot_seq
        .filter(|seq| deduped_by_seq.contains_key(seq))
        .or_else(|| deduped_by_seq.keys().next_back().copied());

    let mut patch_id_seqs = BTreeMap::<&str, Vec<u64>>::new();
    for (seq, snap) in &deduped_by_seq {
        patch_id_seqs
            .entry(snap.patch_id.as_str())
            .or_default()
            .push(*seq);
    }

    let mut snapshots = Vec::with_capacity(deduped_by_seq.len());
    let mut alerts = Vec::new();

    for (seq, snap) in &deduped_by_seq {
        let is_active = active_snapshot_seq == Some(*seq);
        let row = project_snapshot_row(snap, is_active);
        collect_snapshot_alerts(&row, &mut alerts);
        snapshots.push(row);
    }

    for (patch_id, seqs) in &patch_id_seqs {
        if seqs.len() > 1 {
            let mut seq_list = String::new();
            for (idx, seq) in seqs.iter().enumerate() {
                if idx > 0 {
                    seq_list.push(',');
                }
                let _ = write!(seq_list, "{seq}");
            }
            alerts.push(NarrativeMediaDeltaPatchAlert {
                kind: NarrativeMediaDeltaPatchAlertKind::DuplicatePatchIdDetected,
                severity: classify_narrative_media_delta_alert_severity(
                    NarrativeMediaDeltaPatchAlertKind::DuplicatePatchIdDetected,
                ),
                snapshot_seq: seqs.last().copied(),
                patch_id: Some((*patch_id).to_owned()),
                locale: None,
                target_id: Some((*patch_id).to_owned()),
                code: "E_NMDP_DUPLICATE_PATCH_ID".to_owned(),
                message: format!("duplicate patch_id `{patch_id}` across sequences [{seq_list}]"),
            });
        }
    }

    if snapshots.is_empty() {
        alerts.push(NarrativeMediaDeltaPatchAlert {
            kind: NarrativeMediaDeltaPatchAlertKind::EmptyStore,
            severity: classify_narrative_media_delta_alert_severity(
                NarrativeMediaDeltaPatchAlertKind::EmptyStore,
            ),
            snapshot_seq: None,
            patch_id: None,
            locale: None,
            target_id: None,
            code: "I_NMDP_EMPTY_STORE".to_owned(),
            message: "narrative media delta patch store has no snapshots".to_owned(),
        });
    }

    if let Some(limit) = input.max_history_retention
        && limit > 0
        && snapshots.len() >= limit
    {
        alerts.push(NarrativeMediaDeltaPatchAlert {
            kind: NarrativeMediaDeltaPatchAlertKind::HistoryRetentionAtLimit,
            severity: classify_narrative_media_delta_alert_severity(
                NarrativeMediaDeltaPatchAlertKind::HistoryRetentionAtLimit,
            ),
            snapshot_seq: active_snapshot_seq,
            patch_id: None,
            locale: None,
            target_id: None,
            code: "W_NMDP_HISTORY_RETENTION_AT_LIMIT".to_owned(),
            message: format!(
                "history snapshot count {} reached retention limit {limit}",
                snapshots.len()
            ),
        });
    }

    let mut quarantined_files = Vec::new();
    let recovery_source = input
        .recovery
        .as_ref()
        .map(|rec| rec.active_recovery_source);

    if let Some(recovery) = &input.recovery {
        for q in &recovery.quarantined_files {
            quarantined_files.push(NarrativeMediaDeltaPatchQuarantineRow {
                original_path: normalize_path_slashes(&q.original_path),
                quarantined_path: normalize_path_slashes(&q.quarantined_path),
                reason: q.reason.clone(),
            });
        }
        quarantined_files.sort_by(|a, b| {
            a.quarantined_path
                .cmp(&b.quarantined_path)
                .then_with(|| a.original_path.cmp(&b.original_path))
                .then_with(|| a.reason.cmp(&b.reason))
        });

        match recovery.active_recovery_source {
            NarrativeMediaDeltaPatchRecoverySourceView::DegradedToEmpty => {
                alerts.push(NarrativeMediaDeltaPatchAlert {
                    kind: NarrativeMediaDeltaPatchAlertKind::RecoveryDegradedToEmpty,
                    severity: classify_narrative_media_delta_alert_severity(
                        NarrativeMediaDeltaPatchAlertKind::RecoveryDegradedToEmpty,
                    ),
                    snapshot_seq: recovery.active_seq,
                    patch_id: None,
                    locale: None,
                    target_id: None,
                    code: "C_NMDP_RECOVERY_DEGRADED_EMPTY".to_owned(),
                    message: "safe recover degraded to empty state after all replicas failed"
                        .to_owned(),
                });
            }
            NarrativeMediaDeltaPatchRecoverySourceView::LatestValidHistory => {
                alerts.push(NarrativeMediaDeltaPatchAlert {
                    kind: NarrativeMediaDeltaPatchAlertKind::RecoveryFromHistoryFallback,
                    severity: classify_narrative_media_delta_alert_severity(
                        NarrativeMediaDeltaPatchAlertKind::RecoveryFromHistoryFallback,
                    ),
                    snapshot_seq: recovery.active_seq,
                    patch_id: None,
                    locale: None,
                    target_id: None,
                    code: "E_NMDP_RECOVERY_HISTORY_FALLBACK".to_owned(),
                    message: format!(
                        "safe recover fell back to latest valid history seq {}",
                        recovery
                            .active_seq
                            .map_or_else(|| "none".to_owned(), |s| s.to_string())
                    ),
                });
            }
            NarrativeMediaDeltaPatchRecoverySourceView::BackupFile => {
                alerts.push(NarrativeMediaDeltaPatchAlert {
                    kind: NarrativeMediaDeltaPatchAlertKind::RecoveryFromBackupFile,
                    severity: classify_narrative_media_delta_alert_severity(
                        NarrativeMediaDeltaPatchAlertKind::RecoveryFromBackupFile,
                    ),
                    snapshot_seq: recovery.active_seq,
                    patch_id: None,
                    locale: None,
                    target_id: None,
                    code: "W_NMDP_RECOVERY_BACKUP_FILE".to_owned(),
                    message: "safe recover restored active snapshot from .bak backup".to_owned(),
                });
            }
            NarrativeMediaDeltaPatchRecoverySourceView::Empty
            | NarrativeMediaDeltaPatchRecoverySourceView::PrimaryIntact => {}
        }

        if !quarantined_files.is_empty() {
            alerts.push(NarrativeMediaDeltaPatchAlert {
                kind: NarrativeMediaDeltaPatchAlertKind::QuarantinedCorruptFiles,
                severity: classify_narrative_media_delta_alert_severity(
                    NarrativeMediaDeltaPatchAlertKind::QuarantinedCorruptFiles,
                ),
                snapshot_seq: recovery.active_seq,
                patch_id: None,
                locale: None,
                target_id: Some(quarantined_files[0].quarantined_path.clone()),
                code: "E_NMDP_QUARANTINED_FILES".to_owned(),
                message: format!(
                    "safe recover quarantined {} corrupt/tampered file(s)",
                    quarantined_files.len()
                ),
            });
        }

        if let Some(limit) = input.max_quarantine_retention
            && limit > 0
            && quarantined_files.len() >= limit
        {
            alerts.push(NarrativeMediaDeltaPatchAlert {
                kind: NarrativeMediaDeltaPatchAlertKind::QuarantineRetentionAtLimit,
                severity: classify_narrative_media_delta_alert_severity(
                    NarrativeMediaDeltaPatchAlertKind::QuarantineRetentionAtLimit,
                ),
                snapshot_seq: recovery.active_seq,
                patch_id: None,
                locale: None,
                target_id: None,
                code: "W_NMDP_QUARANTINE_RETENTION_AT_LIMIT".to_owned(),
                message: format!(
                    "quarantined file count {} reached retention limit {limit}",
                    quarantined_files.len()
                ),
            });
        }
    }

    let filter = NarrativeMediaDeltaPatchFilter::default();
    sort_snapshot_rows(&mut snapshots, filter.snapshot_sort);
    sort_alerts(&mut alerts);

    let version_diff = match (input.compare_before_seq, input.compare_after_seq) {
        (Some(before_seq), Some(after_seq)) => {
            let before = snapshots.iter().find(|row| row.snapshot_seq == before_seq);
            let after = snapshots.iter().find(|row| row.snapshot_seq == after_seq);
            match (before, after) {
                (Some(lhs), Some(rhs)) => {
                    Some(diff_narrative_media_delta_patch_snapshots(lhs, rhs))
                }
                _ => None,
            }
        }
        _ => None,
    };

    let summary = build_summary(
        snapshots.len(),
        &snapshots,
        active_snapshot_seq,
        recovery_source,
        quarantined_files.len(),
        &alerts,
    );

    let mut snapshot = NarrativeMediaDeltaPatchPanelSnapshot {
        schema_version: NARRATIVE_MEDIA_DELTA_PATCH_PANEL_SCHEMA_VERSION,
        summary,
        filter,
        snapshots,
        quarantined_files,
        alerts,
        version_diff,
        state_hash_blake3_hex: String::new(),
    };
    snapshot.state_hash_blake3_hex = snapshot.compute_state_hash();
    snapshot
}

fn project_snapshot_row(
    input: &NarrativeMediaDeltaPatchSnapshotInput,
    is_active: bool,
) -> NarrativeMediaDeltaPatchSnapshotRow {
    let mut entries = Vec::with_capacity(
        input.voiceover_deltas.len()
            + input.subtitle_deltas.len()
            + input.asset_variant_deltas.len(),
    );

    for vo in &input.voiceover_deltas {
        let has_missing_media_ref =
            is_missing_path_ref(vo.op_kind, &vo.previous_audio_path, &vo.next_audio_path);
        let has_invalid_digest = is_invalid_digest_pair(
            vo.op_kind,
            &vo.previous_audio_blake3_hex,
            &vo.next_audio_blake3_hex,
        );
        entries.push(NarrativeMediaDeltaEntryRow {
            category: NarrativeMediaDeltaCategoryView::Voiceover,
            target_id: vo.line_id.clone(),
            locale: vo.locale.clone(),
            op_kind: vo.op_kind,
            layer_tier: Some(vo.layer_tier),
            variant_kind: None,
            previous_ref: vo.previous_audio_path.clone(),
            next_ref: vo.next_audio_path.clone(),
            previous_digest_hex: vo.previous_audio_blake3_hex.clone(),
            next_digest_hex: vo.next_audio_blake3_hex.clone(),
            previous_byte_len: vo.previous_byte_len,
            next_byte_len: vo.next_byte_len,
            net_byte_delta: saturating_u64_diff(vo.next_byte_len, vo.previous_byte_len),
            previous_duration_ms: vo.previous_duration_ms,
            next_duration_ms: vo.next_duration_ms,
            net_duration_delta_ms: saturating_u64_diff(
                vo.next_duration_ms,
                vo.previous_duration_ms,
            ),
            has_missing_media_ref,
            has_invalid_digest,
        });
    }

    for sub in &input.subtitle_deltas {
        let has_missing_media_ref = is_missing_key_ref(
            sub.op_kind,
            &sub.previous_subtitle_key,
            &sub.next_subtitle_key,
        );
        let has_invalid_digest = is_invalid_digest_pair(
            sub.op_kind,
            &sub.previous_text_blake3_hex,
            &sub.next_text_blake3_hex,
        );
        entries.push(NarrativeMediaDeltaEntryRow {
            category: NarrativeMediaDeltaCategoryView::Subtitle,
            target_id: sub.line_id.clone(),
            locale: sub.locale.clone(),
            op_kind: sub.op_kind,
            layer_tier: None,
            variant_kind: None,
            previous_ref: sub.previous_subtitle_key.clone(),
            next_ref: sub.next_subtitle_key.clone(),
            previous_digest_hex: sub.previous_text_blake3_hex.clone(),
            next_digest_hex: sub.next_text_blake3_hex.clone(),
            previous_byte_len: 0,
            next_byte_len: 0,
            net_byte_delta: 0,
            previous_duration_ms: sub.previous_duration_ms,
            next_duration_ms: sub.next_duration_ms,
            net_duration_delta_ms: saturating_u64_diff(
                sub.next_duration_ms,
                sub.previous_duration_ms,
            ),
            has_missing_media_ref,
            has_invalid_digest,
        });
    }

    for var in &input.asset_variant_deltas {
        let has_missing_media_ref =
            is_missing_path_ref(var.op_kind, &var.previous_asset_path, &var.next_asset_path);
        let has_invalid_digest = is_invalid_digest_pair(
            var.op_kind,
            &var.previous_asset_blake3_hex,
            &var.next_asset_blake3_hex,
        );
        entries.push(NarrativeMediaDeltaEntryRow {
            category: NarrativeMediaDeltaCategoryView::AssetVariant,
            target_id: var.variant_id.clone(),
            locale: var.locale.clone(),
            op_kind: var.op_kind,
            layer_tier: Some(var.layer_tier),
            variant_kind: Some(var.variant_kind),
            previous_ref: var.previous_asset_path.clone(),
            next_ref: var.next_asset_path.clone(),
            previous_digest_hex: var.previous_asset_blake3_hex.clone(),
            next_digest_hex: var.next_asset_blake3_hex.clone(),
            previous_byte_len: var.previous_byte_len,
            next_byte_len: var.next_byte_len,
            net_byte_delta: saturating_u64_diff(var.next_byte_len, var.previous_byte_len),
            previous_duration_ms: 0,
            next_duration_ms: 0,
            net_duration_delta_ms: 0,
            has_missing_media_ref,
            has_invalid_digest,
        });
    }

    sort_entries(
        &mut entries,
        NarrativeMediaDeltaEntrySortOrder::CategoryThenKeyAsc,
    );

    let mut per_locale_counts = BTreeMap::<&str, (usize, usize, usize, usize)>::new();
    for entry in &entries {
        let counts = per_locale_counts.entry(entry.locale.as_str()).or_default();
        match entry.category {
            NarrativeMediaDeltaCategoryView::Voiceover => counts.0 += 1,
            NarrativeMediaDeltaCategoryView::Subtitle => counts.1 += 1,
            NarrativeMediaDeltaCategoryView::AssetVariant => counts.2 += 1,
        }
        if entry.has_missing_media_ref {
            counts.3 += 1;
        }
    }

    let mut locale_coverage = Vec::with_capacity(input.locale_coverage.len());
    let mut total_net_added_bytes = 0_u64;
    let mut total_net_removed_bytes = 0_u64;
    let mut sum_vo_bps = 0_u64;
    let mut sum_sub_bps = 0_u64;
    let mut min_vo_bps = NARRATIVE_MEDIA_DELTA_PATCH_PANEL_BPS_SCALE;
    let mut min_sub_bps = NARRATIVE_MEDIA_DELTA_PATCH_PANEL_BPS_SCALE;

    for cov in input.locale_coverage.values() {
        let (vo_cnt, sub_cnt, var_cnt, missing_cnt) = per_locale_counts
            .get(cov.locale.as_str())
            .copied()
            .unwrap_or((0, 0, 0, 0));
        let vo_bps = cov
            .voiceover_coverage_bps
            .min(NARRATIVE_MEDIA_DELTA_PATCH_PANEL_BPS_SCALE);
        let sub_bps = cov
            .subtitle_coverage_bps
            .min(NARRATIVE_MEDIA_DELTA_PATCH_PANEL_BPS_SCALE);
        total_net_added_bytes = total_net_added_bytes.saturating_add(cov.net_added_bytes);
        total_net_removed_bytes = total_net_removed_bytes.saturating_add(cov.net_removed_bytes);
        sum_vo_bps += u64::from(vo_bps);
        sum_sub_bps += u64::from(sub_bps);
        min_vo_bps = min_vo_bps.min(vo_bps);
        min_sub_bps = min_sub_bps.min(sub_bps);
        locale_coverage.push(NarrativeMediaLocaleCoverageRow {
            locale: cov.locale.clone(),
            total_lines: cov.total_lines,
            voiceover_covered_lines: cov.voiceover_covered_lines,
            subtitle_covered_lines: cov.subtitle_covered_lines,
            variant_covered_entries: cov.variant_covered_entries,
            voiceover_coverage_bps: vo_bps,
            subtitle_coverage_bps: sub_bps,
            net_added_bytes: cov.net_added_bytes,
            net_removed_bytes: cov.net_removed_bytes,
            net_byte_delta: saturating_u64_diff(cov.net_added_bytes, cov.net_removed_bytes),
            voiceover_delta_count: vo_cnt,
            subtitle_delta_count: sub_cnt,
            variant_delta_count: var_cnt,
            missing_ref_count: missing_cnt,
            content_blake3_hex: cov.content_blake3_hex.clone(),
        });
    }
    locale_coverage.sort_by(|a, b| a.locale.cmp(&b.locale));

    let (avg_voiceover_coverage_bps, avg_subtitle_coverage_bps, min_vo, min_sub) =
        if locale_coverage.is_empty() {
            (
                NARRATIVE_MEDIA_DELTA_PATCH_PANEL_BPS_SCALE,
                NARRATIVE_MEDIA_DELTA_PATCH_PANEL_BPS_SCALE,
                NARRATIVE_MEDIA_DELTA_PATCH_PANEL_BPS_SCALE,
                NARRATIVE_MEDIA_DELTA_PATCH_PANEL_BPS_SCALE,
            )
        } else {
            let count = locale_coverage.len() as u64;
            (
                (sum_vo_bps / count) as u32,
                (sum_sub_bps / count) as u32,
                min_vo_bps,
                min_sub_bps,
            )
        };

    let category_summaries = build_category_summaries(&entries);

    let mut blocking_issues: Vec<NarrativeMediaAuditFindingRow> = input
        .preflight_audit
        .blocking_issues
        .iter()
        .map(|f| NarrativeMediaAuditFindingRow {
            code: f.code.clone(),
            locale: f.locale.clone(),
            target_id: f.target_id.clone(),
            detail: f.detail.clone(),
        })
        .collect();
    blocking_issues.sort_by(|a, b| {
        a.code
            .cmp(&b.code)
            .then_with(|| a.locale.cmp(&b.locale))
            .then_with(|| a.target_id.cmp(&b.target_id))
            .then_with(|| a.detail.cmp(&b.detail))
    });

    let mut warnings = input.preflight_audit.warnings.clone();
    warnings.sort();

    let payload_digest_valid = match &input.expected_payload_blake3_hex {
        Some(expected) => expected == &input.payload_blake3_hex,
        None => is_valid_blake3_hex(&input.payload_blake3_hex),
    };
    let envelope_digest_valid = match &input.expected_content_blake3_hex {
        Some(expected) => expected == &input.content_blake3_hex,
        None => is_valid_blake3_hex(&input.content_blake3_hex),
    };
    let integrity_tampered = !payload_digest_valid || !envelope_digest_valid;

    let voiceover_delta_count = input.voiceover_deltas.len();
    let subtitle_delta_count = input.subtitle_deltas.len();
    let asset_variant_delta_count = input.asset_variant_deltas.len();
    let total_delta_count = entries.len();
    let missing_media_ref_count = entries
        .iter()
        .filter(|entry| entry.has_missing_media_ref)
        .count();
    let invalid_digest_count = entries
        .iter()
        .filter(|entry| entry.has_invalid_digest)
        .count();

    let blocking_issue_count = blocking_issues
        .len()
        .max(input.preflight_audit.blocking_issue_count as usize);
    let warning_count = warnings
        .len()
        .max(input.preflight_audit.warning_count as usize);

    let mut affected_locales = BTreeSet::<&str>::new();
    for entry in &entries {
        affected_locales.insert(entry.locale.as_str());
    }
    for cov in &locale_coverage {
        affected_locales.insert(cov.locale.as_str());
    }
    let affected_locale_count = affected_locales
        .len()
        .max(input.preflight_audit.affected_locale_count as usize);

    let highest_severity = compute_snapshot_severity(
        input.preflight_audit.audit_status,
        blocking_issue_count,
        missing_media_ref_count,
        invalid_digest_count,
        integrity_tampered,
        warning_count,
        min_vo,
        min_sub,
    );

    NarrativeMediaDeltaPatchSnapshotRow {
        schema_version: input.schema_version,
        snapshot_seq: input.snapshot_seq,
        logical_patch_version: input.logical_patch_version,
        patch_id: input.patch_id.clone(),
        is_active,
        base_default_locale: input.base_default_locale.clone(),
        target_default_locale: input.target_default_locale.clone(),
        base_manifest_blake3_hex: input.base_manifest_blake3_hex.clone(),
        target_manifest_blake3_hex: input.target_manifest_blake3_hex.clone(),
        auditor: input.preflight_audit.auditor.clone(),
        audit_logical_tick: input.preflight_audit.audit_logical_tick,
        audit_status: input.preflight_audit.audit_status,
        highest_severity,
        voiceover_delta_count,
        subtitle_delta_count,
        asset_variant_delta_count,
        total_delta_count,
        affected_locale_count,
        blocking_issue_count,
        warning_count,
        missing_media_ref_count,
        invalid_digest_count,
        total_net_added_bytes,
        total_net_removed_bytes,
        total_net_byte_delta: saturating_u64_diff(total_net_added_bytes, total_net_removed_bytes),
        avg_voiceover_coverage_bps,
        avg_subtitle_coverage_bps,
        min_voiceover_coverage_bps: min_vo,
        min_subtitle_coverage_bps: min_sub,
        payload_blake3_hex: input.payload_blake3_hex.clone(),
        content_blake3_hex: input.content_blake3_hex.clone(),
        payload_digest_valid,
        envelope_digest_valid,
        integrity_tampered,
        entries,
        locale_coverage,
        category_summaries,
        blocking_issues,
        warnings,
        tags: input.tags.clone(),
        metadata: input.metadata.clone(),
    }
}

#[allow(clippy::too_many_arguments)]
fn compute_snapshot_severity(
    audit_status: NarrativeMediaDeltaAuditStatusView,
    blocking_issue_count: usize,
    missing_media_ref_count: usize,
    invalid_digest_count: usize,
    integrity_tampered: bool,
    warning_count: usize,
    min_vo_bps: u32,
    min_sub_bps: u32,
) -> NarrativeMediaDeltaPatchSeverity {
    let mut severity = classify_narrative_media_audit_severity(audit_status);
    if integrity_tampered || blocking_issue_count > 0 {
        severity = max_severity(severity, NarrativeMediaDeltaPatchSeverity::Critical);
    }
    if missing_media_ref_count > 0 || invalid_digest_count > 0 {
        severity = max_severity(severity, NarrativeMediaDeltaPatchSeverity::Error);
    }
    if warning_count > 0
        || min_vo_bps < NARRATIVE_MEDIA_DELTA_PATCH_PANEL_BPS_SCALE
        || min_sub_bps < NARRATIVE_MEDIA_DELTA_PATCH_PANEL_BPS_SCALE
    {
        severity = max_severity(severity, NarrativeMediaDeltaPatchSeverity::Warning);
    }
    severity
}

fn collect_snapshot_alerts(
    row: &NarrativeMediaDeltaPatchSnapshotRow,
    out: &mut Vec<NarrativeMediaDeltaPatchAlert>,
) {
    if !row.payload_digest_valid {
        out.push(NarrativeMediaDeltaPatchAlert {
            kind: NarrativeMediaDeltaPatchAlertKind::PayloadDigestMismatch,
            severity: classify_narrative_media_delta_alert_severity(
                NarrativeMediaDeltaPatchAlertKind::PayloadDigestMismatch,
            ),
            snapshot_seq: Some(row.snapshot_seq),
            patch_id: Some(row.patch_id.clone()),
            locale: None,
            target_id: Some(row.patch_id.clone()),
            code: "C_NMDP_PAYLOAD_DIGEST_MISMATCH".to_owned(),
            message: format!(
                "snapshot seq={} patch `{}` failed layer-1 payload BLAKE3 verification",
                row.snapshot_seq, row.patch_id
            ),
        });
    }
    if !row.envelope_digest_valid {
        out.push(NarrativeMediaDeltaPatchAlert {
            kind: NarrativeMediaDeltaPatchAlertKind::EnvelopeDigestMismatch,
            severity: classify_narrative_media_delta_alert_severity(
                NarrativeMediaDeltaPatchAlertKind::EnvelopeDigestMismatch,
            ),
            snapshot_seq: Some(row.snapshot_seq),
            patch_id: Some(row.patch_id.clone()),
            locale: None,
            target_id: Some(row.patch_id.clone()),
            code: "C_NMDP_ENVELOPE_DIGEST_MISMATCH".to_owned(),
            message: format!(
                "snapshot seq={} patch `{}` failed layer-2 envelope BLAKE3 verification",
                row.snapshot_seq, row.patch_id
            ),
        });
    }

    match row.audit_status {
        NarrativeMediaDeltaAuditStatusView::Failed => {
            out.push(NarrativeMediaDeltaPatchAlert {
                kind: NarrativeMediaDeltaPatchAlertKind::AuditFailed,
                severity: classify_narrative_media_delta_alert_severity(
                    NarrativeMediaDeltaPatchAlertKind::AuditFailed,
                ),
                snapshot_seq: Some(row.snapshot_seq),
                patch_id: Some(row.patch_id.clone()),
                locale: None,
                target_id: Some(row.patch_id.clone()),
                code: "C_NMDP_AUDIT_FAILED".to_owned(),
                message: format!(
                    "snapshot seq={} patch `{}` preflight audit failed ({} blocking issue(s))",
                    row.snapshot_seq, row.patch_id, row.blocking_issue_count
                ),
            });
        }
        NarrativeMediaDeltaAuditStatusView::Pending => {
            out.push(NarrativeMediaDeltaPatchAlert {
                kind: NarrativeMediaDeltaPatchAlertKind::AuditPending,
                severity: classify_narrative_media_delta_alert_severity(
                    NarrativeMediaDeltaPatchAlertKind::AuditPending,
                ),
                snapshot_seq: Some(row.snapshot_seq),
                patch_id: Some(row.patch_id.clone()),
                locale: None,
                target_id: Some(row.patch_id.clone()),
                code: "W_NMDP_AUDIT_PENDING".to_owned(),
                message: format!(
                    "snapshot seq={} patch `{}` preflight audit is still pending approval",
                    row.snapshot_seq, row.patch_id
                ),
            });
        }
        NarrativeMediaDeltaAuditStatusView::Warning => {
            out.push(NarrativeMediaDeltaPatchAlert {
                kind: NarrativeMediaDeltaPatchAlertKind::AuditWarning,
                severity: classify_narrative_media_delta_alert_severity(
                    NarrativeMediaDeltaPatchAlertKind::AuditWarning,
                ),
                snapshot_seq: Some(row.snapshot_seq),
                patch_id: Some(row.patch_id.clone()),
                locale: None,
                target_id: Some(row.patch_id.clone()),
                code: "W_NMDP_AUDIT_WARNING".to_owned(),
                message: format!(
                    "snapshot seq={} patch `{}` preflight audit completed with {} warning(s)",
                    row.snapshot_seq, row.patch_id, row.warning_count
                ),
            });
        }
        NarrativeMediaDeltaAuditStatusView::Passed => {}
    }

    for finding in &row.blocking_issues {
        out.push(NarrativeMediaDeltaPatchAlert {
            kind: NarrativeMediaDeltaPatchAlertKind::BlockingFindingDetected,
            severity: classify_narrative_media_delta_alert_severity(
                NarrativeMediaDeltaPatchAlertKind::BlockingFindingDetected,
            ),
            snapshot_seq: Some(row.snapshot_seq),
            patch_id: Some(row.patch_id.clone()),
            locale: finding.locale.clone(),
            target_id: Some(finding.target_id.clone()),
            code: finding.code.clone(),
            message: finding.detail.clone(),
        });
    }

    for entry in &row.entries {
        if entry.has_missing_media_ref {
            out.push(NarrativeMediaDeltaPatchAlert {
                kind: NarrativeMediaDeltaPatchAlertKind::MissingMediaReference,
                severity: classify_narrative_media_delta_alert_severity(
                    NarrativeMediaDeltaPatchAlertKind::MissingMediaReference,
                ),
                snapshot_seq: Some(row.snapshot_seq),
                patch_id: Some(row.patch_id.clone()),
                locale: Some(entry.locale.clone()),
                target_id: Some(entry.target_id.clone()),
                code: "E_NMDP_MISSING_MEDIA_REF".to_owned(),
                message: format!(
                    "{} `{}` [{}] op={} has missing or invalid media reference",
                    entry.category.as_str(),
                    entry.target_id,
                    entry.locale,
                    entry.op_kind.as_str()
                ),
            });
        }
        if entry.has_invalid_digest {
            out.push(NarrativeMediaDeltaPatchAlert {
                kind: NarrativeMediaDeltaPatchAlertKind::InvalidMediaDigest,
                severity: classify_narrative_media_delta_alert_severity(
                    NarrativeMediaDeltaPatchAlertKind::InvalidMediaDigest,
                ),
                snapshot_seq: Some(row.snapshot_seq),
                patch_id: Some(row.patch_id.clone()),
                locale: Some(entry.locale.clone()),
                target_id: Some(entry.target_id.clone()),
                code: "E_NMDP_INVALID_MEDIA_DIGEST".to_owned(),
                message: format!(
                    "{} `{}` [{}] op={} has invalid BLAKE3 digest hex",
                    entry.category.as_str(),
                    entry.target_id,
                    entry.locale,
                    entry.op_kind.as_str()
                ),
            });
        }
    }

    for cov in &row.locale_coverage {
        if cov.total_lines > 0
            && (cov.voiceover_coverage_bps < NARRATIVE_MEDIA_DELTA_PATCH_PANEL_BPS_SCALE
                || cov.subtitle_coverage_bps < NARRATIVE_MEDIA_DELTA_PATCH_PANEL_BPS_SCALE)
        {
            out.push(NarrativeMediaDeltaPatchAlert {
                kind: NarrativeMediaDeltaPatchAlertKind::LowLocaleCoverage,
                severity: classify_narrative_media_delta_alert_severity(
                    NarrativeMediaDeltaPatchAlertKind::LowLocaleCoverage,
                ),
                snapshot_seq: Some(row.snapshot_seq),
                patch_id: Some(row.patch_id.clone()),
                locale: Some(cov.locale.clone()),
                target_id: Some(cov.locale.clone()),
                code: "W_NMDP_LOW_LOCALE_COVERAGE".to_owned(),
                message: format!(
                    "locale `{}` coverage vo={}bps sub={}bps ({}/{} vo, {}/{} sub)",
                    cov.locale,
                    cov.voiceover_coverage_bps,
                    cov.subtitle_coverage_bps,
                    cov.voiceover_covered_lines,
                    cov.total_lines,
                    cov.subtitle_covered_lines,
                    cov.total_lines
                ),
            });
        }
    }
}

fn filter_snapshot_row(
    row: &NarrativeMediaDeltaPatchSnapshotRow,
    filter: &NarrativeMediaDeltaPatchFilter,
) -> Option<NarrativeMediaDeltaPatchSnapshotRow> {
    if filter.active_only && !row.is_active {
        return None;
    }
    if let Some(needle) = &filter.patch_id_contains
        && !contains_ascii_ci(&row.patch_id, needle)
    {
        return None;
    }
    if let Some(needle) = &filter.auditor_contains
        && !contains_ascii_ci(&row.auditor, needle)
    {
        return None;
    }
    if let Some(tag) = &filter.tag
        && !row.tags.contains(tag)
    {
        return None;
    }
    if let Some(status) = filter.audit_status
        && row.audit_status != status
    {
        return None;
    }
    if let Some(min_sev) = filter.min_severity
        && row.highest_severity.rank() < min_sev.rank()
    {
        return None;
    }
    if filter.blocking_only
        && row.blocking_issue_count == 0
        && row.audit_status != NarrativeMediaDeltaAuditStatusView::Failed
    {
        return None;
    }
    if filter.digest_mismatch_only && !row.integrity_tampered {
        return None;
    }

    let has_entry_filter = filter.locale.is_some()
        || filter.media_category.is_some()
        || filter.op_kind.is_some()
        || filter.layer_tier.is_some()
        || filter.variant_kind.is_some()
        || filter.missing_ref_only;

    let mut filtered_entries: Vec<NarrativeMediaDeltaEntryRow> = row
        .entries
        .iter()
        .filter(|entry| entry_matches_filter(entry, filter))
        .cloned()
        .collect();
    sort_entries(&mut filtered_entries, filter.entry_sort);

    let filtered_locales: Vec<NarrativeMediaLocaleCoverageRow> = row
        .locale_coverage
        .iter()
        .filter(|cov| match &filter.locale {
            Some(target) => cov.locale.eq_ignore_ascii_case(target),
            None => true,
        })
        .cloned()
        .collect();

    if has_entry_filter {
        let locale_only_match = filter.locale.is_some()
            && filter.media_category.is_none()
            && filter.op_kind.is_none()
            && filter.layer_tier.is_none()
            && filter.variant_kind.is_none()
            && !filter.missing_ref_only
            && !filtered_locales.is_empty();
        if filtered_entries.is_empty() && !locale_only_match {
            return None;
        }
    }

    let mut next = row.clone();
    next.entries = filtered_entries;
    next.locale_coverage = filtered_locales;
    next.category_summaries = build_category_summaries(&next.entries);
    next.voiceover_delta_count = next
        .entries
        .iter()
        .filter(|e| e.category == NarrativeMediaDeltaCategoryView::Voiceover)
        .count();
    next.subtitle_delta_count = next
        .entries
        .iter()
        .filter(|e| e.category == NarrativeMediaDeltaCategoryView::Subtitle)
        .count();
    next.asset_variant_delta_count = next
        .entries
        .iter()
        .filter(|e| e.category == NarrativeMediaDeltaCategoryView::AssetVariant)
        .count();
    next.total_delta_count = next.entries.len();
    next.missing_media_ref_count = next
        .entries
        .iter()
        .filter(|e| e.has_missing_media_ref)
        .count();
    next.invalid_digest_count = next.entries.iter().filter(|e| e.has_invalid_digest).count();
    Some(next)
}

fn entry_matches_filter(
    entry: &NarrativeMediaDeltaEntryRow,
    filter: &NarrativeMediaDeltaPatchFilter,
) -> bool {
    if let Some(locale) = &filter.locale
        && !entry.locale.eq_ignore_ascii_case(locale)
    {
        return false;
    }
    if let Some(category) = filter.media_category
        && entry.category != category
    {
        return false;
    }
    if let Some(op_kind) = filter.op_kind
        && entry.op_kind != op_kind
    {
        return false;
    }
    if let Some(layer_tier) = filter.layer_tier
        && entry.layer_tier != Some(layer_tier)
    {
        return false;
    }
    if let Some(variant_kind) = filter.variant_kind
        && entry.variant_kind != Some(variant_kind)
    {
        return false;
    }
    !(filter.missing_ref_only && !entry.has_missing_media_ref && !entry.has_invalid_digest)
}

fn alert_matches_filter(
    alert: &NarrativeMediaDeltaPatchAlert,
    filter: &NarrativeMediaDeltaPatchFilter,
    visible_seqs: &BTreeSet<u64>,
) -> bool {
    if let Some(min_sev) = filter.min_alert_severity
        && alert.severity.rank() < min_sev.rank()
    {
        return false;
    }
    if let Some(seq) = alert.snapshot_seq
        && !visible_seqs.contains(&seq)
    {
        return false;
    }
    if let Some(locale) = &filter.locale
        && let Some(alert_locale) = &alert.locale
        && !alert_locale.eq_ignore_ascii_case(locale)
    {
        return false;
    }
    true
}

fn build_category_summaries(
    entries: &[NarrativeMediaDeltaEntryRow],
) -> Vec<NarrativeMediaCategorySummaryRow> {
    let mut rows = [
        NarrativeMediaCategorySummaryRow {
            category: NarrativeMediaDeltaCategoryView::Voiceover,
            total_count: 0,
            add_count: 0,
            modify_count: 0,
            remove_count: 0,
            missing_ref_count: 0,
            invalid_digest_count: 0,
            net_byte_delta: 0,
        },
        NarrativeMediaCategorySummaryRow {
            category: NarrativeMediaDeltaCategoryView::Subtitle,
            total_count: 0,
            add_count: 0,
            modify_count: 0,
            remove_count: 0,
            missing_ref_count: 0,
            invalid_digest_count: 0,
            net_byte_delta: 0,
        },
        NarrativeMediaCategorySummaryRow {
            category: NarrativeMediaDeltaCategoryView::AssetVariant,
            total_count: 0,
            add_count: 0,
            modify_count: 0,
            remove_count: 0,
            missing_ref_count: 0,
            invalid_digest_count: 0,
            net_byte_delta: 0,
        },
    ];

    for entry in entries {
        let slot = match entry.category {
            NarrativeMediaDeltaCategoryView::Voiceover => &mut rows[0],
            NarrativeMediaDeltaCategoryView::Subtitle => &mut rows[1],
            NarrativeMediaDeltaCategoryView::AssetVariant => &mut rows[2],
        };
        slot.total_count += 1;
        match entry.op_kind {
            NarrativeMediaDeltaOpKindView::Add => slot.add_count += 1,
            NarrativeMediaDeltaOpKindView::Modify => slot.modify_count += 1,
            NarrativeMediaDeltaOpKindView::Remove => slot.remove_count += 1,
        }
        if entry.has_missing_media_ref {
            slot.missing_ref_count += 1;
        }
        if entry.has_invalid_digest {
            slot.invalid_digest_count += 1;
        }
        slot.net_byte_delta = slot.net_byte_delta.saturating_add(entry.net_byte_delta);
    }

    rows.into_iter().collect()
}

fn build_summary(
    total_snapshot_count: usize,
    visible_snapshots: &[NarrativeMediaDeltaPatchSnapshotRow],
    active_snapshot_seq: Option<u64>,
    recovery_source: Option<NarrativeMediaDeltaPatchRecoverySourceView>,
    quarantined_file_count: usize,
    alerts: &[NarrativeMediaDeltaPatchAlert],
) -> NarrativeMediaDeltaPatchSummary {
    let active_row = active_snapshot_seq
        .and_then(|seq| visible_snapshots.iter().find(|r| r.snapshot_seq == seq))
        .or_else(|| visible_snapshots.iter().find(|r| r.is_active));

    let mut total_voiceover_delta_count = 0_usize;
    let mut total_subtitle_delta_count = 0_usize;
    let mut total_asset_variant_delta_count = 0_usize;
    let mut total_delta_count = 0_usize;
    let mut total_blocking_issue_count = 0_usize;
    let mut total_missing_media_ref_count = 0_usize;
    let mut total_invalid_digest_count = 0_usize;
    let mut digest_mismatch_snapshot_count = 0_usize;
    let mut unapproved_snapshot_count = 0_usize;
    let mut passed_snapshot_count = 0_usize;
    let mut verified_snapshot_count = 0_usize;
    let mut risky_snapshot_count = 0_usize;

    let mut distinct_locales = BTreeSet::<String>::new();
    let mut all_entries = Vec::new();
    let mut locale_agg = BTreeMap::<String, NarrativeMediaLocaleCoverageRow>::new();

    for row in visible_snapshots {
        total_voiceover_delta_count += row.voiceover_delta_count;
        total_subtitle_delta_count += row.subtitle_delta_count;
        total_asset_variant_delta_count += row.asset_variant_delta_count;
        total_delta_count += row.total_delta_count;
        total_blocking_issue_count += row.blocking_issue_count;
        total_missing_media_ref_count += row.missing_media_ref_count;
        total_invalid_digest_count += row.invalid_digest_count;
        if row.integrity_tampered {
            digest_mismatch_snapshot_count += 1;
        } else {
            verified_snapshot_count += 1;
        }
        if row.audit_status == NarrativeMediaDeltaAuditStatusView::Passed {
            passed_snapshot_count += 1;
        }
        if matches!(
            row.audit_status,
            NarrativeMediaDeltaAuditStatusView::Pending
                | NarrativeMediaDeltaAuditStatusView::Failed
        ) {
            unapproved_snapshot_count += 1;
        }
        if row.integrity_tampered
            || row.blocking_issue_count > 0
            || row.missing_media_ref_count > 0
            || row.invalid_digest_count > 0
            || row.audit_status == NarrativeMediaDeltaAuditStatusView::Failed
        {
            risky_snapshot_count += 1;
        }

        for entry in &row.entries {
            distinct_locales.insert(entry.locale.clone());
            all_entries.push(entry.clone());
        }
        for cov in &row.locale_coverage {
            distinct_locales.insert(cov.locale.clone());
            locale_agg
                .entry(cov.locale.clone())
                .and_modify(|acc| {
                    acc.total_lines = acc.total_lines.max(cov.total_lines);
                    acc.voiceover_covered_lines =
                        acc.voiceover_covered_lines.max(cov.voiceover_covered_lines);
                    acc.subtitle_covered_lines =
                        acc.subtitle_covered_lines.max(cov.subtitle_covered_lines);
                    acc.variant_covered_entries =
                        acc.variant_covered_entries.max(cov.variant_covered_entries);
                    acc.voiceover_coverage_bps =
                        acc.voiceover_coverage_bps.min(cov.voiceover_coverage_bps);
                    acc.subtitle_coverage_bps =
                        acc.subtitle_coverage_bps.min(cov.subtitle_coverage_bps);
                    acc.net_added_bytes = acc.net_added_bytes.saturating_add(cov.net_added_bytes);
                    acc.net_removed_bytes =
                        acc.net_removed_bytes.saturating_add(cov.net_removed_bytes);
                    acc.net_byte_delta =
                        saturating_u64_diff(acc.net_added_bytes, acc.net_removed_bytes);
                    acc.voiceover_delta_count += cov.voiceover_delta_count;
                    acc.subtitle_delta_count += cov.subtitle_delta_count;
                    acc.variant_delta_count += cov.variant_delta_count;
                    acc.missing_ref_count += cov.missing_ref_count;
                })
                .or_insert_with(|| cov.clone());
        }
    }

    let mut critical_alert_count = 0_usize;
    let mut error_alert_count = 0_usize;
    let mut warning_alert_count = 0_usize;
    let mut info_alert_count = 0_usize;
    for alert in alerts {
        match alert.severity {
            NarrativeMediaDeltaPatchSeverity::Critical => critical_alert_count += 1,
            NarrativeMediaDeltaPatchSeverity::Error => error_alert_count += 1,
            NarrativeMediaDeltaPatchSeverity::Warning => warning_alert_count += 1,
            NarrativeMediaDeltaPatchSeverity::Info => info_alert_count += 1,
        }
    }

    let health = if critical_alert_count > 0 || error_alert_count > 0 {
        NarrativeMediaDeltaPatchHealthStatus::Critical
    } else if warning_alert_count > 0 {
        NarrativeMediaDeltaPatchHealthStatus::Warning
    } else {
        NarrativeMediaDeltaPatchHealthStatus::Healthy
    };

    let visible_count = visible_snapshots.len();
    let passed_audit_bps = ratio_bps(passed_snapshot_count, visible_count);
    let digest_verified_bps = ratio_bps(verified_snapshot_count, visible_count);
    let risk_exposure_bps = if visible_count == 0 {
        0
    } else {
        ratio_bps(risky_snapshot_count, visible_count)
    };

    let active_voiceover_coverage_bps = active_row
        .map_or(NARRATIVE_MEDIA_DELTA_PATCH_PANEL_BPS_SCALE, |row| {
            row.avg_voiceover_coverage_bps
        });
    let active_subtitle_coverage_bps = active_row
        .map_or(NARRATIVE_MEDIA_DELTA_PATCH_PANEL_BPS_SCALE, |row| {
            row.avg_subtitle_coverage_bps
        });

    NarrativeMediaDeltaPatchSummary {
        health,
        total_snapshot_count,
        visible_snapshot_count: visible_count,
        active_snapshot_seq,
        active_patch_id: active_row.map(|row| row.patch_id.clone()),
        active_audit_status: active_row.map(|row| row.audit_status),
        total_voiceover_delta_count,
        total_subtitle_delta_count,
        total_asset_variant_delta_count,
        total_delta_count,
        distinct_locale_count: distinct_locales.len(),
        total_blocking_issue_count,
        total_missing_media_ref_count,
        total_invalid_digest_count,
        digest_mismatch_snapshot_count,
        unapproved_snapshot_count,
        recovery_source,
        quarantined_file_count,
        critical_alert_count,
        error_alert_count,
        warning_alert_count,
        info_alert_count,
        passed_audit_bps,
        digest_verified_bps,
        risk_exposure_bps,
        active_voiceover_coverage_bps,
        active_subtitle_coverage_bps,
        category_summaries: build_category_summaries(&all_entries),
        locale_summaries: locale_agg.into_values().collect(),
    }
}

fn sort_snapshot_rows(
    rows: &mut [NarrativeMediaDeltaPatchSnapshotRow],
    order: NarrativeMediaDeltaPatchSortOrder,
) {
    rows.sort_by(|a, b| match order {
        NarrativeMediaDeltaPatchSortOrder::SequenceDesc => b
            .snapshot_seq
            .cmp(&a.snapshot_seq)
            .then_with(|| a.patch_id.cmp(&b.patch_id)),
        NarrativeMediaDeltaPatchSortOrder::SequenceAsc => a
            .snapshot_seq
            .cmp(&b.snapshot_seq)
            .then_with(|| a.patch_id.cmp(&b.patch_id)),
        NarrativeMediaDeltaPatchSortOrder::LogicalVersionDesc => b
            .logical_patch_version
            .cmp(&a.logical_patch_version)
            .then_with(|| b.snapshot_seq.cmp(&a.snapshot_seq))
            .then_with(|| a.patch_id.cmp(&b.patch_id)),
        NarrativeMediaDeltaPatchSortOrder::PatchIdAsc => a
            .patch_id
            .cmp(&b.patch_id)
            .then_with(|| b.snapshot_seq.cmp(&a.snapshot_seq)),
        NarrativeMediaDeltaPatchSortOrder::SeverityDesc => b
            .highest_severity
            .rank()
            .cmp(&a.highest_severity.rank())
            .then_with(|| b.blocking_issue_count.cmp(&a.blocking_issue_count))
            .then_with(|| b.snapshot_seq.cmp(&a.snapshot_seq))
            .then_with(|| a.patch_id.cmp(&b.patch_id)),
        NarrativeMediaDeltaPatchSortOrder::BlockingCountDesc => b
            .blocking_issue_count
            .cmp(&a.blocking_issue_count)
            .then_with(|| b.highest_severity.rank().cmp(&a.highest_severity.rank()))
            .then_with(|| b.snapshot_seq.cmp(&a.snapshot_seq))
            .then_with(|| a.patch_id.cmp(&b.patch_id)),
        NarrativeMediaDeltaPatchSortOrder::DeltaCountDesc => b
            .total_delta_count
            .cmp(&a.total_delta_count)
            .then_with(|| b.snapshot_seq.cmp(&a.snapshot_seq))
            .then_with(|| a.patch_id.cmp(&b.patch_id)),
    });
}

fn sort_entries(
    entries: &mut [NarrativeMediaDeltaEntryRow],
    order: NarrativeMediaDeltaEntrySortOrder,
) {
    entries.sort_by(|a, b| match order {
        NarrativeMediaDeltaEntrySortOrder::CategoryThenKeyAsc => a
            .category
            .rank()
            .cmp(&b.category.rank())
            .then_with(|| a.target_id.cmp(&b.target_id))
            .then_with(|| a.locale.cmp(&b.locale))
            .then_with(|| a.op_kind.rank().cmp(&b.op_kind.rank())),
        NarrativeMediaDeltaEntrySortOrder::LocaleThenKeyAsc => a
            .locale
            .cmp(&b.locale)
            .then_with(|| a.category.rank().cmp(&b.category.rank()))
            .then_with(|| a.target_id.cmp(&b.target_id))
            .then_with(|| a.op_kind.rank().cmp(&b.op_kind.rank())),
        NarrativeMediaDeltaEntrySortOrder::OpKindThenKeyAsc => a
            .op_kind
            .rank()
            .cmp(&b.op_kind.rank())
            .then_with(|| a.category.rank().cmp(&b.category.rank()))
            .then_with(|| a.target_id.cmp(&b.target_id))
            .then_with(|| a.locale.cmp(&b.locale)),
        NarrativeMediaDeltaEntrySortOrder::ByteDeltaDesc => b
            .net_byte_delta
            .unsigned_abs()
            .cmp(&a.net_byte_delta.unsigned_abs())
            .then_with(|| a.category.rank().cmp(&b.category.rank()))
            .then_with(|| a.target_id.cmp(&b.target_id))
            .then_with(|| a.locale.cmp(&b.locale)),
        NarrativeMediaDeltaEntrySortOrder::MissingRefFirst => {
            let a_bad = a.has_missing_media_ref || a.has_invalid_digest;
            let b_bad = b.has_missing_media_ref || b.has_invalid_digest;
            b_bad
                .cmp(&a_bad)
                .then_with(|| b.has_missing_media_ref.cmp(&a.has_missing_media_ref))
                .then_with(|| a.category.rank().cmp(&b.category.rank()))
                .then_with(|| a.target_id.cmp(&b.target_id))
                .then_with(|| a.locale.cmp(&b.locale))
        }
    });
}

fn sort_alerts(alerts: &mut [NarrativeMediaDeltaPatchAlert]) {
    alerts.sort_by(|a, b| {
        b.severity
            .rank()
            .cmp(&a.severity.rank())
            .then_with(|| a.snapshot_seq.cmp(&b.snapshot_seq))
            .then_with(|| a.kind.as_str().cmp(b.kind.as_str()))
            .then_with(|| a.locale.cmp(&b.locale))
            .then_with(|| a.target_id.cmp(&b.target_id))
            .then_with(|| a.code.cmp(&b.code))
            .then_with(|| a.message.cmp(&b.message))
    });
}

fn compute_panel_state_hash_bytes(snapshot: &NarrativeMediaDeltaPatchPanelSnapshot) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hash_str(&mut hasher, NARRATIVE_MEDIA_DELTA_PATCH_PANEL_DIGEST_DOMAIN);
    hasher.update(&snapshot.schema_version.to_le_bytes());
    hash_summary(&mut hasher, &snapshot.summary);
    hash_filter(&mut hasher, &snapshot.filter);

    hash_usize(&mut hasher, snapshot.snapshots.len());
    for row in &snapshot.snapshots {
        hash_snapshot_row(&mut hasher, row);
    }

    hash_usize(&mut hasher, snapshot.quarantined_files.len());
    for q in &snapshot.quarantined_files {
        hash_str(&mut hasher, &q.original_path);
        hash_str(&mut hasher, &q.quarantined_path);
        hash_str(&mut hasher, &q.reason);
    }

    hash_usize(&mut hasher, snapshot.alerts.len());
    for alert in &snapshot.alerts {
        hash_str(&mut hasher, alert.kind.as_str());
        hash_str(&mut hasher, alert.severity.as_str());
        hash_opt_u64(&mut hasher, alert.snapshot_seq);
        hash_opt_str(&mut hasher, alert.patch_id.as_deref());
        hash_opt_str(&mut hasher, alert.locale.as_deref());
        hash_opt_str(&mut hasher, alert.target_id.as_deref());
        hash_str(&mut hasher, &alert.code);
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

    *hasher.finalize().as_bytes()
}

fn compute_diff_digest_hex(diff: &NarrativeMediaDeltaPatchVersionDiff) -> String {
    let mut hasher = blake3::Hasher::new();
    hash_str(&mut hasher, NARRATIVE_MEDIA_DELTA_PATCH_DIFF_DIGEST_DOMAIN);
    hasher.update(&diff.before_seq.to_le_bytes());
    hasher.update(&diff.after_seq.to_le_bytes());
    hasher.update(&diff.before_logical_patch_version.to_le_bytes());
    hasher.update(&diff.after_logical_patch_version.to_le_bytes());
    hash_str(&mut hasher, &diff.before_patch_id);
    hash_str(&mut hasher, &diff.after_patch_id);
    hash_bool(&mut hasher, diff.base_manifest_changed);
    hash_bool(&mut hasher, diff.target_manifest_changed);
    hash_bool(&mut hasher, diff.default_locale_changed);

    let rt = &diff.risk_transition;
    hash_str(&mut hasher, rt.before_audit_status.as_str());
    hash_str(&mut hasher, rt.after_audit_status.as_str());
    hash_str(&mut hasher, rt.before_severity.as_str());
    hash_str(&mut hasher, rt.after_severity.as_str());
    hash_str(&mut hasher, rt.risk_transition.as_str());
    hasher.update(&rt.blocking_issue_delta.to_le_bytes());
    hasher.update(&rt.missing_ref_delta.to_le_bytes());
    hasher.update(&rt.invalid_digest_delta.to_le_bytes());
    hash_bool(&mut hasher, rt.tampered_introduced);
    hash_bool(&mut hasher, rt.tampered_resolved);

    hash_usize(&mut hasher, diff.entry_diffs.len());
    for row in &diff.entry_diffs {
        hash_str(&mut hasher, row.category.as_str());
        hash_str(&mut hasher, &row.target_id);
        hash_str(&mut hasher, &row.locale);
        hash_str(&mut hasher, row.diff_kind.as_str());
        hash_opt_str(
            &mut hasher,
            row.before_op.map(NarrativeMediaDeltaOpKindView::as_str),
        );
        hash_opt_str(
            &mut hasher,
            row.after_op.map(NarrativeMediaDeltaOpKindView::as_str),
        );
        hash_opt_i64(&mut hasher, row.before_net_byte_delta);
        hash_opt_i64(&mut hasher, row.after_net_byte_delta);
        hash_bool(&mut hasher, row.missing_ref_introduced);
        hash_bool(&mut hasher, row.missing_ref_resolved);
    }

    hash_usize(&mut hasher, diff.locale_coverage_diffs.len());
    for row in &diff.locale_coverage_diffs {
        hash_str(&mut hasher, &row.locale);
        hash_str(&mut hasher, row.diff_kind.as_str());
        hash_opt_u32(&mut hasher, row.before_voiceover_coverage_bps);
        hash_opt_u32(&mut hasher, row.after_voiceover_coverage_bps);
        hasher.update(&row.voiceover_coverage_bps_delta.to_le_bytes());
        hash_opt_u32(&mut hasher, row.before_subtitle_coverage_bps);
        hash_opt_u32(&mut hasher, row.after_subtitle_coverage_bps);
        hasher.update(&row.subtitle_coverage_bps_delta.to_le_bytes());
        hasher.update(&row.variant_covered_entries_delta.to_le_bytes());
    }

    hash_usize(&mut hasher, diff.added_tags.len());
    for tag in &diff.added_tags {
        hash_str(&mut hasher, tag);
    }
    hash_usize(&mut hasher, diff.removed_tags.len());
    for tag in &diff.removed_tags {
        hash_str(&mut hasher, tag);
    }
    hash_usize(&mut hasher, diff.changed_metadata_keys.len());
    for key in &diff.changed_metadata_keys {
        hash_str(&mut hasher, key);
    }

    let mut hex = String::with_capacity(64);
    write_hex_into(&mut hex, hasher.finalize().as_bytes());
    hex
}

fn hash_summary(hasher: &mut blake3::Hasher, s: &NarrativeMediaDeltaPatchSummary) {
    hash_str(hasher, s.health.as_str());
    hash_usize(hasher, s.total_snapshot_count);
    hash_usize(hasher, s.visible_snapshot_count);
    hash_opt_u64(hasher, s.active_snapshot_seq);
    hash_opt_str(hasher, s.active_patch_id.as_deref());
    hash_opt_str(
        hasher,
        s.active_audit_status
            .map(NarrativeMediaDeltaAuditStatusView::as_str),
    );
    hash_usize(hasher, s.total_voiceover_delta_count);
    hash_usize(hasher, s.total_subtitle_delta_count);
    hash_usize(hasher, s.total_asset_variant_delta_count);
    hash_usize(hasher, s.total_delta_count);
    hash_usize(hasher, s.distinct_locale_count);
    hash_usize(hasher, s.total_blocking_issue_count);
    hash_usize(hasher, s.total_missing_media_ref_count);
    hash_usize(hasher, s.total_invalid_digest_count);
    hash_usize(hasher, s.digest_mismatch_snapshot_count);
    hash_usize(hasher, s.unapproved_snapshot_count);
    hash_opt_str(
        hasher,
        s.recovery_source
            .map(NarrativeMediaDeltaPatchRecoverySourceView::as_str),
    );
    hash_usize(hasher, s.quarantined_file_count);
    hash_usize(hasher, s.critical_alert_count);
    hash_usize(hasher, s.error_alert_count);
    hash_usize(hasher, s.warning_alert_count);
    hash_usize(hasher, s.info_alert_count);
    hasher.update(&s.passed_audit_bps.to_le_bytes());
    hasher.update(&s.digest_verified_bps.to_le_bytes());
    hasher.update(&s.risk_exposure_bps.to_le_bytes());
    hasher.update(&s.active_voiceover_coverage_bps.to_le_bytes());
    hasher.update(&s.active_subtitle_coverage_bps.to_le_bytes());
    hash_category_summaries(hasher, &s.category_summaries);
    hash_locale_coverage_rows(hasher, &s.locale_summaries);
}

fn hash_filter(hasher: &mut blake3::Hasher, f: &NarrativeMediaDeltaPatchFilter) {
    hash_opt_str(hasher, f.patch_id_contains.as_deref());
    hash_opt_str(hasher, f.locale.as_deref());
    hash_opt_str(
        hasher,
        f.media_category
            .map(NarrativeMediaDeltaCategoryView::as_str),
    );
    hash_opt_str(hasher, f.op_kind.map(NarrativeMediaDeltaOpKindView::as_str));
    hash_opt_str(
        hasher,
        f.layer_tier.map(NarrativeMediaDeltaLayerTierView::as_str),
    );
    hash_opt_str(
        hasher,
        f.variant_kind
            .map(NarrativeMediaDeltaAssetVariantKindView::as_str),
    );
    hash_opt_str(
        hasher,
        f.audit_status
            .map(NarrativeMediaDeltaAuditStatusView::as_str),
    );
    hash_opt_str(
        hasher,
        f.min_severity.map(NarrativeMediaDeltaPatchSeverity::as_str),
    );
    hash_opt_str(hasher, f.auditor_contains.as_deref());
    hash_opt_str(hasher, f.tag.as_deref());
    hash_bool(hasher, f.blocking_only);
    hash_bool(hasher, f.missing_ref_only);
    hash_bool(hasher, f.digest_mismatch_only);
    hash_bool(hasher, f.active_only);
    hash_opt_str(
        hasher,
        f.min_alert_severity
            .map(NarrativeMediaDeltaPatchSeverity::as_str),
    );
    hasher.update(&[snapshot_sort_discriminant(f.snapshot_sort)]);
    hasher.update(&[entry_sort_discriminant(f.entry_sort)]);
}

fn hash_snapshot_row(hasher: &mut blake3::Hasher, row: &NarrativeMediaDeltaPatchSnapshotRow) {
    hasher.update(&row.schema_version.to_le_bytes());
    hasher.update(&row.snapshot_seq.to_le_bytes());
    hasher.update(&row.logical_patch_version.to_le_bytes());
    hash_str(hasher, &row.patch_id);
    hash_bool(hasher, row.is_active);
    hash_str(hasher, &row.base_default_locale);
    hash_str(hasher, &row.target_default_locale);
    hash_str(hasher, &row.base_manifest_blake3_hex);
    hash_str(hasher, &row.target_manifest_blake3_hex);
    hash_str(hasher, &row.auditor);
    hasher.update(&row.audit_logical_tick.to_le_bytes());
    hash_str(hasher, row.audit_status.as_str());
    hash_str(hasher, row.highest_severity.as_str());
    hash_usize(hasher, row.voiceover_delta_count);
    hash_usize(hasher, row.subtitle_delta_count);
    hash_usize(hasher, row.asset_variant_delta_count);
    hash_usize(hasher, row.total_delta_count);
    hash_usize(hasher, row.affected_locale_count);
    hash_usize(hasher, row.blocking_issue_count);
    hash_usize(hasher, row.warning_count);
    hash_usize(hasher, row.missing_media_ref_count);
    hash_usize(hasher, row.invalid_digest_count);
    hasher.update(&row.total_net_added_bytes.to_le_bytes());
    hasher.update(&row.total_net_removed_bytes.to_le_bytes());
    hasher.update(&row.total_net_byte_delta.to_le_bytes());
    hasher.update(&row.avg_voiceover_coverage_bps.to_le_bytes());
    hasher.update(&row.avg_subtitle_coverage_bps.to_le_bytes());
    hasher.update(&row.min_voiceover_coverage_bps.to_le_bytes());
    hasher.update(&row.min_subtitle_coverage_bps.to_le_bytes());
    hash_str(hasher, &row.payload_blake3_hex);
    hash_str(hasher, &row.content_blake3_hex);
    hash_bool(hasher, row.payload_digest_valid);
    hash_bool(hasher, row.envelope_digest_valid);
    hash_bool(hasher, row.integrity_tampered);

    hash_usize(hasher, row.entries.len());
    for entry in &row.entries {
        hash_str(hasher, entry.category.as_str());
        hash_str(hasher, &entry.target_id);
        hash_str(hasher, &entry.locale);
        hash_str(hasher, entry.op_kind.as_str());
        hash_opt_str(
            hasher,
            entry
                .layer_tier
                .map(NarrativeMediaDeltaLayerTierView::as_str),
        );
        hash_opt_str(
            hasher,
            entry
                .variant_kind
                .map(NarrativeMediaDeltaAssetVariantKindView::as_str),
        );
        hash_opt_str(hasher, entry.previous_ref.as_deref());
        hash_opt_str(hasher, entry.next_ref.as_deref());
        hash_opt_str(hasher, entry.previous_digest_hex.as_deref());
        hash_opt_str(hasher, entry.next_digest_hex.as_deref());
        hasher.update(&entry.previous_byte_len.to_le_bytes());
        hasher.update(&entry.next_byte_len.to_le_bytes());
        hasher.update(&entry.net_byte_delta.to_le_bytes());
        hasher.update(&entry.previous_duration_ms.to_le_bytes());
        hasher.update(&entry.next_duration_ms.to_le_bytes());
        hasher.update(&entry.net_duration_delta_ms.to_le_bytes());
        hash_bool(hasher, entry.has_missing_media_ref);
        hash_bool(hasher, entry.has_invalid_digest);
    }

    hash_locale_coverage_rows(hasher, &row.locale_coverage);
    hash_category_summaries(hasher, &row.category_summaries);

    hash_usize(hasher, row.blocking_issues.len());
    for finding in &row.blocking_issues {
        hash_str(hasher, &finding.code);
        hash_opt_str(hasher, finding.locale.as_deref());
        hash_str(hasher, &finding.target_id);
        hash_str(hasher, &finding.detail);
    }

    hash_usize(hasher, row.warnings.len());
    for w in &row.warnings {
        hash_str(hasher, w);
    }

    hash_usize(hasher, row.tags.len());
    for tag in &row.tags {
        hash_str(hasher, tag);
    }

    hash_usize(hasher, row.metadata.len());
    for (k, v) in &row.metadata {
        hash_str(hasher, k);
        hash_str(hasher, v);
    }
}

fn hash_category_summaries(hasher: &mut blake3::Hasher, rows: &[NarrativeMediaCategorySummaryRow]) {
    hash_usize(hasher, rows.len());
    for row in rows {
        hash_str(hasher, row.category.as_str());
        hash_usize(hasher, row.total_count);
        hash_usize(hasher, row.add_count);
        hash_usize(hasher, row.modify_count);
        hash_usize(hasher, row.remove_count);
        hash_usize(hasher, row.missing_ref_count);
        hash_usize(hasher, row.invalid_digest_count);
        hasher.update(&row.net_byte_delta.to_le_bytes());
    }
}

fn hash_locale_coverage_rows(
    hasher: &mut blake3::Hasher,
    rows: &[NarrativeMediaLocaleCoverageRow],
) {
    hash_usize(hasher, rows.len());
    for row in rows {
        hash_str(hasher, &row.locale);
        hasher.update(&row.total_lines.to_le_bytes());
        hasher.update(&row.voiceover_covered_lines.to_le_bytes());
        hasher.update(&row.subtitle_covered_lines.to_le_bytes());
        hasher.update(&row.variant_covered_entries.to_le_bytes());
        hasher.update(&row.voiceover_coverage_bps.to_le_bytes());
        hasher.update(&row.subtitle_coverage_bps.to_le_bytes());
        hasher.update(&row.net_added_bytes.to_le_bytes());
        hasher.update(&row.net_removed_bytes.to_le_bytes());
        hasher.update(&row.net_byte_delta.to_le_bytes());
        hash_usize(hasher, row.voiceover_delta_count);
        hash_usize(hasher, row.subtitle_delta_count);
        hash_usize(hasher, row.variant_delta_count);
        hash_usize(hasher, row.missing_ref_count);
        hash_str(hasher, &row.content_blake3_hex);
    }
}

fn validate_deserialized_snapshot(
    snapshot: &NarrativeMediaDeltaPatchPanelSnapshot,
    format: &'static str,
) -> Result<(), InspectorError> {
    if snapshot.schema_version != NARRATIVE_MEDIA_DELTA_PATCH_PANEL_SCHEMA_VERSION {
        return Err(InspectorError::Serialization {
            format,
            message: format!(
                "unsupported schema_version {}, expected {}",
                snapshot.schema_version, NARRATIVE_MEDIA_DELTA_PATCH_PANEL_SCHEMA_VERSION
            ),
        });
    }
    if !snapshot.verify_state_hash() {
        return Err(InspectorError::Serialization {
            format,
            message: format!(
                "state_hash_blake3_hex mismatch: declared `{}` != recomputed `{}`",
                snapshot.state_hash_blake3_hex,
                snapshot.compute_state_hash()
            ),
        });
    }
    Ok(())
}

fn is_missing_path_ref(
    op: NarrativeMediaDeltaOpKindView,
    prev: &Option<String>,
    next: &Option<String>,
) -> bool {
    let valid_path = |p: &str| {
        let trimmed = p.trim();
        !trimmed.is_empty()
            && !trimmed.starts_with('/')
            && !trimmed.contains('\\')
            && !trimmed
                .split('/')
                .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    };
    match op {
        NarrativeMediaDeltaOpKindView::Add => !next.as_deref().is_some_and(valid_path),
        NarrativeMediaDeltaOpKindView::Modify => {
            !prev.as_deref().is_some_and(valid_path) || !next.as_deref().is_some_and(valid_path)
        }
        NarrativeMediaDeltaOpKindView::Remove => !prev.as_deref().is_some_and(valid_path),
    }
}

fn is_missing_key_ref(
    op: NarrativeMediaDeltaOpKindView,
    prev: &Option<String>,
    next: &Option<String>,
) -> bool {
    let valid_key = |k: &str| !k.trim().is_empty();
    match op {
        NarrativeMediaDeltaOpKindView::Add => !next.as_deref().is_some_and(valid_key),
        NarrativeMediaDeltaOpKindView::Modify => {
            !prev.as_deref().is_some_and(valid_key) || !next.as_deref().is_some_and(valid_key)
        }
        NarrativeMediaDeltaOpKindView::Remove => !prev.as_deref().is_some_and(valid_key),
    }
}

fn is_invalid_digest_pair(
    op: NarrativeMediaDeltaOpKindView,
    prev: &Option<String>,
    next: &Option<String>,
) -> bool {
    match op {
        NarrativeMediaDeltaOpKindView::Add => !next.as_deref().is_some_and(is_valid_blake3_hex),
        NarrativeMediaDeltaOpKindView::Modify => {
            !prev.as_deref().is_some_and(is_valid_blake3_hex)
                || !next.as_deref().is_some_and(is_valid_blake3_hex)
        }
        NarrativeMediaDeltaOpKindView::Remove => !prev.as_deref().is_some_and(is_valid_blake3_hex),
    }
}

fn is_valid_blake3_hex(raw: &str) -> bool {
    raw.len() == 64 && raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

const fn max_severity(
    lhs: NarrativeMediaDeltaPatchSeverity,
    rhs: NarrativeMediaDeltaPatchSeverity,
) -> NarrativeMediaDeltaPatchSeverity {
    if lhs.rank() >= rhs.rank() { lhs } else { rhs }
}

const fn ratio_bps(numerator: usize, denominator: usize) -> u32 {
    if denominator == 0 {
        return NARRATIVE_MEDIA_DELTA_PATCH_PANEL_BPS_SCALE;
    }
    let scaled = (numerator as u128)
        .saturating_mul(NARRATIVE_MEDIA_DELTA_PATCH_PANEL_BPS_SCALE as u128)
        / (denominator as u128);
    if scaled > NARRATIVE_MEDIA_DELTA_PATCH_PANEL_BPS_SCALE as u128 {
        NARRATIVE_MEDIA_DELTA_PATCH_PANEL_BPS_SCALE
    } else {
        scaled as u32
    }
}

const fn saturating_u64_diff(next: u64, prev: u64) -> i64 {
    let diff = next as i128 - prev as i128;
    if diff > i64::MAX as i128 {
        i64::MAX
    } else if diff < i64::MIN as i128 {
        i64::MIN
    } else {
        diff as i64
    }
}

fn contains_ascii_ci(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    haystack
        .to_ascii_lowercase()
        .contains(&needle.to_ascii_lowercase())
}

fn normalize_path_slashes(raw: &str) -> String {
    raw.replace('\\', "/")
}

fn push_normalized_lf(out: &mut String, rendered: &str) {
    let mut prev_cr = false;
    for ch in rendered.chars() {
        if ch == '\r' {
            out.push('\n');
            prev_cr = true;
        } else if ch == '\n' {
            if !prev_cr {
                out.push('\n');
            }
            prev_cr = false;
        } else {
            out.push(ch);
            prev_cr = false;
        }
    }
}

fn write_hex_into(out: &mut String, bytes: &[u8]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
}

fn hash_str(hasher: &mut blake3::Hasher, value: &str) {
    hash_usize(hasher, value.len());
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

fn hash_opt_u32(hasher: &mut blake3::Hasher, value: Option<u32>) {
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

fn hash_opt_i64(hasher: &mut blake3::Hasher, value: Option<i64>) {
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

fn hash_usize(hasher: &mut blake3::Hasher, value: usize) {
    hasher.update(&(value as u64).to_le_bytes());
}

fn hash_bool(hasher: &mut blake3::Hasher, value: bool) {
    hasher.update(&[u8::from(value)]);
}

const fn snapshot_sort_discriminant(order: NarrativeMediaDeltaPatchSortOrder) -> u8 {
    match order {
        NarrativeMediaDeltaPatchSortOrder::SequenceDesc => 0,
        NarrativeMediaDeltaPatchSortOrder::SequenceAsc => 1,
        NarrativeMediaDeltaPatchSortOrder::LogicalVersionDesc => 2,
        NarrativeMediaDeltaPatchSortOrder::PatchIdAsc => 3,
        NarrativeMediaDeltaPatchSortOrder::SeverityDesc => 4,
        NarrativeMediaDeltaPatchSortOrder::BlockingCountDesc => 5,
        NarrativeMediaDeltaPatchSortOrder::DeltaCountDesc => 6,
    }
}

const fn entry_sort_discriminant(order: NarrativeMediaDeltaEntrySortOrder) -> u8 {
    match order {
        NarrativeMediaDeltaEntrySortOrder::CategoryThenKeyAsc => 0,
        NarrativeMediaDeltaEntrySortOrder::LocaleThenKeyAsc => 1,
        NarrativeMediaDeltaEntrySortOrder::OpKindThenKeyAsc => 2,
        NarrativeMediaDeltaEntrySortOrder::ByteDeltaDesc => 3,
        NarrativeMediaDeltaEntrySortOrder::MissingRefFirst => 4,
    }
}

#[cfg(feature = "debug-overlay")]
mod persist_bridge {
    use std::collections::BTreeMap;

    use unbound_engine_persist::narrative_media_delta_patch_store::{
        NarrativeMediaAssetVariantDelta, NarrativeMediaDeltaAssetVariantKind,
        NarrativeMediaDeltaAuditFinding, NarrativeMediaDeltaAuditStatus,
        NarrativeMediaDeltaLayerTier, NarrativeMediaDeltaOpKind,
        NarrativeMediaDeltaPatchQuarantineRecord, NarrativeMediaDeltaPatchRecoveryReport,
        NarrativeMediaDeltaPatchRecoverySource, NarrativeMediaDeltaPatchSnapshot,
        NarrativeMediaDeltaPatchStore, NarrativeMediaDeltaPreflightAudit,
        NarrativeMediaLocaleCoverageDelta, NarrativeMediaSubtitleTrackDelta,
        NarrativeMediaVoiceoverTrackDelta,
    };

    use super::{
        NarrativeMediaAssetVariantDeltaInput, NarrativeMediaAuditFindingInput,
        NarrativeMediaDeltaAssetVariantKindView, NarrativeMediaDeltaAuditStatusView,
        NarrativeMediaDeltaLayerTierView, NarrativeMediaDeltaOpKindView,
        NarrativeMediaDeltaPatchPanel, NarrativeMediaDeltaPatchPanelInput,
        NarrativeMediaDeltaPatchQuarantineInput, NarrativeMediaDeltaPatchRecoveryInput,
        NarrativeMediaDeltaPatchRecoverySourceView, NarrativeMediaDeltaPatchSnapshotInput,
        NarrativeMediaLocaleCoverageInput, NarrativeMediaPreflightAuditInput,
        NarrativeMediaSubtitleDeltaInput, NarrativeMediaVoiceoverDeltaInput,
        normalize_path_slashes,
    };
    use crate::error::InspectorError;

    impl From<NarrativeMediaDeltaOpKind> for NarrativeMediaDeltaOpKindView {
        fn from(value: NarrativeMediaDeltaOpKind) -> Self {
            match value {
                NarrativeMediaDeltaOpKind::Add => Self::Add,
                NarrativeMediaDeltaOpKind::Modify => Self::Modify,
                NarrativeMediaDeltaOpKind::Remove => Self::Remove,
            }
        }
    }

    impl From<NarrativeMediaDeltaLayerTier> for NarrativeMediaDeltaLayerTierView {
        fn from(value: NarrativeMediaDeltaLayerTier) -> Self {
            match value {
                NarrativeMediaDeltaLayerTier::Base => Self::Base,
                NarrativeMediaDeltaLayerTier::Patch => Self::Patch,
                NarrativeMediaDeltaLayerTier::Mod => Self::Mod,
            }
        }
    }

    impl From<NarrativeMediaDeltaAssetVariantKind> for NarrativeMediaDeltaAssetVariantKindView {
        fn from(value: NarrativeMediaDeltaAssetVariantKind) -> Self {
            match value {
                NarrativeMediaDeltaAssetVariantKind::Portrait => Self::Portrait,
                NarrativeMediaDeltaAssetVariantKind::Cutscene => Self::Cutscene,
                NarrativeMediaDeltaAssetVariantKind::CgIllustration => Self::CgIllustration,
                NarrativeMediaDeltaAssetVariantKind::AudioStinger => Self::AudioStinger,
            }
        }
    }

    impl From<NarrativeMediaDeltaAuditStatus> for NarrativeMediaDeltaAuditStatusView {
        fn from(value: NarrativeMediaDeltaAuditStatus) -> Self {
            match value {
                NarrativeMediaDeltaAuditStatus::Passed => Self::Passed,
                NarrativeMediaDeltaAuditStatus::Warning => Self::Warning,
                NarrativeMediaDeltaAuditStatus::Failed => Self::Failed,
                NarrativeMediaDeltaAuditStatus::Pending => Self::Pending,
            }
        }
    }

    impl From<NarrativeMediaDeltaPatchRecoverySource> for NarrativeMediaDeltaPatchRecoverySourceView {
        fn from(value: NarrativeMediaDeltaPatchRecoverySource) -> Self {
            match value {
                NarrativeMediaDeltaPatchRecoverySource::Empty => Self::Empty,
                NarrativeMediaDeltaPatchRecoverySource::PrimaryIntact => Self::PrimaryIntact,
                NarrativeMediaDeltaPatchRecoverySource::BackupFile => Self::BackupFile,
                NarrativeMediaDeltaPatchRecoverySource::LatestValidHistory => {
                    Self::LatestValidHistory
                }
                NarrativeMediaDeltaPatchRecoverySource::DegradedToEmpty => Self::DegradedToEmpty,
            }
        }
    }

    impl From<&NarrativeMediaVoiceoverTrackDelta> for NarrativeMediaVoiceoverDeltaInput {
        fn from(value: &NarrativeMediaVoiceoverTrackDelta) -> Self {
            Self {
                line_id: value.line_id.clone(),
                locale: value.locale.clone(),
                op_kind: NarrativeMediaDeltaOpKindView::from(value.op_kind),
                layer_tier: NarrativeMediaDeltaLayerTierView::from(value.layer_tier),
                previous_audio_path: value.previous_audio_path.clone(),
                next_audio_path: value.next_audio_path.clone(),
                previous_audio_blake3_hex: value.previous_audio_blake3_hex.clone(),
                next_audio_blake3_hex: value.next_audio_blake3_hex.clone(),
                previous_byte_len: value.previous_byte_len,
                next_byte_len: value.next_byte_len,
                previous_duration_ms: value.previous_duration_ms,
                next_duration_ms: value.next_duration_ms,
                previous_lip_sync_cues: value.previous_lip_sync_cues,
                next_lip_sync_cues: value.next_lip_sync_cues,
            }
        }
    }

    impl From<&NarrativeMediaSubtitleTrackDelta> for NarrativeMediaSubtitleDeltaInput {
        fn from(value: &NarrativeMediaSubtitleTrackDelta) -> Self {
            Self {
                line_id: value.line_id.clone(),
                locale: value.locale.clone(),
                op_kind: NarrativeMediaDeltaOpKindView::from(value.op_kind),
                previous_subtitle_key: value.previous_subtitle_key.clone(),
                next_subtitle_key: value.next_subtitle_key.clone(),
                previous_text_blake3_hex: value.previous_text_blake3_hex.clone(),
                next_text_blake3_hex: value.next_text_blake3_hex.clone(),
                previous_cue_count: value.previous_cue_count,
                next_cue_count: value.next_cue_count,
                previous_duration_ms: value.previous_duration_ms,
                next_duration_ms: value.next_duration_ms,
            }
        }
    }

    impl From<&NarrativeMediaAssetVariantDelta> for NarrativeMediaAssetVariantDeltaInput {
        fn from(value: &NarrativeMediaAssetVariantDelta) -> Self {
            Self {
                variant_id: value.variant_id.clone(),
                locale: value.locale.clone(),
                variant_kind: NarrativeMediaDeltaAssetVariantKindView::from(value.variant_kind),
                op_kind: NarrativeMediaDeltaOpKindView::from(value.op_kind),
                layer_tier: NarrativeMediaDeltaLayerTierView::from(value.layer_tier),
                previous_asset_path: value.previous_asset_path.clone(),
                next_asset_path: value.next_asset_path.clone(),
                previous_asset_blake3_hex: value.previous_asset_blake3_hex.clone(),
                next_asset_blake3_hex: value.next_asset_blake3_hex.clone(),
                previous_byte_len: value.previous_byte_len,
                next_byte_len: value.next_byte_len,
            }
        }
    }

    impl From<&NarrativeMediaLocaleCoverageDelta> for NarrativeMediaLocaleCoverageInput {
        fn from(value: &NarrativeMediaLocaleCoverageDelta) -> Self {
            Self {
                locale: value.locale.clone(),
                total_lines: value.total_lines,
                voiceover_covered_lines: value.voiceover_covered_lines,
                subtitle_covered_lines: value.subtitle_covered_lines,
                variant_covered_entries: value.variant_covered_entries,
                voiceover_coverage_bps: value.voiceover_coverage_bps,
                subtitle_coverage_bps: value.subtitle_coverage_bps,
                net_added_bytes: value.net_added_bytes,
                net_removed_bytes: value.net_removed_bytes,
                content_blake3_hex: value.content_blake3_hex.clone(),
            }
        }
    }

    impl From<&NarrativeMediaDeltaAuditFinding> for NarrativeMediaAuditFindingInput {
        fn from(value: &NarrativeMediaDeltaAuditFinding) -> Self {
            Self {
                code: value.code.clone(),
                locale: value.locale.clone(),
                target_id: value.target_id.clone(),
                detail: value.detail.clone(),
            }
        }
    }

    impl From<&NarrativeMediaDeltaPreflightAudit> for NarrativeMediaPreflightAuditInput {
        fn from(value: &NarrativeMediaDeltaPreflightAudit) -> Self {
            Self {
                auditor: value.auditor.clone(),
                audit_logical_tick: value.audit_logical_tick,
                audit_status: NarrativeMediaDeltaAuditStatusView::from(value.audit_status),
                voiceover_delta_count: value.voiceover_delta_count,
                subtitle_delta_count: value.subtitle_delta_count,
                asset_variant_delta_count: value.asset_variant_delta_count,
                affected_locale_count: value.affected_locale_count,
                blocking_issue_count: value.blocking_issue_count,
                warning_count: value.warning_count,
                blocking_issues: value
                    .blocking_issues
                    .iter()
                    .map(NarrativeMediaAuditFindingInput::from)
                    .collect(),
                warnings: value.warnings.clone(),
            }
        }
    }

    impl From<&NarrativeMediaDeltaPatchSnapshot> for NarrativeMediaDeltaPatchSnapshotInput {
        fn from(value: &NarrativeMediaDeltaPatchSnapshot) -> Self {
            let expected_payload = value.compute_payload_blake3_hex();
            let expected_content = value.compute_content_blake3_hex();
            Self {
                schema_version: value.schema_version,
                snapshot_seq: value.snapshot_seq,
                logical_patch_version: value.logical_patch_version,
                patch_id: value.patch_id.clone(),
                base_default_locale: value.base_default_locale.clone(),
                target_default_locale: value.target_default_locale.clone(),
                base_manifest_blake3_hex: value.base_manifest_blake3_hex.clone(),
                target_manifest_blake3_hex: value.target_manifest_blake3_hex.clone(),
                voiceover_deltas: value
                    .voiceover_deltas
                    .iter()
                    .map(NarrativeMediaVoiceoverDeltaInput::from)
                    .collect(),
                subtitle_deltas: value
                    .subtitle_deltas
                    .iter()
                    .map(NarrativeMediaSubtitleDeltaInput::from)
                    .collect(),
                asset_variant_deltas: value
                    .asset_variant_deltas
                    .iter()
                    .map(NarrativeMediaAssetVariantDeltaInput::from)
                    .collect(),
                locale_coverage: value
                    .locale_coverage
                    .iter()
                    .map(|(k, v)| (k.clone(), NarrativeMediaLocaleCoverageInput::from(v)))
                    .collect(),
                preflight_audit: NarrativeMediaPreflightAuditInput::from(&value.preflight_audit),
                tags: value.tags.clone(),
                metadata: value.metadata.clone(),
                payload_blake3_hex: value.payload_blake3_hex.clone(),
                content_blake3_hex: value.content_blake3_hex.clone(),
                expected_payload_blake3_hex: Some(expected_payload),
                expected_content_blake3_hex: Some(expected_content),
            }
        }
    }

    impl From<&NarrativeMediaDeltaPatchQuarantineRecord> for NarrativeMediaDeltaPatchQuarantineInput {
        fn from(value: &NarrativeMediaDeltaPatchQuarantineRecord) -> Self {
            Self {
                original_path: normalize_path_slashes(&value.original_path.to_string_lossy()),
                quarantined_path: normalize_path_slashes(&value.quarantined_path.to_string_lossy()),
                reason: value.reason.clone(),
            }
        }
    }

    impl From<&NarrativeMediaDeltaPatchRecoveryReport> for NarrativeMediaDeltaPatchRecoveryInput {
        fn from(value: &NarrativeMediaDeltaPatchRecoveryReport) -> Self {
            Self {
                active_recovery_source: NarrativeMediaDeltaPatchRecoverySourceView::from(
                    value.active_recovery_source,
                ),
                active_seq: value.active_seq,
                removed_temp_files: value
                    .removed_temp_files
                    .iter()
                    .map(|p| normalize_path_slashes(&p.to_string_lossy()))
                    .collect(),
                quarantined_files: value
                    .quarantined_files
                    .iter()
                    .map(NarrativeMediaDeltaPatchQuarantineInput::from)
                    .collect(),
                pruned_quarantine_files: value
                    .pruned_quarantine_files
                    .iter()
                    .map(|p| normalize_path_slashes(&p.to_string_lossy()))
                    .collect(),
            }
        }
    }

    impl NarrativeMediaDeltaPatchPanelInput {
        /// 从持久化 `NarrativeMediaDeltaPatchStore` 只读加载全部有效快照与保留上限元数据。
        pub fn from_persist_store_readonly(
            store: &NarrativeMediaDeltaPatchStore,
        ) -> Result<Self, InspectorError> {
            let active = store
                .load_active()
                .map_err(|err| InspectorError::Serialization {
                    format: "narrative_media_delta_patch_store",
                    message: err.to_string(),
                })?;
            let history_summaries =
                store
                    .list_history()
                    .map_err(|err| InspectorError::Serialization {
                        format: "narrative_media_delta_patch_store",
                        message: err.to_string(),
                    })?;

            let mut snapshots_by_seq =
                BTreeMap::<u64, NarrativeMediaDeltaPatchSnapshotInput>::new();
            for summary in history_summaries {
                let snap = store
                    .load_history_sequence(summary.snapshot_seq)
                    .map_err(|err| InspectorError::Serialization {
                        format: "narrative_media_delta_patch_store",
                        message: err.to_string(),
                    })?;
                snapshots_by_seq.insert(
                    snap.snapshot_seq,
                    NarrativeMediaDeltaPatchSnapshotInput::from(&snap),
                );
            }

            let active_snapshot_seq = active.as_ref().map(|snap| snap.snapshot_seq);
            if let Some(active_snap) = &active {
                snapshots_by_seq.insert(
                    active_snap.snapshot_seq,
                    NarrativeMediaDeltaPatchSnapshotInput::from(active_snap),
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

    impl NarrativeMediaDeltaPatchPanel {
        /// 从持久化 `NarrativeMediaDeltaPatchStore` 只读构建无头检视面板。
        pub fn from_persist_store_readonly(
            store: &NarrativeMediaDeltaPatchStore,
        ) -> Result<Self, InspectorError> {
            let input = NarrativeMediaDeltaPatchPanelInput::from_persist_store_readonly(store)?;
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

    fn sample_healthy_snapshot(seq: u64, patch_id: &str) -> NarrativeMediaDeltaPatchSnapshotInput {
        let mut locale_coverage = BTreeMap::new();
        locale_coverage.insert(
            "en-US".to_owned(),
            NarrativeMediaLocaleCoverageInput {
                locale: "en-US".to_owned(),
                total_lines: 10,
                voiceover_covered_lines: 10,
                subtitle_covered_lines: 10,
                variant_covered_entries: 4,
                voiceover_coverage_bps: 10_000,
                subtitle_coverage_bps: 10_000,
                net_added_bytes: 2048,
                net_removed_bytes: 512,
                content_blake3_hex: hex64('a'),
            },
        );
        locale_coverage.insert(
            "zh-CN".to_owned(),
            NarrativeMediaLocaleCoverageInput {
                locale: "zh-CN".to_owned(),
                total_lines: 10,
                voiceover_covered_lines: 10,
                subtitle_covered_lines: 10,
                variant_covered_entries: 4,
                voiceover_coverage_bps: 10_000,
                subtitle_coverage_bps: 10_000,
                net_added_bytes: 3072,
                net_removed_bytes: 256,
                content_blake3_hex: hex64('b'),
            },
        );

        let payload_hex = hex64('c');
        let content_hex = hex64('d');

        NarrativeMediaDeltaPatchSnapshotInput {
            schema_version: 1,
            snapshot_seq: seq,
            logical_patch_version: seq,
            patch_id: patch_id.to_owned(),
            base_default_locale: "en-US".to_owned(),
            target_default_locale: "en-US".to_owned(),
            base_manifest_blake3_hex: hex64('1'),
            target_manifest_blake3_hex: hex64('2'),
            voiceover_deltas: vec![NarrativeMediaVoiceoverDeltaInput {
                line_id: "ch1.intro.001".to_owned(),
                locale: "zh-CN".to_owned(),
                op_kind: NarrativeMediaDeltaOpKindView::Add,
                layer_tier: NarrativeMediaDeltaLayerTierView::Patch,
                previous_audio_path: None,
                next_audio_path: Some("audio/vo/zh-CN/ch1_intro_001.ogg".to_owned()),
                previous_audio_blake3_hex: None,
                next_audio_blake3_hex: Some(hex64('3')),
                previous_byte_len: 0,
                next_byte_len: 2048,
                previous_duration_ms: 0,
                next_duration_ms: 3500,
                previous_lip_sync_cues: 0,
                next_lip_sync_cues: 12,
            }],
            subtitle_deltas: vec![NarrativeMediaSubtitleDeltaInput {
                line_id: "ch1.intro.001".to_owned(),
                locale: "en-US".to_owned(),
                op_kind: NarrativeMediaDeltaOpKindView::Modify,
                previous_subtitle_key: Some("sub.ch1.intro.001.v1".to_owned()),
                next_subtitle_key: Some("sub.ch1.intro.001.v2".to_owned()),
                previous_text_blake3_hex: Some(hex64('4')),
                next_text_blake3_hex: Some(hex64('5')),
                previous_cue_count: 2,
                next_cue_count: 3,
                previous_duration_ms: 3000,
                next_duration_ms: 3400,
            }],
            asset_variant_deltas: vec![NarrativeMediaAssetVariantDeltaInput {
                variant_id: "portrait.hero.happy".to_owned(),
                locale: "zh-CN".to_owned(),
                variant_kind: NarrativeMediaDeltaAssetVariantKindView::Portrait,
                op_kind: NarrativeMediaDeltaOpKindView::Add,
                layer_tier: NarrativeMediaDeltaLayerTierView::Mod,
                previous_asset_path: None,
                next_asset_path: Some("textures/portraits/zh-CN/hero_happy.png".to_owned()),
                previous_asset_blake3_hex: None,
                next_asset_blake3_hex: Some(hex64('6')),
                previous_byte_len: 0,
                next_byte_len: 4096,
            }],
            locale_coverage,
            preflight_audit: NarrativeMediaPreflightAuditInput {
                auditor: "ci-audit".to_owned(),
                audit_logical_tick: 100 * seq,
                audit_status: NarrativeMediaDeltaAuditStatusView::Passed,
                voiceover_delta_count: 1,
                subtitle_delta_count: 1,
                asset_variant_delta_count: 1,
                affected_locale_count: 2,
                blocking_issue_count: 0,
                warning_count: 0,
                blocking_issues: Vec::new(),
                warnings: Vec::new(),
            },
            tags: BTreeSet::from(["release".to_owned(), "ch1".to_owned()]),
            metadata: BTreeMap::from([("channel".to_owned(), "stable".to_owned())]),
            payload_blake3_hex: payload_hex.clone(),
            content_blake3_hex: content_hex.clone(),
            expected_payload_blake3_hex: Some(payload_hex),
            expected_content_blake3_hex: Some(content_hex),
        }
    }

    #[test]
    fn healthy_projection_computes_bps_and_category_locale_summaries() {
        let input = NarrativeMediaDeltaPatchPanelInput::new()
            .with_snapshot(sample_healthy_snapshot(1, "nmdp-v1"));
        let panel = NarrativeMediaDeltaPatchPanel::from_input(&input);
        let snap = panel.snapshot();

        assert_eq!(
            snap.summary.health,
            NarrativeMediaDeltaPatchHealthStatus::Healthy
        );
        assert_eq!(snap.summary.total_snapshot_count, 1);
        assert_eq!(snap.summary.visible_snapshot_count, 1);
        assert_eq!(snap.summary.active_snapshot_seq, Some(1));
        assert_eq!(snap.summary.passed_audit_bps, 10_000);
        assert_eq!(snap.summary.digest_verified_bps, 10_000);
        assert_eq!(snap.summary.risk_exposure_bps, 0);
        assert_eq!(snap.summary.total_delta_count, 3);
        assert_eq!(snap.summary.distinct_locale_count, 2);
        assert!(snap.alerts.is_empty());
        assert!(snap.verify_state_hash());
    }

    #[test]
    fn tamper_missing_ref_blocking_and_recovery_alerts_classify_accurately() {
        let mut bad = sample_healthy_snapshot(2, "nmdp-v2-tampered");
        bad.voiceover_deltas[0].next_audio_path = Some("../escape/bad.ogg".to_owned());
        bad.voiceover_deltas[0].next_audio_blake3_hex = Some("not-hex".to_owned());
        bad.preflight_audit.audit_status = NarrativeMediaDeltaAuditStatusView::Failed;
        bad.preflight_audit.blocking_issue_count = 1;
        bad.preflight_audit
            .blocking_issues
            .push(NarrativeMediaAuditFindingInput {
                code: "E_BLOCK_TIMECODE".to_owned(),
                locale: Some("zh-CN".to_owned()),
                target_id: "ch1.intro.001".to_owned(),
                detail: "lip sync cue out of range".to_owned(),
            });
        bad.expected_payload_blake3_hex = Some(hex64('f'));
        bad.expected_content_blake3_hex = Some(hex64('e'));

        let recovery = NarrativeMediaDeltaPatchRecoveryInput {
            active_recovery_source: NarrativeMediaDeltaPatchRecoverySourceView::LatestValidHistory,
            active_seq: Some(1),
            removed_temp_files: vec!["active.tmp".to_owned()],
            quarantined_files: vec![NarrativeMediaDeltaPatchQuarantineInput {
                original_path: "store\\active_patch.nmdp.ron".to_owned(),
                quarantined_path: "store\\quarantine\\active_patch.corrupt".to_owned(),
                reason: "envelope digest mismatch".to_owned(),
            }],
            pruned_quarantine_files: Vec::new(),
        };

        let input = NarrativeMediaDeltaPatchPanelInput::new()
            .with_snapshot(sample_healthy_snapshot(1, "nmdp-v1"))
            .with_snapshot(bad)
            .with_recovery(recovery)
            .with_compare_pair(1, 2);

        let panel = NarrativeMediaDeltaPatchPanel::from_input(&input);
        let snap = panel.snapshot();

        assert_eq!(
            snap.summary.health,
            NarrativeMediaDeltaPatchHealthStatus::Critical
        );
        assert_eq!(snap.summary.digest_mismatch_snapshot_count, 1);
        assert_eq!(snap.summary.total_missing_media_ref_count, 1);
        assert_eq!(snap.summary.total_invalid_digest_count, 1);
        assert_eq!(snap.summary.quarantined_file_count, 1);
        assert!(
            snap.alerts
                .iter()
                .any(|a| a.kind == NarrativeMediaDeltaPatchAlertKind::PayloadDigestMismatch)
        );
        assert!(
            snap.alerts
                .iter()
                .any(|a| a.kind == NarrativeMediaDeltaPatchAlertKind::EnvelopeDigestMismatch)
        );
        assert!(
            snap.alerts
                .iter()
                .any(|a| a.kind == NarrativeMediaDeltaPatchAlertKind::MissingMediaReference)
        );
        assert!(
            snap.alerts
                .iter()
                .any(|a| a.kind == NarrativeMediaDeltaPatchAlertKind::RecoveryFromHistoryFallback)
        );
        let diff = snap.version_diff.as_ref().expect("version diff present");
        assert!(diff.has_risk_regression());
        assert!(diff.risk_transition.tampered_introduced);
    }

    #[test]
    fn input_order_independence_and_ron_json_roundtrip_with_tamper_rejection() {
        let s1 = sample_healthy_snapshot(1, "nmdp-v1");
        let mut s2 = sample_healthy_snapshot(2, "nmdp-v2");
        s2.voiceover_deltas.push(NarrativeMediaVoiceoverDeltaInput {
            line_id: "ch1.intro.002".to_owned(),
            locale: "ja-JP".to_owned(),
            op_kind: NarrativeMediaDeltaOpKindView::Add,
            layer_tier: NarrativeMediaDeltaLayerTierView::Base,
            previous_audio_path: None,
            next_audio_path: Some("audio/vo/ja-JP/ch1_intro_002.ogg".to_owned()),
            previous_audio_blake3_hex: None,
            next_audio_blake3_hex: Some(hex64('7')),
            previous_byte_len: 0,
            next_byte_len: 1024,
            previous_duration_ms: 0,
            next_duration_ms: 2100,
            previous_lip_sync_cues: 0,
            next_lip_sync_cues: 6,
        });

        let mut s2_reversed = s2.clone();
        s2_reversed.voiceover_deltas.reverse();

        let input_a = NarrativeMediaDeltaPatchPanelInput::new()
            .with_snapshots([s1.clone(), s2])
            .with_compare_pair(1, 2);
        let input_b = NarrativeMediaDeltaPatchPanelInput::new()
            .with_snapshots([s2_reversed, s1])
            .with_compare_pair(1, 2);

        let snap_a = NarrativeMediaDeltaPatchPanel::from_input(&input_a)
            .snapshot()
            .clone();
        let snap_b = NarrativeMediaDeltaPatchPanel::from_input(&input_b)
            .snapshot()
            .clone();

        assert_eq!(snap_a.state_hash_blake3_hex, snap_b.state_hash_blake3_hex);
        assert_eq!(snap_a, snap_b);

        let mut ron_buf = String::from("stale");
        snap_a
            .to_canonical_ron_into(&mut ron_buf)
            .expect("ron serialize");
        assert!(!ron_buf.contains('\r'));
        let ron_parsed =
            NarrativeMediaDeltaPatchPanelSnapshot::from_ron_str(&ron_buf).expect("ron roundtrip");
        assert_eq!(ron_parsed, snap_a);

        let mut json_buf = String::from("stale");
        snap_a
            .to_deterministic_json_into(&mut json_buf)
            .expect("json serialize");
        assert!(!json_buf.contains('\r'));
        let json_parsed = NarrativeMediaDeltaPatchPanelSnapshot::from_json_str(&json_buf)
            .expect("json roundtrip");
        assert_eq!(json_parsed, snap_a);

        let tampered_json = json_buf.replace("nmdp-v2", "nmdp-v9");
        assert!(NarrativeMediaDeltaPatchPanelSnapshot::from_json_str(&tampered_json).is_err());
    }

    #[cfg(feature = "debug-overlay")]
    #[test]
    fn debug_overlay_readonly_bridge_projects_persist_store_without_mutating() {
        use unbound_engine_persist::narrative_media_delta_patch_store::{
            NarrativeMediaAssetVariantDelta, NarrativeMediaDeltaAssetVariantKind,
            NarrativeMediaDeltaAuditStatus, NarrativeMediaDeltaLayerTier,
            NarrativeMediaDeltaOpKind, NarrativeMediaDeltaPatchSnapshot,
            NarrativeMediaDeltaPatchStore, NarrativeMediaDeltaPreflightAudit,
            NarrativeMediaLocaleCoverageDelta, NarrativeMediaSubtitleTrackDelta,
            NarrativeMediaVoiceoverTrackDelta,
        };

        let unique_dir =
            std::env::temp_dir().join(format!("unbound_nmdp_panel_bridge_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&unique_dir);
        let store = NarrativeMediaDeltaPatchStore::new(&unique_dir);

        let vo_deltas = vec![NarrativeMediaVoiceoverTrackDelta {
            line_id: "ch1.line.001".to_owned(),
            locale: "zh-CN".to_owned(),
            op_kind: NarrativeMediaDeltaOpKind::Add,
            layer_tier: NarrativeMediaDeltaLayerTier::Patch,
            previous_audio_path: None,
            next_audio_path: Some("audio/vo/zh-CN/ch1_line_001.ogg".to_owned()),
            previous_audio_blake3_hex: None,
            next_audio_blake3_hex: Some(hex64('1')),
            previous_byte_len: 0,
            next_byte_len: 4096,
            previous_duration_ms: 0,
            next_duration_ms: 2500,
            previous_lip_sync_cues: 0,
            next_lip_sync_cues: 8,
        }];
        let sub_deltas = vec![NarrativeMediaSubtitleTrackDelta {
            line_id: "ch1.line.001".to_owned(),
            locale: "zh-CN".to_owned(),
            op_kind: NarrativeMediaDeltaOpKind::Add,
            previous_subtitle_key: None,
            next_subtitle_key: Some("sub.ch1.line.001".to_owned()),
            previous_text_blake3_hex: None,
            next_text_blake3_hex: Some(hex64('2')),
            previous_cue_count: 0,
            next_cue_count: 2,
            previous_duration_ms: 0,
            next_duration_ms: 2500,
        }];
        let var_deltas = vec![NarrativeMediaAssetVariantDelta {
            variant_id: "portrait.lead.neutral".to_owned(),
            locale: "zh-CN".to_owned(),
            variant_kind: NarrativeMediaDeltaAssetVariantKind::Portrait,
            op_kind: NarrativeMediaDeltaOpKind::Add,
            layer_tier: NarrativeMediaDeltaLayerTier::Patch,
            previous_asset_path: None,
            next_asset_path: Some("textures/portraits/zh-CN/lead_neutral.png".to_owned()),
            previous_asset_blake3_hex: None,
            next_asset_blake3_hex: Some(hex64('3')),
            previous_byte_len: 0,
            next_byte_len: 8192,
        }];
        let mut locale_cov = BTreeMap::new();
        locale_cov.insert(
            "zh-CN".to_owned(),
            NarrativeMediaLocaleCoverageDelta::new("zh-CN", 10, 10, 10, 1, 12_288, 0, hex64('4'))
                .expect("valid locale coverage"),
        );
        let audit = NarrativeMediaDeltaPreflightAudit::from_deltas(
            "persist-auditor",
            42,
            &vo_deltas,
            &sub_deltas,
            &var_deltas,
            &locale_cov,
            Vec::new(),
            Vec::new(),
            NarrativeMediaDeltaAuditStatus::Passed,
        )
        .expect("valid preflight audit");

        let persist_snap = NarrativeMediaDeltaPatchSnapshot::with_metadata(
            1,
            1,
            "nmdp-bridge-v1",
            "en-US",
            "en-US",
            hex64('a'),
            hex64('b'),
            vo_deltas,
            sub_deltas,
            var_deltas,
            locale_cov,
            audit,
            BTreeSet::from(["bridge".to_owned()]),
            BTreeMap::from([("env".to_owned(), "test".to_owned())]),
        )
        .expect("valid persist snapshot");

        store
            .save_snapshot(&persist_snap)
            .expect("save persist snapshot");

        let panel = NarrativeMediaDeltaPatchPanel::from_persist_store_readonly(&store)
            .expect("readonly projection from persist store");
        let snap = panel.snapshot();
        assert_eq!(
            snap.summary.health,
            NarrativeMediaDeltaPatchHealthStatus::Healthy
        );
        assert_eq!(snap.summary.total_snapshot_count, 1);
        assert_eq!(snap.summary.active_snapshot_seq, Some(1));
        assert_eq!(
            snap.summary.active_patch_id.as_deref(),
            Some("nmdp-bridge-v1")
        );
        assert_eq!(snap.summary.digest_verified_bps, 10_000);
        assert!(snap.verify_state_hash());

        use unbound_engine_persist::narrative_media_delta_patch_store::NarrativeMediaDeltaPatchFaultInjection;
        let mut persist_snap_v2 = persist_snap.clone();
        persist_snap_v2.snapshot_seq = 2;
        persist_snap_v2.logical_patch_version = 2;
        persist_snap_v2.patch_id = "nmdp-bridge-v2".to_owned();
        persist_snap_v2.payload_blake3_hex = persist_snap_v2.compute_payload_blake3_hex();
        persist_snap_v2.content_blake3_hex = persist_snap_v2.compute_content_blake3_hex();
        let _ = store.save_snapshot_with_fault(
            &persist_snap_v2,
            NarrativeMediaDeltaPatchFaultInjection::SimulateHalfWriteCrash,
        );
        let safe_outcome = store.load_active_safe().expect("safe load after crash");
        let recovery_report = safe_outcome
            .recovery_report
            .expect("recovery report present");
        let input_with_recovery =
            NarrativeMediaDeltaPatchPanelInput::from_persist_store_readonly(&store)
                .expect("readonly projection after recovery")
                .with_recovery(NarrativeMediaDeltaPatchRecoveryInput::from(
                    &recovery_report,
                ));
        let recovered_panel = NarrativeMediaDeltaPatchPanel::from_input(&input_with_recovery);
        assert_eq!(
            recovered_panel.snapshot().summary.recovery_source,
            Some(NarrativeMediaDeltaPatchRecoverySourceView::BackupFile)
        );
        assert!(
            recovered_panel
                .snapshot()
                .alerts
                .iter()
                .any(|a| a.kind == NarrativeMediaDeltaPatchAlertKind::RecoveryFromBackupFile)
        );

        let _ = std::fs::remove_dir_all(&unique_dir);
    }
}
