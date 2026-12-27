//! 多语言术语表与翻译一致性审计无头检视面板（Spec #297）。
//!
//! 将持久化层的 [`unbound_engine_persist::I18nGlossaryTermSnapshot`]（含术语条目、翻译一致性规则、
//! 合规审阅裁决、双层域隔离 BLAKE3 校验结果）及历史快照环、隔离恢复记录投影为强类型、零墙钟、
//! 零浮点的 [`I18nGlossaryTermPanelSnapshot`]，提供：
//! - 多维确定性筛选与排序（按术语 ID、术语表 ID、语言标签、领域标签、锁定策略、合规裁决、
//!   告警级别、仅激活/仅篡改/仅含问题/仅缺失译文/仅隔离、关键词搜索）；
//! - 术语冲突检测（同源语言与同源文本在重叠领域内锁定策略或译文冲突）、禁用词命中拦截、
//!   `DoNotTranslate` 译文偏移、缺失目标语言译文、合规审阅策略一致性、双层 BLAKE3 防篡改、
//!   序号空洞与重复、以及损坏文件隔离恢复告警；
//! - 任意两版历史快照（按逻辑序号或 `glossary_id`）的确定性术语与规则差异对比视图
//!   （[`I18nGlossaryTermVersionDiff`]）；
//! - 规范 LF 结尾 RON/JSON 往返编解码（含 `*_into(&mut String)` 复用缓冲逐字节一致导出）
//!   及一键只读文本诊断摘要；
//! - 与 `debug-overlay` 特性完全解耦，同时在开启 `debug-overlay` 时提供来自
//!   `unbound-engine-persist` 的只读存储桥接辅助接口。

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use ron::ser::PrettyConfig;
use serde::{Deserialize, Serialize};

use crate::error::InspectorError;

/// 序列化 [`I18nGlossaryTermPanelSnapshot`] 文档的模式版本号。
pub const I18N_GLOSSARY_TERM_PANEL_SCHEMA_VERSION: u32 = 1;

/// [`I18nGlossaryTermPanelSnapshot`] 状态摘要的 BLAKE3 域分离前缀。
pub const I18N_GLOSSARY_TERM_PANEL_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-inspector:i18n-glossary-term-panel:v1\0";

/// [`I18nGlossaryTermVersionDiff`] 差异摘要的 BLAKE3 域分离前缀。
pub const I18N_GLOSSARY_TERM_DIFF_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-inspector:i18n-glossary-term-diff:v1\0";

/// 纯整数基点比例尺（`10_000` bps = 100.00%）。
pub const I18N_GLOSSARY_TERM_PANEL_BPS_SCALE: u32 = 10_000;

/// 术语锁定策略视图（与 persist 层解耦镜像）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum I18nGlossaryLockPolicyView {
    /// 严格锁定：所有目标语言必须使用规范译文，禁止偏离。
    StrictLocked,
    /// 优先推荐：建议使用规范译文，允许在特定语境下带告警偏离。
    Preferred,
    /// 禁止翻译：目标语言译文必须与源文本完全一致。
    DoNotTranslate,
    /// 语境审阅：存在多义或歧义场景，需结合上下文人工确认。
    ContextualReview,
}

impl I18nGlossaryLockPolicyView {
    /// 返回规范 snake_case 标签。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StrictLocked => "strict_locked",
            Self::Preferred => "preferred",
            Self::DoNotTranslate => "do_not_translate",
            Self::ContextualReview => "contextual_review",
        }
    }

    /// 返回确定性数值排序键（`0..=3`）。
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::StrictLocked => 0,
            Self::Preferred => 1,
            Self::DoNotTranslate => 2,
            Self::ContextualReview => 3,
        }
    }
}

/// 翻译一致性检查规则类别视图（与 persist 层解耦镜像）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum I18nGlossaryRuleKindView {
    /// 目标译文必须与术语表规范译文精确一致。
    ExactMatch,
    /// 目标译文中禁止出现禁用词列表中的任何词条。
    ForbidTerms,
    /// 必须完整保留源文本中的具名占位符。
    PreservePlaceholders,
    /// 强制保持大小写风格一致。
    CaseSensitivity,
    /// 针对 `DoNotTranslate` 术语强制保持原文不译。
    DoNotTranslateMatch,
    /// 针对存在歧义词的术语强制执行语境消歧审阅。
    DisambiguateAmbiguous,
}

impl I18nGlossaryRuleKindView {
    /// 返回规范 snake_case 标签。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ExactMatch => "exact_match",
            Self::ForbidTerms => "forbid_terms",
            Self::PreservePlaceholders => "preserve_placeholders",
            Self::CaseSensitivity => "case_sensitivity",
            Self::DoNotTranslateMatch => "do_not_translate_match",
            Self::DisambiguateAmbiguous => "disambiguate_ambiguous",
        }
    }

    /// 返回确定性数值排序键（`0..=5`）。
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::ExactMatch => 0,
            Self::ForbidTerms => 1,
            Self::PreservePlaceholders => 2,
            Self::CaseSensitivity => 3,
            Self::DoNotTranslateMatch => 4,
            Self::DisambiguateAmbiguous => 5,
        }
    }
}

/// 翻译一致性规则违规严重级别视图（按严重度递增排序）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum I18nGlossaryRuleSeverityView {
    /// 信息提示。
    Info,
    /// 非阻断告警。
    Warning,
    /// 需人工复核的错误级问题。
    Error,
    /// 阻断发布的严重违规。
    Blocking,
}

impl I18nGlossaryRuleSeverityView {
    /// 返回规范小写标签。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Error => "error",
            Self::Blocking => "blocking",
        }
    }

    /// 返回确定性数值排序键（`0..=3`）。
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::Info => 0,
            Self::Warning => 1,
            Self::Error => 2,
            Self::Blocking => 3,
        }
    }

    /// 返回是否为阻断级规则。
    #[must_use]
    pub const fn is_blocking(self) -> bool {
        matches!(self, Self::Blocking)
    }
}

/// 多语言术语表合规审阅综合裁决结论视图（按严格度递增排序）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum I18nGlossaryComplianceVerdictView {
    /// 完全合规，可直接发布。
    Compliant,
    /// 存在低级别告警，允许带告警发布。
    CompliantWithWarnings,
    /// 存在错误级或歧义待审项，需人工复核后放行。
    RequireReview,
    /// 命中阻断级违规，拒绝发布。
    Rejected,
}

impl I18nGlossaryComplianceVerdictView {
    /// 返回规范 snake_case 标签。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Compliant => "compliant",
            Self::CompliantWithWarnings => "compliant_with_warnings",
            Self::RequireReview => "require_review",
            Self::Rejected => "rejected",
        }
    }

    /// 返回确定性严格度等级（`0` = Compliant .. `3` = Rejected）。
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::Compliant => 0,
            Self::CompliantWithWarnings => 1,
            Self::RequireReview => 2,
            Self::Rejected => 3,
        }
    }

    /// 返回当前裁决是否允许自动发布。
    #[must_use]
    pub const fn is_publishable(self) -> bool {
        matches!(self, Self::Compliant | Self::CompliantWithWarnings)
    }
}

/// 多语言术语表检视面板的诊断告警严重级别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum I18nGlossaryTermPanelSeverity {
    /// 提示性信息（如序号空洞、恢复清理残留临时文件）。
    Info,
    /// 非阻断告警（如缺失译文、歧义待审、合规带告警、备份恢复、裁决收紧）。
    Warning,
    /// 结构或策略错误（如术语冲突、合规被拒、损坏文件隔离、重复序号/ID）。
    Error,
    /// 严重安全或完整性隐患（如禁用词命中、DNT 偏离、合规策略违背、双层摘要篡改、降级为空）。
    Critical,
}

impl I18nGlossaryTermPanelSeverity {
    /// 返回规范小写标签。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Error => "error",
            Self::Critical => "critical",
        }
    }

    /// 返回确定性数值排序键（`0` = Info .. `3` = Critical）。
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::Info => 0,
            Self::Warning => 1,
            Self::Error => 2,
            Self::Critical => 3,
        }
    }

    /// 返回是否为阻断级错误或严重隐患。
    #[must_use]
    pub const fn is_blocking(self) -> bool {
        matches!(self, Self::Error | Self::Critical)
    }
}

/// 多语言术语表检视面板整体健康状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum I18nGlossaryTermHealthStatus {
    /// 激活快照完整、双层摘要通过、无术语冲突/禁用词违规且无告警。
    Healthy,
    /// 可用但存在非阻断告警（如缺失译文、歧义审阅提醒、带告警发布或故障恢复）。
    Degraded,
    /// 存在严重完整性篡改、隔离坏文件、禁用词命中、术语冲突、策略违背或被拒错误。
    Unhealthy,
}

impl I18nGlossaryTermHealthStatus {
    /// 返回规范小写标签。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::Degraded => "degraded",
            Self::Unhealthy => "unhealthy",
        }
    }

    /// 返回确定性数值排序键（`0` = Healthy .. `2` = Unhealthy）。
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::Healthy => 0,
            Self::Degraded => 1,
            Self::Unhealthy => 2,
        }
    }
}

/// 激活术语表快照的恢复来源视图。
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub enum I18nGlossaryTermRecoverySourceView {
    /// 主激活文件本身完整健康，无需降级恢复。
    #[default]
    PrimaryIntact,
    /// 空库（无激活快照且无历史）。
    Empty,
    /// 从 `.bak` 备份文件无损恢复。
    BackupFile,
    /// 隔离损坏主文件后降级恢复至最新有效历史版本。
    LatestValidHistory,
    /// 隔离损坏主文件后无有效备份或历史，安全降级为空状态。
    DegradedToEmpty,
}

impl I18nGlossaryTermRecoverySourceView {
    /// 返回规范 snake_case 标签。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PrimaryIntact => "primary_intact",
            Self::Empty => "empty",
            Self::BackupFile => "backup_file",
            Self::LatestValidHistory => "latest_valid_history",
            Self::DegradedToEmpty => "degraded_to_empty",
        }
    }

    /// 返回确定性数值排序键（`0..=4`）。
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

    /// 返回是否因故障或损坏触发了降级恢复。
    #[must_use]
    pub const fn is_fault_recovery(self) -> bool {
        matches!(
            self,
            Self::BackupFile | Self::LatestValidHistory | Self::DegradedToEmpty
        )
    }
}

/// 两版快照间单条术语或一致性规则的差异类别视图。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum I18nGlossaryTermDiffKindView {
    /// 目标快照新增。
    Added,
    /// 目标快照移除。
    Removed,
    /// 两版快照均存在但内容发生变化。
    Modified,
}

impl I18nGlossaryTermDiffKindView {
    /// 返回规范小写标签。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Added => "added",
            Self::Removed => "removed",
            Self::Modified => "modified",
        }
    }

    /// 返回确定性数值排序键（`1..=3`）。
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::Added => 1,
            Self::Removed => 2,
            Self::Modified => 3,
        }
    }
}

/// 多语言术语表与翻译一致性审计检视面板的诊断告警类别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum I18nGlossaryTermAlertKind {
    /// 目标语言译文命中禁用词列表。
    ForbiddenTermViolation,
    /// `DoNotTranslate` 术语译文偏离源文本。
    DoNotTranslateMismatch,
    /// 合规审阅裁决与严重级别计数硬策略不一致。
    CompliancePolicyViolation,
    /// 快照第一层业务载荷 BLAKE3 摘要校验失败。
    PayloadDigestMismatch,
    /// 快照第二层存储信封 BLAKE3 摘要校验失败。
    ContentDigestMismatch,
    /// 激活快照损坏且无有效备份或历史，安全降级为空状态。
    ActiveDegradedToEmpty,
    /// 同源语言与同源文本在重叠领域内存在锁定策略或译文冲突。
    TermConflictDetected,
    /// 合规审阅综合裁决为拒绝（`Rejected`）。
    ComplianceRejected,
    /// 存在损坏或被篡改的文件被隔离至 `quarantine/`。
    QuarantinedCorruptedFile,
    /// 激活序号未出现在当前保留的历史快照环中。
    ActiveSequenceNotInHistory,
    /// 输入快照流中检测到重复的 `snapshot_seq`。
    DuplicateSnapshotSequence,
    /// 输入快照流中检测到重复的 `glossary_id`。
    DuplicateGlossaryId,
    /// 术语缺少目标语言译文。
    MissingTranslation,
    /// 术语存在歧义词或处于 `ContextualReview` 策略，需人工语境确认。
    AmbiguousTermReviewNeeded,
    /// 合规审阅裁决要求人工复核（`RequireReview`）。
    ComplianceReviewRequired,
    /// 合规审阅存在告警级发现（`CompliantWithWarnings` 或 `warning_count > 0`）。
    ComplianceWarningsPresent,
    /// 阻断级一致性规则当前处于禁用状态。
    DisabledBlockingRule,
    /// 激活快照从 `.bak` 备份文件恢复。
    ActiveRecoveredFromBackup,
    /// 激活快照降级恢复至最新有效历史版本。
    ActiveRecoveredFromHistory,
    /// 历史环非空但未指定激活快照序号。
    ActiveSnapshotMissing,
    /// 历史对比中合规审阅裁决收紧。
    VerdictTightened,
    /// 相邻保留快照之间检测到逻辑序号空洞。
    SequenceGapDetected,
    /// 恢复流程清理了残留 `.tmp` 或过期 `.bak` 文件。
    TempFilesCleaned,
}

impl I18nGlossaryTermAlertKind {
    /// 返回规范 snake_case 标签。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ForbiddenTermViolation => "forbidden_term_violation",
            Self::DoNotTranslateMismatch => "do_not_translate_mismatch",
            Self::CompliancePolicyViolation => "compliance_policy_violation",
            Self::PayloadDigestMismatch => "payload_digest_mismatch",
            Self::ContentDigestMismatch => "content_digest_mismatch",
            Self::ActiveDegradedToEmpty => "active_degraded_to_empty",
            Self::TermConflictDetected => "term_conflict_detected",
            Self::ComplianceRejected => "compliance_rejected",
            Self::QuarantinedCorruptedFile => "quarantined_corrupted_file",
            Self::ActiveSequenceNotInHistory => "active_sequence_not_in_history",
            Self::DuplicateSnapshotSequence => "duplicate_snapshot_sequence",
            Self::DuplicateGlossaryId => "duplicate_glossary_id",
            Self::MissingTranslation => "missing_translation",
            Self::AmbiguousTermReviewNeeded => "ambiguous_term_review_needed",
            Self::ComplianceReviewRequired => "compliance_review_required",
            Self::ComplianceWarningsPresent => "compliance_warnings_present",
            Self::DisabledBlockingRule => "disabled_blocking_rule",
            Self::ActiveRecoveredFromBackup => "active_recovered_from_backup",
            Self::ActiveRecoveredFromHistory => "active_recovered_from_history",
            Self::ActiveSnapshotMissing => "active_snapshot_missing",
            Self::VerdictTightened => "verdict_tightened",
            Self::SequenceGapDetected => "sequence_gap_detected",
            Self::TempFilesCleaned => "temp_files_cleaned",
        }
    }

    /// 返回确定性数值排序键（`0..=22`）。
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::ForbiddenTermViolation => 0,
            Self::DoNotTranslateMismatch => 1,
            Self::CompliancePolicyViolation => 2,
            Self::PayloadDigestMismatch => 3,
            Self::ContentDigestMismatch => 4,
            Self::ActiveDegradedToEmpty => 5,
            Self::TermConflictDetected => 6,
            Self::ComplianceRejected => 7,
            Self::QuarantinedCorruptedFile => 8,
            Self::ActiveSequenceNotInHistory => 9,
            Self::DuplicateSnapshotSequence => 10,
            Self::DuplicateGlossaryId => 11,
            Self::MissingTranslation => 12,
            Self::AmbiguousTermReviewNeeded => 13,
            Self::ComplianceReviewRequired => 14,
            Self::ComplianceWarningsPresent => 15,
            Self::DisabledBlockingRule => 16,
            Self::ActiveRecoveredFromBackup => 17,
            Self::ActiveRecoveredFromHistory => 18,
            Self::ActiveSnapshotMissing => 19,
            Self::VerdictTightened => 20,
            Self::SequenceGapDetected => 21,
            Self::TempFilesCleaned => 22,
        }
    }
}

/// 将 [`I18nGlossaryTermAlertKind`] 映射为规范的 [`I18nGlossaryTermPanelSeverity`]。
#[must_use]
pub const fn classify_glossary_alert_severity(
    kind: I18nGlossaryTermAlertKind,
) -> I18nGlossaryTermPanelSeverity {
    match kind {
        I18nGlossaryTermAlertKind::SequenceGapDetected
        | I18nGlossaryTermAlertKind::TempFilesCleaned => I18nGlossaryTermPanelSeverity::Info,
        I18nGlossaryTermAlertKind::MissingTranslation
        | I18nGlossaryTermAlertKind::AmbiguousTermReviewNeeded
        | I18nGlossaryTermAlertKind::ComplianceReviewRequired
        | I18nGlossaryTermAlertKind::ComplianceWarningsPresent
        | I18nGlossaryTermAlertKind::DisabledBlockingRule
        | I18nGlossaryTermAlertKind::ActiveRecoveredFromBackup
        | I18nGlossaryTermAlertKind::ActiveRecoveredFromHistory
        | I18nGlossaryTermAlertKind::ActiveSnapshotMissing
        | I18nGlossaryTermAlertKind::VerdictTightened => I18nGlossaryTermPanelSeverity::Warning,
        I18nGlossaryTermAlertKind::TermConflictDetected
        | I18nGlossaryTermAlertKind::ComplianceRejected
        | I18nGlossaryTermAlertKind::QuarantinedCorruptedFile
        | I18nGlossaryTermAlertKind::ActiveSequenceNotInHistory
        | I18nGlossaryTermAlertKind::DuplicateSnapshotSequence
        | I18nGlossaryTermAlertKind::DuplicateGlossaryId => I18nGlossaryTermPanelSeverity::Error,
        I18nGlossaryTermAlertKind::ForbiddenTermViolation
        | I18nGlossaryTermAlertKind::DoNotTranslateMismatch
        | I18nGlossaryTermAlertKind::CompliancePolicyViolation
        | I18nGlossaryTermAlertKind::PayloadDigestMismatch
        | I18nGlossaryTermAlertKind::ContentDigestMismatch
        | I18nGlossaryTermAlertKind::ActiveDegradedToEmpty => {
            I18nGlossaryTermPanelSeverity::Critical
        }
    }
}

/// 将 [`I18nGlossaryTermRecoverySourceView`] 映射为规范的 [`I18nGlossaryTermPanelSeverity`]。
#[must_use]
pub const fn classify_glossary_recovery_severity(
    source: I18nGlossaryTermRecoverySourceView,
) -> I18nGlossaryTermPanelSeverity {
    match source {
        I18nGlossaryTermRecoverySourceView::PrimaryIntact
        | I18nGlossaryTermRecoverySourceView::Empty => I18nGlossaryTermPanelSeverity::Info,
        I18nGlossaryTermRecoverySourceView::BackupFile
        | I18nGlossaryTermRecoverySourceView::LatestValidHistory => {
            I18nGlossaryTermPanelSeverity::Warning
        }
        I18nGlossaryTermRecoverySourceView::DegradedToEmpty => {
            I18nGlossaryTermPanelSeverity::Critical
        }
    }
}

/// 将 [`I18nGlossaryRuleSeverityView`] 映射为规范的 [`I18nGlossaryTermPanelSeverity`]。
#[must_use]
pub const fn classify_glossary_rule_severity(
    severity: I18nGlossaryRuleSeverityView,
) -> I18nGlossaryTermPanelSeverity {
    match severity {
        I18nGlossaryRuleSeverityView::Info => I18nGlossaryTermPanelSeverity::Info,
        I18nGlossaryRuleSeverityView::Warning => I18nGlossaryTermPanelSeverity::Warning,
        I18nGlossaryRuleSeverityView::Error => I18nGlossaryTermPanelSeverity::Error,
        I18nGlossaryRuleSeverityView::Blocking => I18nGlossaryTermPanelSeverity::Critical,
    }
}

/// 将 [`I18nGlossaryComplianceVerdictView`] 映射为规范的 [`I18nGlossaryTermPanelSeverity`]。
#[must_use]
pub const fn classify_glossary_verdict_severity(
    verdict: I18nGlossaryComplianceVerdictView,
) -> I18nGlossaryTermPanelSeverity {
    match verdict {
        I18nGlossaryComplianceVerdictView::Compliant => I18nGlossaryTermPanelSeverity::Info,
        I18nGlossaryComplianceVerdictView::CompliantWithWarnings
        | I18nGlossaryComplianceVerdictView::RequireReview => {
            I18nGlossaryTermPanelSeverity::Warning
        }
        I18nGlossaryComplianceVerdictView::Rejected => I18nGlossaryTermPanelSeverity::Error,
    }
}

/// 快照列表的确定性排序方式。
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub enum I18nGlossaryTermSortOrder {
    /// 按逻辑序号降序（最新优先）。
    #[default]
    SequenceDesc,
    /// 按逻辑序号升序（最旧优先）。
    SequenceAsc,
    /// 按合规裁决严格度降序（`Rejected` 优先），平手按序号降序。
    VerdictStrictnessDesc,
    /// 按术语条目数量降序，平手按序号降序。
    TermCountDesc,
    /// 按问题术语总数（冲突+禁用词+DNT偏离+缺失译文）降序，平手按序号降序。
    IssueCountDesc,
    /// 按译文覆盖率（基点）升序（低覆盖优先），平手按序号降序。
    CoverageAsc,
}

impl I18nGlossaryTermSortOrder {
    /// 返回规范 snake_case 标签。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SequenceDesc => "sequence_desc",
            Self::SequenceAsc => "sequence_asc",
            Self::VerdictStrictnessDesc => "verdict_strictness_desc",
            Self::TermCountDesc => "term_count_desc",
            Self::IssueCountDesc => "issue_count_desc",
            Self::CoverageAsc => "coverage_asc",
        }
    }

    /// 返回确定性数值排序键（`0..=5`）。
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::SequenceDesc => 0,
            Self::SequenceAsc => 1,
            Self::VerdictStrictnessDesc => 2,
            Self::TermCountDesc => 3,
            Self::IssueCountDesc => 4,
            Self::CoverageAsc => 5,
        }
    }
}

/// 快照内部术语列表的确定性排序方式。
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub enum I18nGlossaryEntrySortOrder {
    /// 按 `term_id` 字典序升序。
    #[default]
    TermIdAsc,
    /// 按派生严重级别降序，平手按 `term_id` 升序。
    SeverityDesc,
    /// 按锁定策略排序键升序，平手按 `term_id` 升序。
    LockPolicyAsc,
    /// 按缺失目标语言数量降序，平手按 `term_id` 升序。
    MissingLocaleCountDesc,
}

impl I18nGlossaryEntrySortOrder {
    /// 返回规范 snake_case 标签。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TermIdAsc => "term_id_asc",
            Self::SeverityDesc => "severity_desc",
            Self::LockPolicyAsc => "lock_policy_asc",
            Self::MissingLocaleCountDesc => "missing_locale_count_desc",
        }
    }

    /// 返回确定性数值排序键（`0..=3`）。
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::TermIdAsc => 0,
            Self::SeverityDesc => 1,
            Self::LockPolicyAsc => 2,
            Self::MissingLocaleCountDesc => 3,
        }
    }
}

/// [`I18nGlossaryTermPanelSnapshot`] 的多维确定性筛选与排序配置。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct I18nGlossaryTermFilter {
    /// 仅保留匹配指定 `term_id` 的快照与术语行（忽略大小写精确匹配）。
    pub term_id_filter: Option<String>,
    /// 仅保留 `glossary_id` 包含指定子串的快照（忽略大小写）。
    pub glossary_id_filter: Option<String>,
    /// 仅保留涉及指定 BCP-47 语言标签的快照、术语与规则（忽略大小写精确匹配）。
    pub locale_filter: Option<String>,
    /// 仅保留包含指定领域标签的快照、术语与规则（忽略大小写精确匹配）。
    pub domain_tag_filter: Option<String>,
    /// 仅保留指定锁定策略的术语行与包含该策略术语的快照。
    pub lock_policy_filter: Option<I18nGlossaryLockPolicyView>,
    /// 仅保留合规审阅裁决等于该值的快照。
    pub verdict_filter: Option<I18nGlossaryComplianceVerdictView>,
    /// 仅保留严重级别不低于该阈值的告警。
    pub min_alert_severity: Option<I18nGlossaryTermPanelSeverity>,
    /// 仅保留指定类别的告警。
    pub alert_kind_filter: Option<I18nGlossaryTermAlertKind>,
    /// 仅保留当前激活快照。
    pub only_active: bool,
    /// 仅保留双层 BLAKE3 摘要校验失败（疑似篡改）的快照。
    pub only_tampered: bool,
    /// 仅保留存在问题（冲突/禁用词/DNT 偏离/缺失译文/歧义）的术语行与快照。
    pub only_with_issues: bool,
    /// 仅保留存在缺失译文的术语行与快照。
    pub only_missing_translations: bool,
    /// 仅在存在隔离损坏文件时保留快照视图。
    pub only_quarantined: bool,
    /// 跨快照、术语、译文、规则、差异、隔离记录与告警的关键词搜索（忽略大小写）。
    pub search_query: Option<String>,
    /// 快照列表确定性排序方式。
    pub sort_order: I18nGlossaryTermSortOrder,
    /// 快照内术语列表确定性排序方式。
    pub entry_sort_order: I18nGlossaryEntrySortOrder,
}

impl I18nGlossaryTermFilter {
    /// 创建默认空过滤器（`SequenceDesc`, `TermIdAsc`）。
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// 按 `term_id` 精确过滤（忽略大小写）。
    #[must_use]
    pub fn with_term_id_filter(mut self, term_id: impl Into<String>) -> Self {
        self.term_id_filter = Some(term_id.into());
        self
    }

    /// 按 `glossary_id` 子串过滤（忽略大小写）。
    #[must_use]
    pub fn with_glossary_id_filter(mut self, glossary_id: impl Into<String>) -> Self {
        self.glossary_id_filter = Some(glossary_id.into());
        self
    }

    /// 按语言标签精确过滤（忽略大小写）。
    #[must_use]
    pub fn with_locale_filter(mut self, locale: impl Into<String>) -> Self {
        self.locale_filter = Some(locale.into());
        self
    }

    /// 按领域标签精确过滤（忽略大小写）。
    #[must_use]
    pub fn with_domain_tag_filter(mut self, domain_tag: impl Into<String>) -> Self {
        self.domain_tag_filter = Some(domain_tag.into());
        self
    }

    /// 按术语锁定策略过滤。
    #[must_use]
    pub const fn with_lock_policy_filter(mut self, policy: I18nGlossaryLockPolicyView) -> Self {
        self.lock_policy_filter = Some(policy);
        self
    }

    /// 按合规审阅裁决过滤。
    #[must_use]
    pub const fn with_verdict_filter(mut self, verdict: I18nGlossaryComplianceVerdictView) -> Self {
        self.verdict_filter = Some(verdict);
        self
    }

    /// 按最低告警严重级别过滤。
    #[must_use]
    pub const fn with_min_alert_severity(
        mut self,
        severity: I18nGlossaryTermPanelSeverity,
    ) -> Self {
        self.min_alert_severity = Some(severity);
        self
    }

    /// 按告警类别过滤。
    #[must_use]
    pub const fn with_alert_kind_filter(mut self, kind: I18nGlossaryTermAlertKind) -> Self {
        self.alert_kind_filter = Some(kind);
        self
    }

    /// 仅保留当前激活快照。
    #[must_use]
    pub const fn with_only_active(mut self, enabled: bool) -> Self {
        self.only_active = enabled;
        self
    }

    /// 仅保留摘要校验失败的篡改快照。
    #[must_use]
    pub const fn with_only_tampered(mut self, enabled: bool) -> Self {
        self.only_tampered = enabled;
        self
    }

    /// 仅保留存在审计问题的术语与快照。
    #[must_use]
    pub const fn with_only_with_issues(mut self, enabled: bool) -> Self {
        self.only_with_issues = enabled;
        self
    }

    /// 仅保留存在缺失译文的术语与快照。
    #[must_use]
    pub const fn with_only_missing_translations(mut self, enabled: bool) -> Self {
        self.only_missing_translations = enabled;
        self
    }

    /// 仅聚焦隔离状态。
    #[must_use]
    pub const fn with_only_quarantined(mut self, enabled: bool) -> Self {
        self.only_quarantined = enabled;
        self
    }

    /// 设置忽略大小写的全局关键词查询。
    #[must_use]
    pub fn with_search_query(mut self, query: impl Into<String>) -> Self {
        self.search_query = Some(query.into());
        self
    }

    /// 设置快照列表排序方式。
    #[must_use]
    pub const fn with_sort_order(mut self, sort_order: I18nGlossaryTermSortOrder) -> Self {
        self.sort_order = sort_order;
        self
    }

    /// 设置快照内术语列表排序方式。
    #[must_use]
    pub const fn with_entry_sort_order(
        mut self,
        entry_sort_order: I18nGlossaryEntrySortOrder,
    ) -> Self {
        self.entry_sort_order = entry_sort_order;
        self
    }

    /// 返回是否未启用任何过滤条件（忽略排序方式）。
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.term_id_filter.is_none()
            && self.glossary_id_filter.is_none()
            && self.locale_filter.is_none()
            && self.domain_tag_filter.is_none()
            && self.lock_policy_filter.is_none()
            && self.verdict_filter.is_none()
            && self.min_alert_severity.is_none()
            && self.alert_kind_filter.is_none()
            && !self.only_active
            && !self.only_tampered
            && !self.only_with_issues
            && !self.only_missing_translations
            && !self.only_quarantined
            && self.search_query.is_none()
    }
}

/// 单条多语言术语条目的纯数据输入表示。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nGlossaryTermEntryInput {
    /// 确定性术语唯一标识符。
    pub term_id: String,
    /// 规范化 BCP-47 源语言标签。
    pub source_locale: String,
    /// 源语言术语原文。
    pub source_text: String,
    /// 按 BCP-47 目标语言标签有序映射的标准译文表。
    pub target_translations: BTreeMap<String, String>,
    /// 术语锁定策略。
    pub lock_policy: I18nGlossaryLockPolicyView,
    /// 按 BCP-47 语言标签有序映射的禁用词集合。
    pub forbidden_terms: BTreeMap<String, BTreeSet<String>>,
    /// 易混淆或存在歧义的候选词集合。
    pub ambiguous_terms: BTreeSet<String>,
    /// 术语所属领域标签集合。
    pub domain_tags: BTreeSet<String>,
    /// 可选人工注释与语境说明。
    pub notes: String,
}

/// 单条翻译一致性规则的纯数据输入表示。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nGlossaryConsistencyRuleInput {
    /// 规则唯一标识符。
    pub rule_id: String,
    /// 规则检查类别。
    pub kind: I18nGlossaryRuleKindView,
    /// 违规严重级别。
    pub severity: I18nGlossaryRuleSeverityView,
    /// 是否启用该规则。
    pub enabled: bool,
    /// 适用目标语言标签集合（为空表示覆盖所有语言）。
    pub target_locales: BTreeSet<String>,
    /// 适用领域标签集合（为空表示覆盖所有领域）。
    pub domain_tags: BTreeSet<String>,
    /// 人类可读的规则说明。
    pub description: String,
}

/// 合规审阅裁决记录的纯数据输入表示。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nGlossaryComplianceReviewInput {
    /// 审阅者或自动体检引擎标识符。
    pub reviewer_id: String,
    /// 逻辑审阅纪元（零墙钟）。
    pub review_epoch: u64,
    /// 合规审阅综合裁决。
    pub verdict: I18nGlossaryComplianceVerdictView,
    /// 信息级发现计数。
    pub info_count: u32,
    /// 告警级发现计数。
    pub warning_count: u32,
    /// 错误级发现计数。
    pub error_count: u32,
    /// 阻断级发现计数。
    pub blocking_count: u32,
    /// 结构化审阅发现与整改建议列表。
    pub findings: Vec<String>,
}

/// 单份多语言术语表持久化快照的纯数据输入表示。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nGlossaryTermSnapshotInput {
    /// 单调递增逻辑快照序号（`>= 1`，零墙钟）。
    pub snapshot_seq: u64,
    /// 确定性术语表快照唯一标识符。
    pub glossary_id: String,
    /// 基准源语言标签。
    pub base_locale: String,
    /// 术语条目列表（跨输入顺序无关，投影时按 `term_id` 归一化）。
    pub terms: Vec<I18nGlossaryTermEntryInput>,
    /// 翻译一致性规则列表（跨输入顺序无关，投影时按 `rule_id` 归一化）。
    pub rules: Vec<I18nGlossaryConsistencyRuleInput>,
    /// 合规审阅裁决记录。
    pub compliance_review: I18nGlossaryComplianceReviewInput,
    /// 可选确定性标签集合。
    pub tags: BTreeSet<String>,
    /// 可选确定性扩展元数据键值对。
    pub metadata: BTreeMap<String, String>,
    /// 第一层业务载荷 BLAKE3 摘要。
    pub payload_blake3_hex: String,
    /// 第二层存储信封 BLAKE3 摘要。
    pub content_blake3_hex: String,
    /// 第一层载荷 BLAKE3 摘要是否校验通过。
    pub payload_digest_verified: bool,
    /// 第二层信封 BLAKE3 摘要是否校验通过。
    pub content_digest_verified: bool,
}

impl I18nGlossaryTermSnapshotInput {
    /// 返回双层 BLAKE3 摘要是否全部校验通过。
    #[must_use]
    pub const fn is_fully_verified(&self) -> bool {
        self.payload_digest_verified && self.content_digest_verified
    }
}

/// 损坏/篡改文件隔离记录的纯数据输入表示。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nGlossaryTermQuarantineInput {
    /// 原损坏文件路径。
    pub original_path: String,
    /// 隔离后的目标路径。
    pub quarantined_path: String,
    /// 损坏文件原始字节的 BLAKE3 摘要。
    pub raw_blake3_hex: String,
    /// 触发隔离的机器可读错误码。
    pub error_code: String,
    /// 触发隔离的诊断原因。
    pub reason: String,
}

/// 启动或损坏检测恢复报告的纯数据输入表示。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nGlossaryTermRecoveryInput {
    /// 激活快照恢复来源。
    pub active_recovery_source: I18nGlossaryTermRecoverySourceView,
    /// 恢复后生效的逻辑序号。
    pub active_seq: Option<u64>,
    /// 清理的残留 `.tmp` 文件列表。
    pub removed_temp_files: Vec<String>,
    /// 清理的过期 `.bak` 文件列表。
    pub cleaned_backups: Vec<String>,
    /// 从 `.bak` 恢复的历史版本序号列表。
    pub restored_history_sequences: Vec<u64>,
    /// 已隔离至 `quarantine/` 的损坏/篡改文件记录。
    pub quarantined_files: Vec<I18nGlossaryTermQuarantineInput>,
    /// 因超出上限被淘汰的旧隔离文件名列表。
    pub pruned_quarantine_files: Vec<String>,
}

/// [`I18nGlossaryTermPanel`] 的聚合投影输入。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nGlossaryTermPanelInput {
    /// 当前生效的逻辑快照序号。
    pub active_seq: Option<u64>,
    /// 有界历史环中保留的术语表快照列表（跨输入顺序无关）。
    pub snapshots: Vec<I18nGlossaryTermSnapshotInput>,
    /// 可选显式要求的目标语言覆盖集合（为空时按各快照内已出现的目标语言并集推断）。
    pub expected_target_locales: BTreeSet<String>,
    /// 额外的隔离文件记录（与 `recovery.quarantined_files` 合并去重）。
    pub quarantined_files: Vec<I18nGlossaryTermQuarantineInput>,
    /// 可选启动/故障恢复报告。
    pub recovery: Option<I18nGlossaryTermRecoveryInput>,
    /// 可选显式差异对比基准序号。
    pub compare_from_seq: Option<u64>,
    /// 可选显式差异对比目标序号。
    pub compare_to_seq: Option<u64>,
    /// 可选配置的历史版本保留上限（`max_history`）。
    pub max_history_limit: Option<usize>,
}

impl I18nGlossaryTermPanelInput {
    /// 创建空投影输入。
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// 设置当前激活逻辑快照序号。
    #[must_use]
    pub const fn with_active_seq(mut self, active_seq: Option<u64>) -> Self {
        self.active_seq = active_seq;
        self
    }

    /// 设置保留的术语表快照列表。
    #[must_use]
    pub fn with_snapshots(mut self, snapshots: Vec<I18nGlossaryTermSnapshotInput>) -> Self {
        self.snapshots = snapshots;
        self
    }

    /// 设置显式期望覆盖的目标语言集合。
    #[must_use]
    pub fn with_expected_target_locales(
        mut self,
        expected_target_locales: BTreeSet<String>,
    ) -> Self {
        self.expected_target_locales = expected_target_locales;
        self
    }

    /// 设置独立隔离文件记录。
    #[must_use]
    pub fn with_quarantined_files(
        mut self,
        quarantined_files: Vec<I18nGlossaryTermQuarantineInput>,
    ) -> Self {
        self.quarantined_files = quarantined_files;
        self
    }

    /// 附加恢复报告。
    #[must_use]
    pub fn with_recovery(mut self, recovery: I18nGlossaryTermRecoveryInput) -> Self {
        self.recovery = Some(recovery);
        self
    }

    /// 设置显式历史对比序号对 `(from_seq, to_seq)`。
    #[must_use]
    pub const fn with_compare_pair(mut self, from_seq: u64, to_seq: u64) -> Self {
        self.compare_from_seq = Some(from_seq);
        self.compare_to_seq = Some(to_seq);
        self
    }

    /// 设置历史版本保留上限（`max_history`）。
    #[must_use]
    pub const fn with_max_history_limit(mut self, max_history_limit: usize) -> Self {
        self.max_history_limit = Some(max_history_limit);
        self
    }

    /// 以只读方式从持久化层的 [`unbound_engine_persist::I18nGlossaryTermStore`] 绑定快照与历史环。
    ///
    /// # Errors
    /// 当历史目录读取或历史快照反序列化失败时返回 [`InspectorError::Asset`]。
    #[cfg(feature = "debug-overlay")]
    pub fn from_persist_store_readonly(
        store: &unbound_engine_persist::I18nGlossaryTermStore,
    ) -> Result<Self, InspectorError> {
        let active_seq = store
            .load_active()
            .ok()
            .flatten()
            .map(|snap| snap.snapshot_seq);
        let summaries = store
            .list_history()
            .map_err(|err| InspectorError::Asset(err.to_string()))?;
        let mut snapshots = Vec::with_capacity(summaries.len());
        for summary in summaries {
            let snap = store
                .load_history_sequence(summary.snapshot_seq)
                .map_err(|err| InspectorError::Asset(err.to_string()))?;
            snapshots.push(I18nGlossaryTermSnapshotInput::from(&snap));
        }
        Ok(Self::new()
            .with_active_seq(active_seq)
            .with_snapshots(snapshots)
            .with_max_history_limit(store.config().max_history))
    }
}

/// 投影后的单条多语言术语行视图。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nGlossaryTermRow {
    /// 确定性术语唯一标识符。
    pub term_id: String,
    /// 规范化 BCP-47 源语言标签。
    pub source_locale: String,
    /// 源语言术语原文。
    pub source_text: String,
    /// 目标语言标准译文映射。
    pub target_translations: BTreeMap<String, String>,
    /// 术语锁定策略。
    pub lock_policy: I18nGlossaryLockPolicyView,
    /// 按语言标签映射的禁用词集合。
    pub forbidden_terms: BTreeMap<String, BTreeSet<String>>,
    /// 排序后的歧义候选词列表。
    pub ambiguous_terms: Vec<String>,
    /// 排序后的领域标签列表。
    pub domain_tags: Vec<String>,
    /// 人工注释与语境说明。
    pub notes: String,
    /// 缺失的目标语言标签列表（升序）。
    pub missing_locales: Vec<String>,
    /// 命中的禁用词明细列表（格式 `"<locale>:<phrase>"`，升序）。
    pub forbidden_hits: Vec<String>,
    /// 与本条目在重叠领域内产生冲突的其他术语 ID 列表（升序）。
    pub conflict_term_ids: Vec<String>,
    /// `DoNotTranslate` 策略下译文与源文本不一致的语言标签列表（升序）。
    pub do_not_translate_mismatch_locales: Vec<String>,
    /// 本术语条目是否存在任一审计问题（冲突/禁用词/DNT 偏离/缺失译文/歧义待审）。
    pub has_issues: bool,
    /// 本术语条目派生告警严重级别。
    pub severity: I18nGlossaryTermPanelSeverity,
}

/// 投影后的单条翻译一致性规则行视图。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nGlossaryRuleRow {
    /// 规则唯一标识符。
    pub rule_id: String,
    /// 规则检查类别。
    pub kind: I18nGlossaryRuleKindView,
    /// 规则原始违规严重级别。
    pub severity: I18nGlossaryRuleSeverityView,
    /// 映射后的面板严重级别。
    pub panel_severity: I18nGlossaryTermPanelSeverity,
    /// 是否启用该规则。
    pub enabled: bool,
    /// 排序后的适用目标语言标签列表。
    pub target_locales: Vec<String>,
    /// 排序后的适用领域标签列表。
    pub domain_tags: Vec<String>,
    /// 规则说明。
    pub description: String,
}

/// 投影后的单份多语言术语表快照行视图。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nGlossaryTermSnapshotRow {
    /// 单调逻辑快照序号（`>= 1`）。
    pub snapshot_seq: u64,
    /// 是否为当前生效激活快照。
    pub is_active: bool,
    /// 确定性术语表唯一标识符。
    pub glossary_id: String,
    /// 基准源语言标签。
    pub base_locale: String,
    /// 当前显示的术语条目数。
    pub term_count: usize,
    /// 当前显示的一致性规则数。
    pub rule_count: usize,
    /// 当前启用的规则数。
    pub enabled_rule_count: usize,
    /// 期望或观测到的目标语言总数。
    pub target_locale_count: usize,
    /// 涉及术语冲突的术语条目数。
    pub conflict_term_count: usize,
    /// 命中禁用词的术语条目数。
    pub forbidden_violation_count: usize,
    /// 缺失目标语言译文的术语条目数。
    pub missing_translation_term_count: usize,
    /// `DoNotTranslate` 译文偏离的术语条目数。
    pub dnt_mismatch_count: usize,
    /// 含歧义词或处于 `ContextualReview` 策略的术语条目数。
    pub ambiguous_term_count: usize,
    /// 译文覆盖率基点（`0..=10_000` bps，纯整数）。
    pub translation_coverage_bps: u32,
    /// 合规审阅综合裁决。
    pub verdict: I18nGlossaryComplianceVerdictView,
    /// 当前裁决是否允许自动发布。
    pub is_publishable: bool,
    /// 审阅者标识符。
    pub reviewer_id: String,
    /// 审阅逻辑纪元。
    pub review_epoch: u64,
    /// 信息级发现计数。
    pub info_count: u32,
    /// 告警级发现计数。
    pub warning_count: u32,
    /// 错误级发现计数。
    pub error_count: u32,
    /// 阻断级发现计数。
    pub blocking_count: u32,
    /// 合规审阅裁决与严重级别计数硬策略是否一致。
    pub compliance_policy_consistent: bool,
    /// 审阅发现列表。
    pub findings: Vec<String>,
    /// 本快照中观测到的最高告警严重级别。
    pub highest_alert_severity: I18nGlossaryTermPanelSeverity,
    /// 排序后的快照标签列表。
    pub tags: Vec<String>,
    /// 确定性扩展元数据映射。
    pub metadata: BTreeMap<String, String>,
    /// 第一层载荷 BLAKE3 摘要。
    pub payload_blake3_hex: String,
    /// 第二层信封 BLAKE3 摘要。
    pub content_blake3_hex: String,
    /// 第一层载荷摘要是否校验通过。
    pub payload_digest_verified: bool,
    /// 第二层信封摘要是否校验通过。
    pub content_digest_verified: bool,
    /// 双层摘要是否全部校验通过。
    pub digest_verified: bool,
    /// 确定性排序的术语条目行。
    pub term_rows: Vec<I18nGlossaryTermRow>,
    /// 确定性排序的一致性规则行。
    pub rule_rows: Vec<I18nGlossaryRuleRow>,
}

/// 两版快照间单条术语的差异行视图。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nGlossaryTermDiffRow {
    /// 术语唯一标识符。
    pub term_id: String,
    /// 差异类别（`Added`、`Removed`、`Modified`）。
    pub kind: I18nGlossaryTermDiffKindView,
    /// 基准快照锁定策略（`Added` 为 `None`）。
    pub before_lock_policy: Option<I18nGlossaryLockPolicyView>,
    /// 目标快照锁定策略（`Removed` 为 `None`）。
    pub after_lock_policy: Option<I18nGlossaryLockPolicyView>,
    /// 新增译文的语言标签列表（升序）。
    pub added_locales: Vec<String>,
    /// 移除译文的语言标签列表（升序）。
    pub removed_locales: Vec<String>,
    /// 译文内容发生变化的语言标签列表（升序）。
    pub modified_locales: Vec<String>,
}

/// 两版快照间单条一致性规则的差异行视图。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nGlossaryRuleDiffRow {
    /// 规则唯一标识符。
    pub rule_id: String,
    /// 差异类别（`Added`、`Removed`、`Modified`）。
    pub kind: I18nGlossaryTermDiffKindView,
    /// 基准快照严重级别。
    pub before_severity: Option<I18nGlossaryRuleSeverityView>,
    /// 目标快照严重级别。
    pub after_severity: Option<I18nGlossaryRuleSeverityView>,
    /// 基准快照启用状态。
    pub before_enabled: Option<bool>,
    /// 目标快照启用状态。
    pub after_enabled: Option<bool>,
}

/// 两版多语言术语表快照之间的确定性结构化差异报告。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nGlossaryTermVersionDiff {
    /// 基准快照逻辑序号。
    pub from_seq: u64,
    /// 目标快照逻辑序号。
    pub to_seq: u64,
    /// 基准术语表 ID。
    pub from_glossary_id: String,
    /// 目标术语表 ID。
    pub to_glossary_id: String,
    /// 基准载荷 BLAKE3 摘要。
    pub from_payload_blake3_hex: String,
    /// 目标载荷 BLAKE3 摘要。
    pub to_payload_blake3_hex: String,
    /// 基准合规审阅裁决。
    pub from_verdict: I18nGlossaryComplianceVerdictView,
    /// 目标合规审阅裁决。
    pub to_verdict: I18nGlossaryComplianceVerdictView,
    /// 合规审阅裁决是否发生变化。
    pub verdict_changed: bool,
    /// 新增术语条目数。
    pub added_term_count: usize,
    /// 移除术语条目数。
    pub removed_term_count: usize,
    /// 修改术语条目数。
    pub modified_term_count: usize,
    /// 保持不变的术语条目数。
    pub unchanged_term_count: usize,
    /// 新增一致性规则数。
    pub added_rule_count: usize,
    /// 移除一致性规则数。
    pub removed_rule_count: usize,
    /// 修改一致性规则数。
    pub modified_rule_count: usize,
    /// 保持不变的一致性规则数。
    pub unchanged_rule_count: usize,
    /// 按 `term_id` 升序排列的术语差异明细。
    pub term_diffs: Vec<I18nGlossaryTermDiffRow>,
    /// 按 `rule_id` 升序排列的一致性规则差异明细。
    pub rule_diffs: Vec<I18nGlossaryRuleDiffRow>,
    /// 覆盖整份差异报告的域分离 BLAKE3 摘要。
    pub diff_blake3_hex: String,
}

impl I18nGlossaryTermVersionDiff {
    /// 返回两版快照在术语、规则与合规裁决上是否均无差异。
    #[must_use]
    pub fn is_empty(&self) -> bool {
        !self.verdict_changed && self.term_diffs.is_empty() && self.rule_diffs.is_empty()
    }
}

/// 投影后的隔离损坏文件行视图。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nGlossaryTermQuarantineRow {
    /// 原损坏文件路径。
    pub original_path: String,
    /// 隔离后的目标路径。
    pub quarantined_path: String,
    /// 损坏文件原始字节的 BLAKE3 摘要。
    pub raw_blake3_hex: String,
    /// 触发隔离的错误码。
    pub error_code: String,
    /// 诊断原因。
    pub reason: String,
    /// 分配的告警严重级别。
    pub severity: I18nGlossaryTermPanelSeverity,
}

/// 多语言术语表与翻译一致性检视面板的结构化诊断告警条目。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nGlossaryTermAlert {
    /// 严重级别。
    pub severity: I18nGlossaryTermPanelSeverity,
    /// 告警类别。
    pub kind: I18nGlossaryTermAlertKind,
    /// 可选关联的逻辑快照序号。
    pub snapshot_seq: Option<u64>,
    /// 规范主体标识（如 `"glossary-v1:combat.crit"`、`"seq:2"` 或文件路径）。
    pub subject: String,
    /// 人类可读诊断说明。
    pub message: String,
}

/// [`I18nGlossaryTermPanelSnapshot`] 的聚合统计指标与健康摘要。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nGlossaryTermSummary {
    /// 过滤前保留的历史快照总数。
    pub total_snapshot_count: usize,
    /// 过滤后当前显示的快照数。
    pub displayed_snapshot_count: usize,
    /// 双层 BLAKE3 摘要校验通过的保留快照数。
    pub verified_snapshot_count: usize,
    /// 摘要校验失败（疑似篡改）的保留快照数。
    pub tampered_snapshot_count: usize,
    /// 当前激活逻辑快照序号。
    pub active_seq: Option<u64>,
    /// 保留快照中的最大逻辑序号。
    pub latest_seq: Option<u64>,
    /// 保留快照中的最小逻辑序号。
    pub oldest_seq: Option<u64>,
    /// 显示快照中最严格的合规审阅裁决。
    pub strictest_verdict: Option<I18nGlossaryComplianceVerdictView>,
    /// 显示快照中的术语条目总数。
    pub total_term_count: usize,
    /// 显示快照中的一致性规则总数。
    pub total_rule_count: usize,
    /// 显示快照中启用的规则总数。
    pub total_enabled_rule_count: usize,
    /// 显示快照中涉及冲突的术语总数。
    pub total_conflict_term_count: usize,
    /// 显示快照中命中禁用词的术语总数。
    pub total_forbidden_violation_count: usize,
    /// 显示快照中缺失译文的术语总数。
    pub total_missing_translation_term_count: usize,
    /// 显示快照中 `DoNotTranslate` 译文偏离的术语总数。
    pub total_dnt_mismatch_count: usize,
    /// 显示快照中含歧义或需语境审阅的术语总数。
    pub total_ambiguous_term_count: usize,
    /// 显示快照的平均译文覆盖率基点（`0..=10_000` bps，纯整数）。
    pub average_coverage_bps: u32,
    /// 激活快照恢复来源。
    pub active_recovery_source: I18nGlossaryTermRecoverySourceView,
    /// 隔离损坏文件总数。
    pub quarantined_file_count: usize,
    /// 恢复流程清理的残留 `.tmp` 文件数。
    pub removed_temp_file_count: usize,
    /// 恢复流程清理的过期 `.bak` 文件数。
    pub cleaned_backup_count: usize,
    /// 从 `.bak` 恢复的历史版本数。
    pub restored_history_count: usize,
    /// 可选配置的有界历史保留上限。
    pub max_history_limit: Option<usize>,
    /// 历史环容量占用基点（`0..=10_000` bps，纯整数除法）。
    pub history_utilization_bps: Option<u32>,
    /// 综合健康评分（`0..=1000` 千分比，纯整数）。
    pub health_score_permille: u32,
    /// 整体健康状态分类。
    pub health_status: I18nGlossaryTermHealthStatus,
    /// 显示的诊断告警总数。
    pub total_alert_count: usize,
    /// 按严重级别标签统计的告警数。
    pub severity_counts: BTreeMap<String, usize>,
    /// 按告警类别标签统计的告警数。
    pub alert_kind_counts: BTreeMap<String, usize>,
    /// 按锁定策略标签统计的显示术语数。
    pub lock_policy_counts: BTreeMap<String, usize>,
    /// 按合规裁决标签统计的显示快照数。
    pub verdict_counts: BTreeMap<String, usize>,
    /// 显示告警中的最高严重级别。
    pub highest_severity: Option<I18nGlossaryTermPanelSeverity>,
    /// 单行确定性状态摘要（适用于日志或状态栏）。
    pub one_line_summary: String,
}

/// 多语言术语表与翻译一致性审计无头检视面板的完整确定性快照。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nGlossaryTermPanelSnapshot {
    /// 序列化模式版本号（[`I18N_GLOSSARY_TERM_PANEL_SCHEMA_VERSION`]）。
    pub schema_version: u32,
    /// 当前激活逻辑快照序号。
    pub active_seq: Option<u64>,
    /// 激活快照恢复来源。
    pub active_recovery_source: I18nGlossaryTermRecoverySourceView,
    /// 当前生效的筛选与排序配置。
    pub filter: I18nGlossaryTermFilter,
    /// 经过滤与确定性排序的术语表快照行列表。
    pub snapshots: Vec<I18nGlossaryTermSnapshotRow>,
    /// 可选两版历史快照之间的差异对比报告。
    pub version_diff: Option<I18nGlossaryTermVersionDiff>,
    /// 经过滤与确定性排序的隔离损坏文件记录。
    pub quarantined_files: Vec<I18nGlossaryTermQuarantineRow>,
    /// 经过滤与确定性排序的结构化诊断告警列表。
    pub alerts: Vec<I18nGlossaryTermAlert>,
    /// 聚合统计与健康摘要。
    pub summary: I18nGlossaryTermSummary,
    /// 覆盖整份面板快照的域分离 BLAKE3 状态摘要。
    pub state_hash_blake3: String,
}

impl I18nGlossaryTermPanelSnapshot {
    /// 使用调用方提供的暂存缓冲区计算域分离 BLAKE3 状态摘要（32 字节）。
    #[must_use]
    pub fn compute_state_hash_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        scratch.clear();
        scratch.extend_from_slice(I18N_GLOSSARY_TERM_PANEL_DIGEST_DOMAIN);
        write_u32(scratch, self.schema_version);
        write_opt_u64(scratch, self.active_seq);
        scratch.push(self.active_recovery_source.rank());
        write_filter_bytes(scratch, &self.filter);

        write_usize(scratch, self.snapshots.len());
        for row in &self.snapshots {
            write_snapshot_row_bytes(scratch, row);
        }

        match &self.version_diff {
            Some(diff) => {
                scratch.push(1);
                write_version_diff_bytes(scratch, diff);
            }
            None => scratch.push(0),
        }

        write_usize(scratch, self.quarantined_files.len());
        for q in &self.quarantined_files {
            write_str(scratch, &q.original_path);
            write_str(scratch, &q.quarantined_path);
            write_str(scratch, &q.raw_blake3_hex);
            write_str(scratch, &q.error_code);
            write_str(scratch, &q.reason);
            scratch.push(q.severity.rank());
        }

        write_usize(scratch, self.alerts.len());
        for alert in &self.alerts {
            scratch.push(alert.severity.rank());
            scratch.push(alert.kind.rank());
            write_opt_u64(scratch, alert.snapshot_seq);
            write_str(scratch, &alert.subject);
            write_str(scratch, &alert.message);
        }

        write_summary_bytes(scratch, &self.summary);
        *blake3::hash(scratch).as_bytes()
    }

    /// 计算本面板快照的域分离 BLAKE3 状态摘要（32 字节）。
    #[must_use]
    pub fn compute_state_hash(&self) -> [u8; 32] {
        let mut scratch = Vec::with_capacity(512);
        self.compute_state_hash_into(&mut scratch)
    }

    /// 校验 `state_hash_blake3` 是否与重新计算的状态摘要一致。
    #[must_use]
    pub fn verify_state_hash(&self) -> bool {
        encode_lower_hex(&self.compute_state_hash()) == self.state_hash_blake3
    }

    /// 返回应用指定筛选器与排序配置后的新快照副本，并同步重算摘要与状态哈希。
    #[must_use]
    pub fn filtered(&self, filter: &I18nGlossaryTermFilter) -> Self {
        let mut next = self.clone();
        next.filter = filter.clone();

        let query_lower = normalize_opt_lower(filter.search_query.as_deref());
        let term_id_lower = normalize_opt_lower(filter.term_id_filter.as_deref());
        let glossary_id_lower = normalize_opt_lower(filter.glossary_id_filter.as_deref());
        let locale_lower = normalize_opt_lower(filter.locale_filter.as_deref());
        let domain_lower = normalize_opt_lower(filter.domain_tag_filter.as_deref());
        let has_quarantine = !next.quarantined_files.is_empty();

        next.snapshots.retain_mut(|row| {
            if filter.only_active && !row.is_active {
                return false;
            }
            if filter.only_tampered && row.digest_verified {
                return false;
            }
            if filter.only_quarantined && !has_quarantine {
                return false;
            }
            if let Some(ref target_glossary) = glossary_id_lower
                && !row
                    .glossary_id
                    .to_ascii_lowercase()
                    .contains(target_glossary.as_str())
            {
                return false;
            }
            if let Some(verdict) = filter.verdict_filter
                && row.verdict != verdict
            {
                return false;
            }

            let term_level_filtering = term_id_lower.is_some()
                || locale_lower.is_some()
                || domain_lower.is_some()
                || filter.lock_policy_filter.is_some()
                || filter.only_with_issues
                || filter.only_missing_translations;

            if term_level_filtering {
                row.term_rows.retain(|term| {
                    if let Some(ref target_tid) = term_id_lower
                        && term.term_id.to_ascii_lowercase() != *target_tid
                    {
                        return false;
                    }
                    if let Some(ref target_loc) = locale_lower {
                        let loc_hit = term.source_locale.to_ascii_lowercase() == *target_loc
                            || term
                                .target_translations
                                .keys()
                                .any(|k| k.to_ascii_lowercase() == *target_loc)
                            || term
                                .missing_locales
                                .iter()
                                .any(|k| k.to_ascii_lowercase() == *target_loc)
                            || term
                                .forbidden_terms
                                .keys()
                                .any(|k| k.to_ascii_lowercase() == *target_loc);
                        if !loc_hit {
                            return false;
                        }
                    }
                    if let Some(ref target_domain) = domain_lower
                        && !term
                            .domain_tags
                            .iter()
                            .any(|d| d.to_ascii_lowercase() == *target_domain)
                    {
                        return false;
                    }
                    if let Some(policy) = filter.lock_policy_filter
                        && term.lock_policy != policy
                    {
                        return false;
                    }
                    if filter.only_with_issues && !term.has_issues {
                        return false;
                    }
                    if filter.only_missing_translations && term.missing_locales.is_empty() {
                        return false;
                    }
                    true
                });

                if locale_lower.is_some() || domain_lower.is_some() {
                    row.rule_rows.retain(|rule| {
                        if let Some(ref target_loc) = locale_lower
                            && !rule.target_locales.is_empty()
                            && !rule
                                .target_locales
                                .iter()
                                .any(|l| l.to_ascii_lowercase() == *target_loc)
                        {
                            return false;
                        }
                        if let Some(ref target_domain) = domain_lower
                            && !rule.domain_tags.is_empty()
                            && !rule
                                .domain_tags
                                .iter()
                                .any(|d| d.to_ascii_lowercase() == *target_domain)
                        {
                            return false;
                        }
                        true
                    });
                }

                if row.term_rows.is_empty() {
                    return false;
                }
            }

            sort_term_rows(&mut row.term_rows, filter.entry_sort_order);
            refresh_snapshot_row_metrics(row);

            if let Some(ref q) = query_lower {
                let seq_str = row.snapshot_seq.to_string();
                let hit = seq_str.contains(q.as_str())
                    || row.glossary_id.to_ascii_lowercase().contains(q.as_str())
                    || row.base_locale.to_ascii_lowercase().contains(q.as_str())
                    || row.reviewer_id.to_ascii_lowercase().contains(q.as_str())
                    || row.verdict.as_str().contains(q.as_str())
                    || row
                        .payload_blake3_hex
                        .to_ascii_lowercase()
                        .contains(q.as_str())
                    || row
                        .content_blake3_hex
                        .to_ascii_lowercase()
                        .contains(q.as_str())
                    || row
                        .tags
                        .iter()
                        .any(|t| t.to_ascii_lowercase().contains(q.as_str()))
                    || row
                        .findings
                        .iter()
                        .any(|f| f.to_ascii_lowercase().contains(q.as_str()))
                    || row.term_rows.iter().any(|t| {
                        t.term_id.to_ascii_lowercase().contains(q.as_str())
                            || t.source_text.to_ascii_lowercase().contains(q.as_str())
                            || t.notes.to_ascii_lowercase().contains(q.as_str())
                            || t.target_translations.iter().any(|(loc, val)| {
                                loc.to_ascii_lowercase().contains(q.as_str())
                                    || val.to_ascii_lowercase().contains(q.as_str())
                            })
                            || t.domain_tags
                                .iter()
                                .any(|d| d.to_ascii_lowercase().contains(q.as_str()))
                    })
                    || row.rule_rows.iter().any(|r| {
                        r.rule_id.to_ascii_lowercase().contains(q.as_str())
                            || r.description.to_ascii_lowercase().contains(q.as_str())
                    });
                if !hit {
                    return false;
                }
            }

            true
        });

        sort_snapshot_rows(&mut next.snapshots, filter.sort_order);

        if let Some(ref mut diff) = next.version_diff {
            diff.term_diffs.retain(|item| {
                if let Some(ref target_tid) = term_id_lower
                    && item.term_id.to_ascii_lowercase() != *target_tid
                {
                    return false;
                }
                if let Some(policy) = filter.lock_policy_filter
                    && item.before_lock_policy != Some(policy)
                    && item.after_lock_policy != Some(policy)
                {
                    return false;
                }
                if let Some(ref target_loc) = locale_lower {
                    let loc_hit = item
                        .added_locales
                        .iter()
                        .chain(item.removed_locales.iter())
                        .chain(item.modified_locales.iter())
                        .any(|l| l.to_ascii_lowercase() == *target_loc);
                    if !loc_hit {
                        return false;
                    }
                }
                if let Some(ref q) = query_lower {
                    let hit = item.term_id.to_ascii_lowercase().contains(q.as_str())
                        || item.kind.as_str().contains(q.as_str());
                    if !hit {
                        return false;
                    }
                }
                true
            });

            diff.rule_diffs.retain(|item| {
                if let Some(ref q) = query_lower {
                    let hit = item.rule_id.to_ascii_lowercase().contains(q.as_str())
                        || item.kind.as_str().contains(q.as_str());
                    if !hit {
                        return false;
                    }
                }
                true
            });

            diff.diff_blake3_hex = compute_version_diff_digest_hex(diff);
        }

        if let Some(ref q) = query_lower {
            next.quarantined_files.retain(|row| {
                row.original_path.to_ascii_lowercase().contains(q.as_str())
                    || row
                        .quarantined_path
                        .to_ascii_lowercase()
                        .contains(q.as_str())
                    || row.error_code.to_ascii_lowercase().contains(q.as_str())
                    || row.reason.to_ascii_lowercase().contains(q.as_str())
                    || row.raw_blake3_hex.to_ascii_lowercase().contains(q.as_str())
            });
        }

        next.alerts.retain(|alert| {
            if let Some(min_sev) = filter.min_alert_severity
                && alert.severity < min_sev
            {
                return false;
            }
            if let Some(kind) = filter.alert_kind_filter
                && alert.kind != kind
            {
                return false;
            }
            if let Some(ref target_tid) = term_id_lower {
                let subj_lower = alert.subject.to_ascii_lowercase();
                let msg_lower = alert.message.to_ascii_lowercase();
                if !subj_lower.contains(target_tid.as_str())
                    && !msg_lower.contains(target_tid.as_str())
                {
                    return false;
                }
            }
            if let Some(ref target_glossary) = glossary_id_lower {
                let subj_lower = alert.subject.to_ascii_lowercase();
                let msg_lower = alert.message.to_ascii_lowercase();
                if !subj_lower.contains(target_glossary.as_str())
                    && !msg_lower.contains(target_glossary.as_str())
                {
                    return false;
                }
            }
            if let Some(ref target_loc) = locale_lower {
                let subj_lower = alert.subject.to_ascii_lowercase();
                let msg_lower = alert.message.to_ascii_lowercase();
                if !subj_lower.contains(target_loc.as_str())
                    && !msg_lower.contains(target_loc.as_str())
                {
                    return false;
                }
            }
            if let Some(ref q) = query_lower {
                let seq_hit = alert
                    .snapshot_seq
                    .is_some_and(|s| s.to_string().contains(q.as_str()));
                let hit = seq_hit
                    || alert.subject.to_ascii_lowercase().contains(q.as_str())
                    || alert.message.to_ascii_lowercase().contains(q.as_str())
                    || alert.kind.as_str().contains(q.as_str());
                if !hit {
                    return false;
                }
            }
            true
        });

        next.recompute_summary_and_digest();
        next
    }

    /// 序列化为规范 LF 结尾 RON 并写入复用缓冲区 `out`（先清空缓冲）。
    ///
    /// # Errors
    /// 当 RON 序列化失败时返回 [`InspectorError::Serialization`]。
    pub fn to_canonical_ron_into(&self, out: &mut String) -> Result<(), InspectorError> {
        out.clear();
        let config = PrettyConfig::new()
            .new_line("\n")
            .indentor("  ")
            .separate_tuple_members(true)
            .enumerate_arrays(false);
        let raw = ron::ser::to_string_pretty(self, config).map_err(|err| {
            InspectorError::Serialization {
                format: "ron",
                message: err.to_string(),
            }
        })?;
        for chunk in raw.split('\r') {
            out.push_str(chunk);
        }
        if !out.ends_with('\n') {
            out.push('\n');
        }
        Ok(())
    }

    /// 序列化为规范 LF 结尾 RON 字符串。
    ///
    /// # Errors
    /// 当 RON 序列化失败时返回 [`InspectorError::Serialization`]。
    pub fn to_canonical_ron(&self) -> Result<String, InspectorError> {
        let mut out = String::with_capacity(1024);
        self.to_canonical_ron_into(&mut out)?;
        Ok(out)
    }

    /// 从 RON 字符串反序列化快照，并校验 `schema_version` 与 `state_hash_blake3`。
    ///
    /// # Errors
    /// 当语法非法、版本号不匹配或摘要篡改时返回 [`InspectorError::Serialization`]。
    pub fn from_ron_str(raw: &str) -> Result<Self, InspectorError> {
        let parsed: Self = ron::from_str(raw).map_err(|err| InspectorError::Serialization {
            format: "ron",
            message: err.to_string(),
        })?;
        parsed.validate_integrity("ron")?;
        Ok(parsed)
    }

    /// 序列化为确定性 LF 结尾 JSON 并写入复用缓冲区 `out`（先清空缓冲）。
    ///
    /// # Errors
    /// 当 JSON 序列化失败时返回 [`InspectorError::Serialization`]。
    pub fn to_deterministic_json_into(
        &self,
        out: &mut String,
        pretty: bool,
    ) -> Result<(), InspectorError> {
        out.clear();
        let raw = if pretty {
            serde_json::to_string_pretty(self)
        } else {
            serde_json::to_string(self)
        }
        .map_err(|err| InspectorError::Serialization {
            format: "json",
            message: err.to_string(),
        })?;
        for chunk in raw.split('\r') {
            out.push_str(chunk);
        }
        if !out.ends_with('\n') {
            out.push('\n');
        }
        Ok(())
    }

    /// 序列化为确定性 LF 结尾 JSON 字符串。
    ///
    /// # Errors
    /// 当 JSON 序列化失败时返回 [`InspectorError::Serialization`]。
    pub fn to_deterministic_json(&self, pretty: bool) -> Result<String, InspectorError> {
        let mut out = String::with_capacity(1024);
        self.to_deterministic_json_into(&mut out, pretty)?;
        Ok(out)
    }

    /// 序列化为规范缩进 LF 结尾 JSON 并写入复用缓冲区 `out`。
    ///
    /// # Errors
    /// 当 JSON 序列化失败时返回 [`InspectorError::Serialization`]。
    pub fn to_canonical_json_into(&self, out: &mut String) -> Result<(), InspectorError> {
        self.to_deterministic_json_into(out, true)
    }

    /// 序列化为规范缩进 LF 结尾 JSON 字符串。
    ///
    /// # Errors
    /// 当 JSON 序列化失败时返回 [`InspectorError::Serialization`]。
    pub fn to_canonical_json(&self) -> Result<String, InspectorError> {
        self.to_deterministic_json(true)
    }

    /// 从 JSON 字符串反序列化快照，并校验 `schema_version` 与 `state_hash_blake3`。
    ///
    /// # Errors
    /// 当语法非法、版本号不匹配或摘要篡改时返回 [`InspectorError::Serialization`]。
    pub fn from_json_str(raw: &str) -> Result<Self, InspectorError> {
        let parsed: Self =
            serde_json::from_str(raw).map_err(|err| InspectorError::Serialization {
                format: "json",
                message: err.to_string(),
            })?;
        parsed.validate_integrity("json")?;
        Ok(parsed)
    }

    /// 生成确定性 LF 结尾只读文本诊断摘要并写入复用缓冲区 `out`。
    pub fn one_click_diagnostic_summary_into(&self, out: &mut String) {
        out.clear();
        let _ = writeln!(
            out,
            "I18n Glossary & Translation Consistency Audit Summary ({})",
            self.summary.health_status.as_str()
        );
        let _ = writeln!(out, "summary: {}", self.summary.one_line_summary);
        let _ = writeln!(
            out,
            "active_seq: {} recovery_source: {} strictest_verdict: {} avg_coverage_bps: {}",
            self.active_seq
                .map_or_else(|| String::from("none"), |s| s.to_string()),
            self.active_recovery_source.as_str(),
            self.summary
                .strictest_verdict
                .map_or("none", I18nGlossaryComplianceVerdictView::as_str),
            self.summary.average_coverage_bps
        );
        let _ = writeln!(out, "state_hash_blake3: {}", self.state_hash_blake3);
        for row in &self.snapshots {
            let _ = writeln!(
                out,
                "snapshot[seq={}][glossary={}][active={}] verdict={} terms={} rules={}/{} conflicts={} forbidden={} missing={} coverage_bps={} verified={}",
                row.snapshot_seq,
                row.glossary_id,
                row.is_active,
                row.verdict.as_str(),
                row.term_count,
                row.enabled_rule_count,
                row.rule_count,
                row.conflict_term_count,
                row.forbidden_violation_count,
                row.missing_translation_term_count,
                row.translation_coverage_bps,
                row.digest_verified
            );
        }
        if let Some(ref diff) = self.version_diff {
            let _ = writeln!(
                out,
                "diff[{}({})->{}({})] verdict={}->{} terms(+{}/-{}/~{}) rules(+{}/-{}/~{}) diff_hash={}",
                diff.from_seq,
                diff.from_glossary_id,
                diff.to_seq,
                diff.to_glossary_id,
                diff.from_verdict.as_str(),
                diff.to_verdict.as_str(),
                diff.added_term_count,
                diff.removed_term_count,
                diff.modified_term_count,
                diff.added_rule_count,
                diff.removed_rule_count,
                diff.modified_rule_count,
                diff.diff_blake3_hex
            );
        }
        for q in &self.quarantined_files {
            let _ = writeln!(
                out,
                "quarantine[{}] original={} isolated={} hash={}",
                q.error_code, q.original_path, q.quarantined_path, q.raw_blake3_hex
            );
        }
        for alert in &self.alerts {
            let _ = writeln!(
                out,
                "alert[{}][{}] subject={} msg={}",
                alert.severity.as_str(),
                alert.kind.as_str(),
                alert.subject,
                alert.message
            );
        }
    }

    /// 生成确定性 LF 结尾只读文本诊断摘要字符串。
    #[must_use]
    pub fn one_click_diagnostic_summary(&self) -> String {
        let mut out = String::with_capacity(384);
        self.one_click_diagnostic_summary_into(&mut out);
        out
    }

    fn validate_integrity(&self, format: &'static str) -> Result<(), InspectorError> {
        if self.schema_version != I18N_GLOSSARY_TERM_PANEL_SCHEMA_VERSION {
            return Err(InspectorError::Serialization {
                format,
                message: format!(
                    "unsupported schema_version {} (expected {})",
                    self.schema_version, I18N_GLOSSARY_TERM_PANEL_SCHEMA_VERSION
                ),
            });
        }
        let expected = encode_lower_hex(&self.compute_state_hash());
        if self.state_hash_blake3 != expected {
            return Err(InspectorError::Serialization {
                format,
                message: format!(
                    "state_hash_blake3 mismatch: found {}, expected {}",
                    self.state_hash_blake3, expected
                ),
            });
        }
        Ok(())
    }

    fn recompute_summary_and_digest(&mut self) {
        let mut severity_counts: BTreeMap<String, usize> = BTreeMap::new();
        for sev in [
            I18nGlossaryTermPanelSeverity::Info,
            I18nGlossaryTermPanelSeverity::Warning,
            I18nGlossaryTermPanelSeverity::Error,
            I18nGlossaryTermPanelSeverity::Critical,
        ] {
            severity_counts.insert(String::from(sev.as_str()), 0);
        }

        let mut alert_kind_counts: BTreeMap<String, usize> = BTreeMap::new();
        let mut highest_severity: Option<I18nGlossaryTermPanelSeverity> = None;
        for alert in &self.alerts {
            *severity_counts
                .entry(String::from(alert.severity.as_str()))
                .or_insert(0) += 1;
            *alert_kind_counts
                .entry(String::from(alert.kind.as_str()))
                .or_insert(0) += 1;
            highest_severity = Some(match highest_severity {
                Some(current) if current >= alert.severity => current,
                _ => alert.severity,
            });
        }

        let mut lock_policy_counts: BTreeMap<String, usize> = BTreeMap::new();
        for policy in [
            I18nGlossaryLockPolicyView::StrictLocked,
            I18nGlossaryLockPolicyView::Preferred,
            I18nGlossaryLockPolicyView::DoNotTranslate,
            I18nGlossaryLockPolicyView::ContextualReview,
        ] {
            lock_policy_counts.insert(String::from(policy.as_str()), 0);
        }

        let mut verdict_counts: BTreeMap<String, usize> = BTreeMap::new();
        for verdict in [
            I18nGlossaryComplianceVerdictView::Compliant,
            I18nGlossaryComplianceVerdictView::CompliantWithWarnings,
            I18nGlossaryComplianceVerdictView::RequireReview,
            I18nGlossaryComplianceVerdictView::Rejected,
        ] {
            verdict_counts.insert(String::from(verdict.as_str()), 0);
        }

        let mut strictest_verdict: Option<I18nGlossaryComplianceVerdictView> = None;
        let mut total_term_count = 0_usize;
        let mut total_rule_count = 0_usize;
        let mut total_enabled_rule_count = 0_usize;
        let mut total_conflict_term_count = 0_usize;
        let mut total_forbidden_violation_count = 0_usize;
        let mut total_missing_translation_term_count = 0_usize;
        let mut total_dnt_mismatch_count = 0_usize;
        let mut total_ambiguous_term_count = 0_usize;
        let mut coverage_sum = 0_u64;

        for row in &self.snapshots {
            strictest_verdict = Some(match strictest_verdict {
                Some(current) if current >= row.verdict => current,
                _ => row.verdict,
            });
            *verdict_counts
                .entry(String::from(row.verdict.as_str()))
                .or_insert(0) += 1;
            total_term_count = total_term_count.saturating_add(row.term_count);
            total_rule_count = total_rule_count.saturating_add(row.rule_count);
            total_enabled_rule_count =
                total_enabled_rule_count.saturating_add(row.enabled_rule_count);
            total_conflict_term_count =
                total_conflict_term_count.saturating_add(row.conflict_term_count);
            total_forbidden_violation_count =
                total_forbidden_violation_count.saturating_add(row.forbidden_violation_count);
            total_missing_translation_term_count = total_missing_translation_term_count
                .saturating_add(row.missing_translation_term_count);
            total_dnt_mismatch_count =
                total_dnt_mismatch_count.saturating_add(row.dnt_mismatch_count);
            total_ambiguous_term_count =
                total_ambiguous_term_count.saturating_add(row.ambiguous_term_count);
            coverage_sum = coverage_sum.saturating_add(u64::from(row.translation_coverage_bps));

            for term in &row.term_rows {
                *lock_policy_counts
                    .entry(String::from(term.lock_policy.as_str()))
                    .or_insert(0) += 1;
            }
        }

        let average_coverage_bps = if self.snapshots.is_empty() {
            I18N_GLOSSARY_TERM_PANEL_BPS_SCALE
        } else {
            (coverage_sum / (self.snapshots.len() as u64))
                .min(u64::from(I18N_GLOSSARY_TERM_PANEL_BPS_SCALE)) as u32
        };

        self.summary.displayed_snapshot_count = self.snapshots.len();
        self.summary.strictest_verdict = strictest_verdict;
        self.summary.total_term_count = total_term_count;
        self.summary.total_rule_count = total_rule_count;
        self.summary.total_enabled_rule_count = total_enabled_rule_count;
        self.summary.total_conflict_term_count = total_conflict_term_count;
        self.summary.total_forbidden_violation_count = total_forbidden_violation_count;
        self.summary.total_missing_translation_term_count = total_missing_translation_term_count;
        self.summary.total_dnt_mismatch_count = total_dnt_mismatch_count;
        self.summary.total_ambiguous_term_count = total_ambiguous_term_count;
        self.summary.average_coverage_bps = average_coverage_bps;
        self.summary.quarantined_file_count = self.quarantined_files.len();
        self.summary.total_alert_count = self.alerts.len();

        let critical_count = severity_counts
            .get(I18nGlossaryTermPanelSeverity::Critical.as_str())
            .copied()
            .unwrap_or(0);
        let error_count = severity_counts
            .get(I18nGlossaryTermPanelSeverity::Error.as_str())
            .copied()
            .unwrap_or(0);
        let warning_count = severity_counts
            .get(I18nGlossaryTermPanelSeverity::Warning.as_str())
            .copied()
            .unwrap_or(0);

        let penalty = (critical_count as u32)
            .saturating_mul(350)
            .saturating_add((error_count as u32).saturating_mul(200))
            .saturating_add((warning_count as u32).saturating_mul(75));
        let health_score_permille = 1000_u32.saturating_sub(penalty);

        let health_status = if critical_count > 0
            || error_count > 0
            || self.summary.tampered_snapshot_count > 0
            || !self.quarantined_files.is_empty()
            || matches!(
                self.active_recovery_source,
                I18nGlossaryTermRecoverySourceView::DegradedToEmpty
            ) {
            I18nGlossaryTermHealthStatus::Unhealthy
        } else if warning_count > 0 || self.active_recovery_source.is_fault_recovery() {
            I18nGlossaryTermHealthStatus::Degraded
        } else {
            I18nGlossaryTermHealthStatus::Healthy
        };

        let one_line_summary = format!(
            "health={} score={}permille snapshots={}/{} active={} verdict={} terms={} rules={}/{} conflicts={} forbidden={} missing={} coverage_bps={} quarantine={} alerts={}",
            health_status.as_str(),
            health_score_permille,
            self.summary.displayed_snapshot_count,
            self.summary.total_snapshot_count,
            self.active_seq
                .map_or_else(|| String::from("none"), |s| s.to_string()),
            strictest_verdict.map_or("none", I18nGlossaryComplianceVerdictView::as_str),
            total_term_count,
            total_enabled_rule_count,
            total_rule_count,
            total_conflict_term_count,
            total_forbidden_violation_count,
            total_missing_translation_term_count,
            average_coverage_bps,
            self.quarantined_files.len(),
            self.alerts.len(),
        );

        self.summary.health_score_permille = health_score_permille;
        self.summary.health_status = health_status;
        self.summary.severity_counts = severity_counts;
        self.summary.alert_kind_counts = alert_kind_counts;
        self.summary.lock_policy_counts = lock_policy_counts;
        self.summary.verdict_counts = verdict_counts;
        self.summary.highest_severity = highest_severity;
        self.summary.one_line_summary = one_line_summary;

        let mut scratch = Vec::with_capacity(512);
        let digest = self.compute_state_hash_into(&mut scratch);
        self.state_hash_blake3 = encode_lower_hex(&digest);
    }
}

/// 有状态多语言术语表与翻译一致性审计无头检视面板。
#[derive(Debug, Clone)]
pub struct I18nGlossaryTermPanel {
    normalized_snapshots: BTreeMap<u64, I18nGlossaryTermSnapshotInput>,
    glossary_id_to_seq: BTreeMap<String, u64>,
    filter: I18nGlossaryTermFilter,
    base_snapshot: I18nGlossaryTermPanelSnapshot,
    latest_snapshot: I18nGlossaryTermPanelSnapshot,
}

impl I18nGlossaryTermPanel {
    /// 执行无状态确定性投影。
    ///
    /// # Errors
    /// 当显式指定的对比序号不存在时返回 [`InspectorError::Asset`]。
    pub fn project(
        input: &I18nGlossaryTermPanelInput,
    ) -> Result<I18nGlossaryTermPanelSnapshot, InspectorError> {
        let (snapshot, _, _) = project_glossary_term_impl(input)?;
        Ok(snapshot)
    }

    /// 从 [`I18nGlossaryTermPanelInput`] 初始化有状态检视面板。
    ///
    /// # Errors
    /// 当初始投影失败时返回 [`InspectorError::Asset`]。
    pub fn from_input(input: &I18nGlossaryTermPanelInput) -> Result<Self, InspectorError> {
        let (base_snapshot, normalized_snapshots, glossary_id_to_seq) =
            project_glossary_term_impl(input)?;
        let latest_snapshot = base_snapshot.clone();
        Ok(Self {
            normalized_snapshots,
            glossary_id_to_seq,
            filter: I18nGlossaryTermFilter::default(),
            base_snapshot,
            latest_snapshot,
        })
    }

    /// 直接以只读方式绑定 [`unbound_engine_persist::I18nGlossaryTermStore`] 并初始化面板。
    ///
    /// # Errors
    /// 当读取历史存储或初始化投影失败时返回 [`InspectorError::Asset`]。
    #[cfg(feature = "debug-overlay")]
    pub fn from_persist_store_readonly(
        store: &unbound_engine_persist::I18nGlossaryTermStore,
    ) -> Result<Self, InspectorError> {
        let input = I18nGlossaryTermPanelInput::from_persist_store_readonly(store)?;
        Self::from_input(&input)
    }

    /// 返回当前生效（已筛选与排序）的面板快照。
    #[must_use]
    pub const fn snapshot(&self) -> &I18nGlossaryTermPanelSnapshot {
        &self.latest_snapshot
    }

    /// 返回未过滤的基础面板快照。
    #[must_use]
    pub const fn unfiltered_snapshot(&self) -> &I18nGlossaryTermPanelSnapshot {
        &self.base_snapshot
    }

    /// 返回当前激活的筛选器配置。
    #[must_use]
    pub const fn filter(&self) -> &I18nGlossaryTermFilter {
        &self.filter
    }

    /// 应用新的筛选器与排序配置，并返回更新后的面板快照。
    pub fn apply_filter(
        &mut self,
        filter: I18nGlossaryTermFilter,
    ) -> &I18nGlossaryTermPanelSnapshot {
        self.filter = filter;
        self.latest_snapshot = self.base_snapshot.filtered(&self.filter);
        &self.latest_snapshot
    }

    /// 重置筛选器为默认状态并返回更新后的快照。
    pub fn reset_filter(&mut self) -> &I18nGlossaryTermPanelSnapshot {
        self.apply_filter(I18nGlossaryTermFilter::default())
    }

    /// 按逻辑快照序号对比任意两版保留快照的差异。
    ///
    /// # Errors
    /// 当 `from_seq` 或 `to_seq` 不存在时返回 [`InspectorError::Asset`]。
    pub fn compare_versions(
        &self,
        from_seq: u64,
        to_seq: u64,
    ) -> Result<I18nGlossaryTermVersionDiff, InspectorError> {
        let from = self
            .normalized_snapshots
            .get(&from_seq)
            .ok_or_else(|| InspectorError::Asset(format!("snapshot_seq {from_seq} not found")))?;
        let to = self
            .normalized_snapshots
            .get(&to_seq)
            .ok_or_else(|| InspectorError::Asset(format!("snapshot_seq {to_seq} not found")))?;
        Ok(compute_version_diff(from, to))
    }

    /// 按术语表 ID（`glossary_id`）对比任意两版保留快照的差异。
    ///
    /// # Errors
    /// 当任一 `glossary_id` 不存在时返回 [`InspectorError::Asset`]。
    pub fn compare_glossary_ids(
        &self,
        from_glossary_id: &str,
        to_glossary_id: &str,
    ) -> Result<I18nGlossaryTermVersionDiff, InspectorError> {
        let from_seq = *self
            .glossary_id_to_seq
            .get(from_glossary_id)
            .ok_or_else(|| {
                InspectorError::Asset(format!("glossary_id `{from_glossary_id}` not found"))
            })?;
        let to_seq = *self.glossary_id_to_seq.get(to_glossary_id).ok_or_else(|| {
            InspectorError::Asset(format!("glossary_id `{to_glossary_id}` not found"))
        })?;
        self.compare_versions(from_seq, to_seq)
    }

    /// 切换面板当前选中的历史对比序号对，并重新应用当前筛选器。
    ///
    /// # Errors
    /// 当任一逻辑序号不存在时返回 [`InspectorError::Asset`]。
    pub fn set_compare_pair(
        &mut self,
        from_seq: u64,
        to_seq: u64,
    ) -> Result<&I18nGlossaryTermPanelSnapshot, InspectorError> {
        let diff = self.compare_versions(from_seq, to_seq)?;
        self.base_snapshot.version_diff = Some(diff);
        self.base_snapshot.recompute_summary_and_digest();
        self.latest_snapshot = self.base_snapshot.filtered(&self.filter);
        Ok(&self.latest_snapshot)
    }

    /// 将当前面板快照序列化为规范 LF 结尾 RON 写入复用缓冲区 `out`。
    ///
    /// # Errors
    /// 当 RON 序列化失败时返回 [`InspectorError::Serialization`]。
    pub fn to_canonical_ron_into(&self, out: &mut String) -> Result<(), InspectorError> {
        self.latest_snapshot.to_canonical_ron_into(out)
    }

    /// 将当前面板快照序列化为规范 LF 结尾 RON 字符串。
    ///
    /// # Errors
    /// 当 RON 序列化失败时返回 [`InspectorError::Serialization`]。
    pub fn to_canonical_ron(&self) -> Result<String, InspectorError> {
        self.latest_snapshot.to_canonical_ron()
    }

    /// 将当前面板快照序列化为确定性 LF 结尾 JSON 写入复用缓冲区 `out`。
    ///
    /// # Errors
    /// 当 JSON 序列化失败时返回 [`InspectorError::Serialization`]。
    pub fn to_deterministic_json_into(
        &self,
        out: &mut String,
        pretty: bool,
    ) -> Result<(), InspectorError> {
        self.latest_snapshot.to_deterministic_json_into(out, pretty)
    }

    /// 将当前面板快照序列化为确定性 LF 结尾 JSON 字符串。
    ///
    /// # Errors
    /// 当 JSON 序列化失败时返回 [`InspectorError::Serialization`]。
    pub fn to_deterministic_json(&self, pretty: bool) -> Result<String, InspectorError> {
        self.latest_snapshot.to_deterministic_json(pretty)
    }

    /// 将当前面板快照序列化为规范缩进 JSON 写入复用缓冲区 `out`。
    ///
    /// # Errors
    /// 当 JSON 序列化失败时返回 [`InspectorError::Serialization`]。
    pub fn to_canonical_json_into(&self, out: &mut String) -> Result<(), InspectorError> {
        self.latest_snapshot.to_canonical_json_into(out)
    }

    /// 将当前面板快照序列化为规范缩进 JSON 字符串。
    ///
    /// # Errors
    /// 当 JSON 序列化失败时返回 [`InspectorError::Serialization`]。
    pub fn to_canonical_json(&self) -> Result<String, InspectorError> {
        self.latest_snapshot.to_canonical_json()
    }

    /// 生成确定性 LF 结尾只读文本诊断摘要并写入复用缓冲区 `out`。
    pub fn one_click_diagnostic_summary_into(&self, out: &mut String) {
        self.latest_snapshot.one_click_diagnostic_summary_into(out);
    }

    /// 生成确定性 LF 结尾只读文本诊断摘要字符串。
    #[must_use]
    pub fn one_click_diagnostic_summary(&self) -> String {
        self.latest_snapshot.one_click_diagnostic_summary()
    }
}

/// 独立计算任意两份多语言术语表快照输入之间的确定性差异报告。
#[must_use]
pub fn diff_i18n_glossary_term_panel_snapshots(
    from: &I18nGlossaryTermSnapshotInput,
    to: &I18nGlossaryTermSnapshotInput,
) -> I18nGlossaryTermVersionDiff {
    let norm_from = normalize_snapshot_input(from);
    let norm_to = normalize_snapshot_input(to);
    compute_version_diff(&norm_from, &norm_to)
}

fn normalize_snapshot_input(raw: &I18nGlossaryTermSnapshotInput) -> I18nGlossaryTermSnapshotInput {
    let mut snap = raw.clone();
    snap.terms.sort_by(|a, b| a.term_id.cmp(&b.term_id));
    snap.rules.sort_by(|a, b| a.rule_id.cmp(&b.rule_id));
    snap
}

type ProjectionResult = (
    I18nGlossaryTermPanelSnapshot,
    BTreeMap<u64, I18nGlossaryTermSnapshotInput>,
    BTreeMap<String, u64>,
);

fn project_glossary_term_impl(
    input: &I18nGlossaryTermPanelInput,
) -> Result<ProjectionResult, InspectorError> {
    let active_recovery_source = input
        .recovery
        .as_ref()
        .map_or(I18nGlossaryTermRecoverySourceView::PrimaryIntact, |r| {
            r.active_recovery_source
        });
    let active_seq = input
        .active_seq
        .or_else(|| input.recovery.as_ref().and_then(|r| r.active_seq));

    let mut alerts: Vec<I18nGlossaryTermAlert> = Vec::new();
    let mut normalized_map: BTreeMap<u64, I18nGlossaryTermSnapshotInput> = BTreeMap::new();
    let mut duplicate_seqs: BTreeSet<u64> = BTreeSet::new();

    let mut raw_snapshots: Vec<I18nGlossaryTermSnapshotInput> = input
        .snapshots
        .iter()
        .map(normalize_snapshot_input)
        .collect();
    raw_snapshots.sort_by(|a, b| {
        a.snapshot_seq
            .cmp(&b.snapshot_seq)
            .then_with(|| a.glossary_id.cmp(&b.glossary_id))
            .then_with(|| a.content_blake3_hex.cmp(&b.content_blake3_hex))
            .then_with(|| a.payload_blake3_hex.cmp(&b.payload_blake3_hex))
    });

    for snap in raw_snapshots {
        if normalized_map.contains_key(&snap.snapshot_seq) {
            duplicate_seqs.insert(snap.snapshot_seq);
        }
        normalized_map.insert(snap.snapshot_seq, snap);
    }

    for dup_seq in duplicate_seqs {
        alerts.push(make_alert(
            I18nGlossaryTermAlertKind::DuplicateSnapshotSequence,
            Some(dup_seq),
            format!("seq:{dup_seq}"),
            format!("duplicate snapshot sequence {dup_seq} detected in input"),
        ));
    }

    let mut glossary_id_to_seq: BTreeMap<String, u64> = BTreeMap::new();
    let mut duplicate_glossary_ids: BTreeSet<String> = BTreeSet::new();
    for (&seq, snap) in &normalized_map {
        if glossary_id_to_seq
            .insert(snap.glossary_id.clone(), seq)
            .is_some()
        {
            duplicate_glossary_ids.insert(snap.glossary_id.clone());
        }
    }
    for dup_id in duplicate_glossary_ids {
        alerts.push(make_alert(
            I18nGlossaryTermAlertKind::DuplicateGlossaryId,
            glossary_id_to_seq.get(&dup_id).copied(),
            format!("glossary:{dup_id}"),
            format!("duplicate glossary_id `{dup_id}` detected across retained snapshots"),
        ));
    }

    match active_recovery_source {
        I18nGlossaryTermRecoverySourceView::BackupFile => {
            alerts.push(make_alert(
                I18nGlossaryTermAlertKind::ActiveRecoveredFromBackup,
                active_seq,
                String::from("active_snapshot"),
                String::from("active i18n glossary term snapshot was recovered from .bak backup"),
            ));
        }
        I18nGlossaryTermRecoverySourceView::LatestValidHistory => {
            alerts.push(make_alert(
                I18nGlossaryTermAlertKind::ActiveRecoveredFromHistory,
                active_seq,
                String::from("active_snapshot"),
                String::from(
                    "active i18n glossary term snapshot fell back to latest valid history snapshot",
                ),
            ));
        }
        I18nGlossaryTermRecoverySourceView::DegradedToEmpty => {
            alerts.push(make_alert(
                I18nGlossaryTermAlertKind::ActiveDegradedToEmpty,
                None,
                String::from("active_snapshot"),
                String::from(
                    "active i18n glossary term snapshot was corrupted with no valid backup or history; degraded to empty",
                ),
            ));
        }
        I18nGlossaryTermRecoverySourceView::PrimaryIntact
        | I18nGlossaryTermRecoverySourceView::Empty => {}
    }

    if let Some(seq) = active_seq {
        if !normalized_map.contains_key(&seq) {
            alerts.push(make_alert(
                I18nGlossaryTermAlertKind::ActiveSequenceNotInHistory,
                Some(seq),
                format!("seq:{seq}"),
                format!("active snapshot sequence {seq} is missing from retained history"),
            ));
        }
    } else if !normalized_map.is_empty()
        && !matches!(
            active_recovery_source,
            I18nGlossaryTermRecoverySourceView::DegradedToEmpty
        )
    {
        alerts.push(make_alert(
            I18nGlossaryTermAlertKind::ActiveSnapshotMissing,
            None,
            String::from("active_snapshot"),
            String::from("history contains snapshots but no active sequence is set"),
        ));
    }

    let mut rows: Vec<I18nGlossaryTermSnapshotRow> = Vec::with_capacity(normalized_map.len());
    let mut verified_snapshot_count = 0_usize;
    let mut tampered_snapshot_count = 0_usize;
    let mut prev_seq: Option<u64> = None;

    for (seq, snap) in &normalized_map {
        if let Some(prev) = prev_seq
            && *seq > prev.saturating_add(1)
        {
            alerts.push(make_alert(
                I18nGlossaryTermAlertKind::SequenceGapDetected,
                Some(*seq),
                format!("seq:{prev}->{seq}"),
                format!("logical sequence gap detected between {prev} and {seq}"),
            ));
        }
        prev_seq = Some(*seq);

        if snap.is_fully_verified() {
            verified_snapshot_count += 1;
        } else {
            tampered_snapshot_count += 1;
            if !snap.payload_digest_verified {
                alerts.push(make_alert(
                    I18nGlossaryTermAlertKind::PayloadDigestMismatch,
                    Some(*seq),
                    format!("seq:{seq}:payload"),
                    format!(
                        "snapshot seq {seq} (`{}`) failed payload_blake3_hex verification",
                        snap.glossary_id
                    ),
                ));
            }
            if !snap.content_digest_verified {
                alerts.push(make_alert(
                    I18nGlossaryTermAlertKind::ContentDigestMismatch,
                    Some(*seq),
                    format!("seq:{seq}:content"),
                    format!(
                        "snapshot seq {seq} (`{}`) failed content_blake3_hex verification",
                        snap.glossary_id
                    ),
                ));
            }
        }

        let is_active = active_seq == Some(*seq);
        let row = build_snapshot_row(snap, is_active, &input.expected_target_locales, &mut alerts);
        rows.push(row);
    }

    sort_snapshot_rows(&mut rows, I18nGlossaryTermSortOrder::SequenceDesc);

    let mut quarantine_dedup: BTreeMap<(String, String, String), I18nGlossaryTermQuarantineRow> =
        BTreeMap::new();
    for q in &input.quarantined_files {
        insert_quarantine_row(&mut quarantine_dedup, q);
    }
    let mut removed_temp_file_count = 0_usize;
    let mut cleaned_backup_count = 0_usize;
    let mut restored_history_count = 0_usize;
    if let Some(ref recovery) = input.recovery {
        for q in &recovery.quarantined_files {
            insert_quarantine_row(&mut quarantine_dedup, q);
        }
        removed_temp_file_count = recovery.removed_temp_files.len();
        cleaned_backup_count = recovery.cleaned_backups.len();
        restored_history_count = recovery.restored_history_sequences.len();
        if removed_temp_file_count > 0 || cleaned_backup_count > 0 {
            alerts.push(make_alert(
                I18nGlossaryTermAlertKind::TempFilesCleaned,
                active_seq,
                String::from("recovery_cleanup"),
                format!(
                    "cleaned {removed_temp_file_count} stale temp file(s) and {cleaned_backup_count} backup file(s)"
                ),
            ));
        }
    }
    let quarantined_files: Vec<I18nGlossaryTermQuarantineRow> =
        quarantine_dedup.into_values().collect();
    for q in &quarantined_files {
        alerts.push(make_alert(
            I18nGlossaryTermAlertKind::QuarantinedCorruptedFile,
            None,
            q.original_path.clone(),
            format!("quarantined [{}]: {}", q.error_code, q.reason),
        ));
    }

    let version_diff = match (input.compare_from_seq, input.compare_to_seq) {
        (Some(from_seq), Some(to_seq)) => {
            let from = normalized_map.get(&from_seq).ok_or_else(|| {
                InspectorError::Asset(format!("compare_from_seq {from_seq} not found"))
            })?;
            let to = normalized_map.get(&to_seq).ok_or_else(|| {
                InspectorError::Asset(format!("compare_to_seq {to_seq} not found"))
            })?;
            Some(compute_version_diff(from, to))
        }
        (Some(from_seq), None) => {
            let to_seq = active_seq
                .filter(|s| normalized_map.contains_key(s))
                .or_else(|| normalized_map.keys().next_back().copied())
                .ok_or_else(|| {
                    InspectorError::Asset(String::from("no target snapshot available for diff"))
                })?;
            let from = normalized_map.get(&from_seq).ok_or_else(|| {
                InspectorError::Asset(format!("compare_from_seq {from_seq} not found"))
            })?;
            let to = &normalized_map[&to_seq];
            Some(compute_version_diff(from, to))
        }
        (None, Some(to_seq)) => {
            let to = normalized_map.get(&to_seq).ok_or_else(|| {
                InspectorError::Asset(format!("compare_to_seq {to_seq} not found"))
            })?;
            let from = normalized_map
                .range(..to_seq)
                .next_back()
                .map(|(_, s)| s)
                .ok_or_else(|| {
                    InspectorError::Asset(format!(
                        "no preceding snapshot before compare_to_seq {to_seq}"
                    ))
                })?;
            Some(compute_version_diff(from, to))
        }
        (None, None) => {
            let target_seq = active_seq
                .filter(|s| normalized_map.contains_key(s))
                .or_else(|| normalized_map.keys().next_back().copied());
            target_seq.and_then(|to_seq| {
                normalized_map
                    .range(..to_seq)
                    .next_back()
                    .map(|(_, from)| compute_version_diff(from, &normalized_map[&to_seq]))
            })
        }
    };

    if let Some(ref diff) = version_diff
        && diff.to_verdict > diff.from_verdict
    {
        alerts.push(make_alert(
            I18nGlossaryTermAlertKind::VerdictTightened,
            Some(diff.to_seq),
            format!("{}->{}", diff.from_glossary_id, diff.to_glossary_id),
            format!(
                "compliance verdict tightened from {} to {} between seq {} and seq {}",
                diff.from_verdict.as_str(),
                diff.to_verdict.as_str(),
                diff.from_seq,
                diff.to_seq
            ),
        ));
    }

    sort_alerts(&mut alerts);

    let total_snapshot_count = normalized_map.len();
    let oldest_seq = normalized_map.keys().next().copied();
    let latest_seq = normalized_map.keys().next_back().copied();
    let history_utilization_bps = input.max_history_limit.and_then(|limit| {
        if limit == 0 {
            None
        } else {
            let scaled = (total_snapshot_count as u64)
                .saturating_mul(u64::from(I18N_GLOSSARY_TERM_PANEL_BPS_SCALE));
            Some(
                (scaled / (limit as u64)).min(u64::from(I18N_GLOSSARY_TERM_PANEL_BPS_SCALE)) as u32,
            )
        }
    });

    let summary = I18nGlossaryTermSummary {
        total_snapshot_count,
        displayed_snapshot_count: rows.len(),
        verified_snapshot_count,
        tampered_snapshot_count,
        active_seq,
        latest_seq,
        oldest_seq,
        strictest_verdict: None,
        total_term_count: 0,
        total_rule_count: 0,
        total_enabled_rule_count: 0,
        total_conflict_term_count: 0,
        total_forbidden_violation_count: 0,
        total_missing_translation_term_count: 0,
        total_dnt_mismatch_count: 0,
        total_ambiguous_term_count: 0,
        average_coverage_bps: I18N_GLOSSARY_TERM_PANEL_BPS_SCALE,
        active_recovery_source,
        quarantined_file_count: quarantined_files.len(),
        removed_temp_file_count,
        cleaned_backup_count,
        restored_history_count,
        max_history_limit: input.max_history_limit,
        history_utilization_bps,
        health_score_permille: 1000,
        health_status: I18nGlossaryTermHealthStatus::Healthy,
        total_alert_count: alerts.len(),
        severity_counts: BTreeMap::new(),
        alert_kind_counts: BTreeMap::new(),
        lock_policy_counts: BTreeMap::new(),
        verdict_counts: BTreeMap::new(),
        highest_severity: None,
        one_line_summary: String::new(),
    };

    let mut snapshot = I18nGlossaryTermPanelSnapshot {
        schema_version: I18N_GLOSSARY_TERM_PANEL_SCHEMA_VERSION,
        active_seq,
        active_recovery_source,
        filter: I18nGlossaryTermFilter::default(),
        snapshots: rows,
        version_diff,
        quarantined_files,
        alerts,
        summary,
        state_hash_blake3: String::new(),
    };
    snapshot.recompute_summary_and_digest();

    Ok((snapshot, normalized_map, glossary_id_to_seq))
}

fn domains_overlap(a: &BTreeSet<String>, b: &BTreeSet<String>) -> bool {
    if a.is_empty() || b.is_empty() {
        return true;
    }
    a.iter().any(|tag| b.contains(tag))
}

fn build_snapshot_row(
    snap: &I18nGlossaryTermSnapshotInput,
    is_active: bool,
    explicit_expected_locales: &BTreeSet<String>,
    alerts: &mut Vec<I18nGlossaryTermAlert>,
) -> I18nGlossaryTermSnapshotRow {
    let mut expected_locales: BTreeSet<String> = explicit_expected_locales.clone();
    if expected_locales.is_empty() {
        for term in &snap.terms {
            for loc in term.target_translations.keys() {
                expected_locales.insert(loc.clone());
            }
        }
    }

    // 跨术语冲突检测：同 (source_locale, source_text) 且领域重叠时，锁定策略或共享语言译文冲突
    let mut conflicts_by_term: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut by_source: BTreeMap<(&str, &str), Vec<&I18nGlossaryTermEntryInput>> = BTreeMap::new();
    for term in &snap.terms {
        let group = by_source
            .entry((term.source_locale.as_str(), term.source_text.as_str()))
            .or_default();
        for existing in group.iter() {
            if domains_overlap(&existing.domain_tags, &term.domain_tags) {
                let mut reason_opt: Option<String> = None;
                if existing.lock_policy != term.lock_policy {
                    reason_opt = Some(format!(
                        "conflicting lock_policy `{}` vs `{}` in overlapping domain scope",
                        existing.lock_policy.as_str(),
                        term.lock_policy.as_str()
                    ));
                } else {
                    for (loc, existing_tr) in &existing.target_translations {
                        if let Some(other_tr) = term.target_translations.get(loc)
                            && existing_tr != other_tr
                        {
                            reason_opt = Some(format!(
                                "conflicting `{loc}` translation `{existing_tr}` vs `{other_tr}` in overlapping domain scope"
                            ));
                            break;
                        }
                    }
                }
                if let Some(reason) = reason_opt {
                    conflicts_by_term
                        .entry(existing.term_id.clone())
                        .or_default()
                        .insert(term.term_id.clone());
                    conflicts_by_term
                        .entry(term.term_id.clone())
                        .or_default()
                        .insert(existing.term_id.clone());
                    alerts.push(make_alert(
                        I18nGlossaryTermAlertKind::TermConflictDetected,
                        Some(snap.snapshot_seq),
                        format!("{}:{}:{}", snap.glossary_id, existing.term_id, term.term_id),
                        format!(
                            "term conflict between `{}` and `{}` for ({}, `{}`): {}",
                            existing.term_id,
                            term.term_id,
                            term.source_locale,
                            term.source_text,
                            reason
                        ),
                    ));
                }
            }
        }
        group.push(term);
    }

    let mut term_rows: Vec<I18nGlossaryTermRow> = Vec::with_capacity(snap.terms.len());
    for term in &snap.terms {
        let subject = format!("{}:{}", snap.glossary_id, term.term_id);

        // 1. 缺失目标语言译文检测
        let mut missing_locales = Vec::new();
        for loc in &expected_locales {
            match term.target_translations.get(loc) {
                Some(tr) if !tr.trim().is_empty() => {}
                _ => missing_locales.push(loc.clone()),
            }
        }
        if term.target_translations.is_empty() && expected_locales.is_empty() {
            missing_locales.push(String::from("*"));
        }
        if !missing_locales.is_empty() {
            alerts.push(make_alert(
                I18nGlossaryTermAlertKind::MissingTranslation,
                Some(snap.snapshot_seq),
                subject.clone(),
                format!(
                    "term `{}` is missing translation(s) for locale(s): {}",
                    term.term_id,
                    missing_locales.join(", ")
                ),
            ));
        }

        // 2. 禁用词命中检测
        let mut forbidden_hits = Vec::new();
        for (loc, phrases) in &term.forbidden_terms {
            if let Some(translation) = term.target_translations.get(loc) {
                let translation_lower = translation.to_lowercase();
                for phrase in phrases {
                    if !phrase.is_empty()
                        && (translation.contains(phrase.as_str())
                            || translation_lower.contains(&phrase.to_lowercase()))
                    {
                        forbidden_hits.push(format!("{loc}:{phrase}"));
                        alerts.push(make_alert(
                            I18nGlossaryTermAlertKind::ForbiddenTermViolation,
                            Some(snap.snapshot_seq),
                            format!("{subject}:{loc}"),
                            format!(
                                "term `{}` translation for `{loc}` contains forbidden term `{phrase}`",
                                term.term_id
                            ),
                        ));
                    }
                }
            }
        }
        forbidden_hits.sort();
        forbidden_hits.dedup();

        // 3. DoNotTranslate 译文一致性检测
        let mut dnt_mismatch_locales = Vec::new();
        if term.lock_policy == I18nGlossaryLockPolicyView::DoNotTranslate {
            for (loc, translation) in &term.target_translations {
                if translation != &term.source_text {
                    dnt_mismatch_locales.push(loc.clone());
                    alerts.push(make_alert(
                        I18nGlossaryTermAlertKind::DoNotTranslateMismatch,
                        Some(snap.snapshot_seq),
                        format!("{subject}:{loc}"),
                        format!(
                            "DoNotTranslate term `{}` translation for `{loc}` (`{translation}`) differs from source_text `{}`",
                            term.term_id, term.source_text
                        ),
                    ));
                }
            }
        }

        // 4. 歧义词 / 语境审阅提醒
        let needs_contextual_review = !term.ambiguous_terms.is_empty()
            || term.lock_policy == I18nGlossaryLockPolicyView::ContextualReview;
        if needs_contextual_review {
            alerts.push(make_alert(
                I18nGlossaryTermAlertKind::AmbiguousTermReviewNeeded,
                Some(snap.snapshot_seq),
                subject,
                format!(
                    "term `{}` requires contextual disambiguation review (policy={}, ambiguous={})",
                    term.term_id,
                    term.lock_policy.as_str(),
                    term.ambiguous_terms.len()
                ),
            ));
        }

        let conflict_term_ids: Vec<String> = conflicts_by_term
            .get(&term.term_id)
            .map(|set| set.iter().cloned().collect())
            .unwrap_or_default();

        let severity = if !forbidden_hits.is_empty() || !dnt_mismatch_locales.is_empty() {
            I18nGlossaryTermPanelSeverity::Critical
        } else if !conflict_term_ids.is_empty() {
            I18nGlossaryTermPanelSeverity::Error
        } else if !missing_locales.is_empty() || needs_contextual_review {
            I18nGlossaryTermPanelSeverity::Warning
        } else {
            I18nGlossaryTermPanelSeverity::Info
        };

        let has_issues = !forbidden_hits.is_empty()
            || !dnt_mismatch_locales.is_empty()
            || !conflict_term_ids.is_empty()
            || !missing_locales.is_empty()
            || needs_contextual_review;

        term_rows.push(I18nGlossaryTermRow {
            term_id: term.term_id.clone(),
            source_locale: term.source_locale.clone(),
            source_text: term.source_text.clone(),
            target_translations: term.target_translations.clone(),
            lock_policy: term.lock_policy,
            forbidden_terms: term.forbidden_terms.clone(),
            ambiguous_terms: term.ambiguous_terms.iter().cloned().collect(),
            domain_tags: term.domain_tags.iter().cloned().collect(),
            notes: term.notes.clone(),
            missing_locales,
            forbidden_hits,
            conflict_term_ids,
            do_not_translate_mismatch_locales: dnt_mismatch_locales,
            has_issues,
            severity,
        });
    }

    let mut rule_rows: Vec<I18nGlossaryRuleRow> = Vec::with_capacity(snap.rules.len());
    for rule in &snap.rules {
        if !rule.enabled && rule.severity.is_blocking() {
            alerts.push(make_alert(
                I18nGlossaryTermAlertKind::DisabledBlockingRule,
                Some(snap.snapshot_seq),
                format!("{}:rule:{}", snap.glossary_id, rule.rule_id),
                format!(
                    "blocking consistency rule `{}` (`{}`) is disabled",
                    rule.rule_id,
                    rule.kind.as_str()
                ),
            ));
        }
        rule_rows.push(I18nGlossaryRuleRow {
            rule_id: rule.rule_id.clone(),
            kind: rule.kind,
            severity: rule.severity,
            panel_severity: classify_glossary_rule_severity(rule.severity),
            enabled: rule.enabled,
            target_locales: rule.target_locales.iter().cloned().collect(),
            domain_tags: rule.domain_tags.iter().cloned().collect(),
            description: rule.description.clone(),
        });
    }

    let review = &snap.compliance_review;
    let blocking_ok =
        review.blocking_count == 0 || review.verdict == I18nGlossaryComplianceVerdictView::Rejected;
    let error_ok = review.error_count == 0
        || !matches!(
            review.verdict,
            I18nGlossaryComplianceVerdictView::Compliant
                | I18nGlossaryComplianceVerdictView::CompliantWithWarnings
        );
    let warning_ok =
        review.warning_count == 0 || review.verdict != I18nGlossaryComplianceVerdictView::Compliant;
    let compliance_policy_consistent = blocking_ok && error_ok && warning_ok;

    if !compliance_policy_consistent {
        alerts.push(make_alert(
            I18nGlossaryTermAlertKind::CompliancePolicyViolation,
            Some(snap.snapshot_seq),
            format!("glossary:{}:review", snap.glossary_id),
            format!(
                "compliance review in seq {} (`{}`) violates severity-to-verdict hard policy",
                snap.snapshot_seq, snap.glossary_id
            ),
        ));
    }

    match review.verdict {
        I18nGlossaryComplianceVerdictView::Rejected => {
            alerts.push(make_alert(
                I18nGlossaryTermAlertKind::ComplianceRejected,
                Some(snap.snapshot_seq),
                format!("glossary:{}", snap.glossary_id),
                format!(
                    "glossary `{}` rejected by reviewer `{}` (blocking={}, error={})",
                    snap.glossary_id, review.reviewer_id, review.blocking_count, review.error_count
                ),
            ));
        }
        I18nGlossaryComplianceVerdictView::RequireReview => {
            alerts.push(make_alert(
                I18nGlossaryTermAlertKind::ComplianceReviewRequired,
                Some(snap.snapshot_seq),
                format!("glossary:{}", snap.glossary_id),
                format!(
                    "glossary `{}` requires manual review by `{}` (error={}, warning={})",
                    snap.glossary_id, review.reviewer_id, review.error_count, review.warning_count
                ),
            ));
        }
        I18nGlossaryComplianceVerdictView::CompliantWithWarnings => {
            alerts.push(make_alert(
                I18nGlossaryTermAlertKind::ComplianceWarningsPresent,
                Some(snap.snapshot_seq),
                format!("glossary:{}", snap.glossary_id),
                format!(
                    "glossary `{}` approved with warnings by `{}` (warning={})",
                    snap.glossary_id, review.reviewer_id, review.warning_count
                ),
            ));
        }
        I18nGlossaryComplianceVerdictView::Compliant => {}
    }

    sort_term_rows(&mut term_rows, I18nGlossaryEntrySortOrder::TermIdAsc);

    let mut row = I18nGlossaryTermSnapshotRow {
        snapshot_seq: snap.snapshot_seq,
        is_active,
        glossary_id: snap.glossary_id.clone(),
        base_locale: snap.base_locale.clone(),
        term_count: 0,
        rule_count: 0,
        enabled_rule_count: 0,
        target_locale_count: expected_locales.len(),
        conflict_term_count: 0,
        forbidden_violation_count: 0,
        missing_translation_term_count: 0,
        dnt_mismatch_count: 0,
        ambiguous_term_count: 0,
        translation_coverage_bps: I18N_GLOSSARY_TERM_PANEL_BPS_SCALE,
        verdict: review.verdict,
        is_publishable: review.verdict.is_publishable(),
        reviewer_id: review.reviewer_id.clone(),
        review_epoch: review.review_epoch,
        info_count: review.info_count,
        warning_count: review.warning_count,
        error_count: review.error_count,
        blocking_count: review.blocking_count,
        compliance_policy_consistent,
        findings: review.findings.clone(),
        highest_alert_severity: I18nGlossaryTermPanelSeverity::Info,
        tags: snap.tags.iter().cloned().collect(),
        metadata: snap.metadata.clone(),
        payload_blake3_hex: snap.payload_blake3_hex.clone(),
        content_blake3_hex: snap.content_blake3_hex.clone(),
        payload_digest_verified: snap.payload_digest_verified,
        content_digest_verified: snap.content_digest_verified,
        digest_verified: snap.is_fully_verified(),
        term_rows,
        rule_rows,
    };
    refresh_snapshot_row_metrics(&mut row);
    row
}

fn refresh_snapshot_row_metrics(row: &mut I18nGlossaryTermSnapshotRow) {
    row.term_count = row.term_rows.len();
    row.rule_count = row.rule_rows.len();
    row.enabled_rule_count = row.rule_rows.iter().filter(|r| r.enabled).count();

    let mut conflict_count = 0_usize;
    let mut forbidden_count = 0_usize;
    let mut missing_count = 0_usize;
    let mut dnt_count = 0_usize;
    let mut ambiguous_count = 0_usize;
    let mut total_slots = 0_u64;
    let mut filled_slots = 0_u64;

    for term in &row.term_rows {
        if !term.conflict_term_ids.is_empty() {
            conflict_count += 1;
        }
        if !term.forbidden_hits.is_empty() {
            forbidden_count += 1;
        }
        if !term.missing_locales.is_empty() {
            missing_count += 1;
        }
        if !term.do_not_translate_mismatch_locales.is_empty() {
            dnt_count += 1;
        }
        if !term.ambiguous_terms.is_empty()
            || term.lock_policy == I18nGlossaryLockPolicyView::ContextualReview
        {
            ambiguous_count += 1;
        }
        let non_empty_translations = term
            .target_translations
            .values()
            .filter(|v| !v.trim().is_empty())
            .count() as u64;
        let missing_slots = term.missing_locales.len() as u64;
        filled_slots = filled_slots.saturating_add(non_empty_translations);
        total_slots =
            total_slots.saturating_add(non_empty_translations.saturating_add(missing_slots));
    }

    row.conflict_term_count = conflict_count;
    row.forbidden_violation_count = forbidden_count;
    row.missing_translation_term_count = missing_count;
    row.dnt_mismatch_count = dnt_count;
    row.ambiguous_term_count = ambiguous_count;
    row.translation_coverage_bps = filled_slots
        .saturating_mul(u64::from(I18N_GLOSSARY_TERM_PANEL_BPS_SCALE))
        .checked_div(total_slots)
        .map_or(I18N_GLOSSARY_TERM_PANEL_BPS_SCALE, |bps| {
            bps.min(u64::from(I18N_GLOSSARY_TERM_PANEL_BPS_SCALE)) as u32
        });

    let mut highest = if !row.digest_verified || !row.compliance_policy_consistent {
        I18nGlossaryTermPanelSeverity::Critical
    } else {
        classify_glossary_verdict_severity(row.verdict)
    };
    for term in &row.term_rows {
        if term.severity > highest {
            highest = term.severity;
        }
    }
    row.highest_alert_severity = highest;
}

fn compute_version_diff(
    from: &I18nGlossaryTermSnapshotInput,
    to: &I18nGlossaryTermSnapshotInput,
) -> I18nGlossaryTermVersionDiff {
    let from_terms: BTreeMap<&str, &I18nGlossaryTermEntryInput> =
        from.terms.iter().map(|t| (t.term_id.as_str(), t)).collect();
    let to_terms: BTreeMap<&str, &I18nGlossaryTermEntryInput> =
        to.terms.iter().map(|t| (t.term_id.as_str(), t)).collect();

    let mut all_term_ids: BTreeSet<&str> = BTreeSet::new();
    all_term_ids.extend(from_terms.keys().copied());
    all_term_ids.extend(to_terms.keys().copied());

    let mut added_term_count = 0_usize;
    let mut removed_term_count = 0_usize;
    let mut modified_term_count = 0_usize;
    let mut unchanged_term_count = 0_usize;
    let mut term_diffs = Vec::new();

    for term_id in all_term_ids {
        match (from_terms.get(term_id), to_terms.get(term_id)) {
            (None, Some(&after)) => {
                added_term_count += 1;
                term_diffs.push(I18nGlossaryTermDiffRow {
                    term_id: after.term_id.clone(),
                    kind: I18nGlossaryTermDiffKindView::Added,
                    before_lock_policy: None,
                    after_lock_policy: Some(after.lock_policy),
                    added_locales: after.target_translations.keys().cloned().collect(),
                    removed_locales: Vec::new(),
                    modified_locales: Vec::new(),
                });
            }
            (Some(&before), None) => {
                removed_term_count += 1;
                term_diffs.push(I18nGlossaryTermDiffRow {
                    term_id: before.term_id.clone(),
                    kind: I18nGlossaryTermDiffKindView::Removed,
                    before_lock_policy: Some(before.lock_policy),
                    after_lock_policy: None,
                    added_locales: Vec::new(),
                    removed_locales: before.target_translations.keys().cloned().collect(),
                    modified_locales: Vec::new(),
                });
            }
            (Some(&before), Some(&after)) => {
                if before == after {
                    unchanged_term_count += 1;
                } else {
                    modified_term_count += 1;
                    let mut all_locales: BTreeSet<&str> = BTreeSet::new();
                    all_locales.extend(before.target_translations.keys().map(String::as_str));
                    all_locales.extend(after.target_translations.keys().map(String::as_str));

                    let mut added_locales = Vec::new();
                    let mut removed_locales = Vec::new();
                    let mut modified_locales = Vec::new();
                    for loc in all_locales {
                        match (
                            before.target_translations.get(loc),
                            after.target_translations.get(loc),
                        ) {
                            (None, Some(_)) => added_locales.push(loc.to_owned()),
                            (Some(_), None) => removed_locales.push(loc.to_owned()),
                            (Some(b_tr), Some(a_tr)) if b_tr != a_tr => {
                                modified_locales.push(loc.to_owned());
                            }
                            _ => {}
                        }
                    }

                    term_diffs.push(I18nGlossaryTermDiffRow {
                        term_id: before.term_id.clone(),
                        kind: I18nGlossaryTermDiffKindView::Modified,
                        before_lock_policy: Some(before.lock_policy),
                        after_lock_policy: Some(after.lock_policy),
                        added_locales,
                        removed_locales,
                        modified_locales,
                    });
                }
            }
            (None, None) => {}
        }
    }

    let from_rules: BTreeMap<&str, &I18nGlossaryConsistencyRuleInput> =
        from.rules.iter().map(|r| (r.rule_id.as_str(), r)).collect();
    let to_rules: BTreeMap<&str, &I18nGlossaryConsistencyRuleInput> =
        to.rules.iter().map(|r| (r.rule_id.as_str(), r)).collect();

    let mut all_rule_ids: BTreeSet<&str> = BTreeSet::new();
    all_rule_ids.extend(from_rules.keys().copied());
    all_rule_ids.extend(to_rules.keys().copied());

    let mut added_rule_count = 0_usize;
    let mut removed_rule_count = 0_usize;
    let mut modified_rule_count = 0_usize;
    let mut unchanged_rule_count = 0_usize;
    let mut rule_diffs = Vec::new();

    for rule_id in all_rule_ids {
        match (from_rules.get(rule_id), to_rules.get(rule_id)) {
            (None, Some(&after)) => {
                added_rule_count += 1;
                rule_diffs.push(I18nGlossaryRuleDiffRow {
                    rule_id: after.rule_id.clone(),
                    kind: I18nGlossaryTermDiffKindView::Added,
                    before_severity: None,
                    after_severity: Some(after.severity),
                    before_enabled: None,
                    after_enabled: Some(after.enabled),
                });
            }
            (Some(&before), None) => {
                removed_rule_count += 1;
                rule_diffs.push(I18nGlossaryRuleDiffRow {
                    rule_id: before.rule_id.clone(),
                    kind: I18nGlossaryTermDiffKindView::Removed,
                    before_severity: Some(before.severity),
                    after_severity: None,
                    before_enabled: Some(before.enabled),
                    after_enabled: None,
                });
            }
            (Some(&before), Some(&after)) => {
                if before == after {
                    unchanged_rule_count += 1;
                } else {
                    modified_rule_count += 1;
                    rule_diffs.push(I18nGlossaryRuleDiffRow {
                        rule_id: before.rule_id.clone(),
                        kind: I18nGlossaryTermDiffKindView::Modified,
                        before_severity: Some(before.severity),
                        after_severity: Some(after.severity),
                        before_enabled: Some(before.enabled),
                        after_enabled: Some(after.enabled),
                    });
                }
            }
            (None, None) => {}
        }
    }

    let from_verdict = from.compliance_review.verdict;
    let to_verdict = to.compliance_review.verdict;

    let mut diff = I18nGlossaryTermVersionDiff {
        from_seq: from.snapshot_seq,
        to_seq: to.snapshot_seq,
        from_glossary_id: from.glossary_id.clone(),
        to_glossary_id: to.glossary_id.clone(),
        from_payload_blake3_hex: from.payload_blake3_hex.clone(),
        to_payload_blake3_hex: to.payload_blake3_hex.clone(),
        from_verdict,
        to_verdict,
        verdict_changed: from_verdict != to_verdict,
        added_term_count,
        removed_term_count,
        modified_term_count,
        unchanged_term_count,
        added_rule_count,
        removed_rule_count,
        modified_rule_count,
        unchanged_rule_count,
        term_diffs,
        rule_diffs,
        diff_blake3_hex: String::new(),
    };
    diff.diff_blake3_hex = compute_version_diff_digest_hex(&diff);
    diff
}

fn insert_quarantine_row(
    map: &mut BTreeMap<(String, String, String), I18nGlossaryTermQuarantineRow>,
    input: &I18nGlossaryTermQuarantineInput,
) {
    let key = (
        input.original_path.clone(),
        input.quarantined_path.clone(),
        input.raw_blake3_hex.clone(),
    );
    map.entry(key)
        .or_insert_with(|| I18nGlossaryTermQuarantineRow {
            original_path: input.original_path.clone(),
            quarantined_path: input.quarantined_path.clone(),
            raw_blake3_hex: input.raw_blake3_hex.clone(),
            error_code: input.error_code.clone(),
            reason: input.reason.clone(),
            severity: classify_glossary_alert_severity(
                I18nGlossaryTermAlertKind::QuarantinedCorruptedFile,
            ),
        });
}

fn make_alert(
    kind: I18nGlossaryTermAlertKind,
    snapshot_seq: Option<u64>,
    subject: String,
    message: String,
) -> I18nGlossaryTermAlert {
    I18nGlossaryTermAlert {
        severity: classify_glossary_alert_severity(kind),
        kind,
        snapshot_seq,
        subject,
        message,
    }
}

fn sort_alerts(alerts: &mut [I18nGlossaryTermAlert]) {
    alerts.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.kind.cmp(&b.kind))
            .then_with(|| a.snapshot_seq.cmp(&b.snapshot_seq))
            .then_with(|| a.subject.cmp(&b.subject))
            .then_with(|| a.message.cmp(&b.message))
    });
}

fn snapshot_issue_total(row: &I18nGlossaryTermSnapshotRow) -> usize {
    row.conflict_term_count
        .saturating_add(row.forbidden_violation_count)
        .saturating_add(row.dnt_mismatch_count)
        .saturating_add(row.missing_translation_term_count)
}

fn sort_snapshot_rows(
    rows: &mut [I18nGlossaryTermSnapshotRow],
    sort_order: I18nGlossaryTermSortOrder,
) {
    rows.sort_by(|a, b| match sort_order {
        I18nGlossaryTermSortOrder::SequenceDesc => b.snapshot_seq.cmp(&a.snapshot_seq),
        I18nGlossaryTermSortOrder::SequenceAsc => a.snapshot_seq.cmp(&b.snapshot_seq),
        I18nGlossaryTermSortOrder::VerdictStrictnessDesc => b
            .verdict
            .cmp(&a.verdict)
            .then_with(|| b.highest_alert_severity.cmp(&a.highest_alert_severity))
            .then_with(|| b.snapshot_seq.cmp(&a.snapshot_seq)),
        I18nGlossaryTermSortOrder::TermCountDesc => b
            .term_count
            .cmp(&a.term_count)
            .then_with(|| b.snapshot_seq.cmp(&a.snapshot_seq)),
        I18nGlossaryTermSortOrder::IssueCountDesc => snapshot_issue_total(b)
            .cmp(&snapshot_issue_total(a))
            .then_with(|| b.highest_alert_severity.cmp(&a.highest_alert_severity))
            .then_with(|| b.snapshot_seq.cmp(&a.snapshot_seq)),
        I18nGlossaryTermSortOrder::CoverageAsc => a
            .translation_coverage_bps
            .cmp(&b.translation_coverage_bps)
            .then_with(|| b.snapshot_seq.cmp(&a.snapshot_seq)),
    });
}

fn sort_term_rows(rows: &mut [I18nGlossaryTermRow], sort_order: I18nGlossaryEntrySortOrder) {
    rows.sort_by(|a, b| match sort_order {
        I18nGlossaryEntrySortOrder::TermIdAsc => a.term_id.cmp(&b.term_id),
        I18nGlossaryEntrySortOrder::SeverityDesc => b
            .severity
            .cmp(&a.severity)
            .then_with(|| a.term_id.cmp(&b.term_id)),
        I18nGlossaryEntrySortOrder::LockPolicyAsc => a
            .lock_policy
            .cmp(&b.lock_policy)
            .then_with(|| a.term_id.cmp(&b.term_id)),
        I18nGlossaryEntrySortOrder::MissingLocaleCountDesc => b
            .missing_locales
            .len()
            .cmp(&a.missing_locales.len())
            .then_with(|| a.term_id.cmp(&b.term_id)),
    });
}

fn normalize_opt_lower(raw: Option<&str>) -> Option<String> {
    raw.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase)
}

fn compute_version_diff_digest_hex(diff: &I18nGlossaryTermVersionDiff) -> String {
    let mut buf = Vec::with_capacity(256);
    buf.extend_from_slice(I18N_GLOSSARY_TERM_DIFF_DIGEST_DOMAIN);
    write_version_diff_body_bytes(&mut buf, diff);
    encode_lower_hex(blake3::hash(&buf).as_bytes())
}

fn write_version_diff_bytes(out: &mut Vec<u8>, diff: &I18nGlossaryTermVersionDiff) {
    write_version_diff_body_bytes(out, diff);
    write_str(out, &diff.diff_blake3_hex);
}

fn write_version_diff_body_bytes(out: &mut Vec<u8>, diff: &I18nGlossaryTermVersionDiff) {
    write_u64(out, diff.from_seq);
    write_u64(out, diff.to_seq);
    write_str(out, &diff.from_glossary_id);
    write_str(out, &diff.to_glossary_id);
    write_str(out, &diff.from_payload_blake3_hex);
    write_str(out, &diff.to_payload_blake3_hex);
    out.push(diff.from_verdict.rank());
    out.push(diff.to_verdict.rank());
    out.push(u8::from(diff.verdict_changed));
    write_usize(out, diff.added_term_count);
    write_usize(out, diff.removed_term_count);
    write_usize(out, diff.modified_term_count);
    write_usize(out, diff.unchanged_term_count);
    write_usize(out, diff.added_rule_count);
    write_usize(out, diff.removed_rule_count);
    write_usize(out, diff.modified_rule_count);
    write_usize(out, diff.unchanged_rule_count);

    write_usize(out, diff.term_diffs.len());
    for item in &diff.term_diffs {
        write_str(out, &item.term_id);
        out.push(item.kind.rank());
        write_opt_u8(
            out,
            item.before_lock_policy
                .map(I18nGlossaryLockPolicyView::rank),
        );
        write_opt_u8(
            out,
            item.after_lock_policy.map(I18nGlossaryLockPolicyView::rank),
        );
        write_str_slice(out, &item.added_locales);
        write_str_slice(out, &item.removed_locales);
        write_str_slice(out, &item.modified_locales);
    }

    write_usize(out, diff.rule_diffs.len());
    for item in &diff.rule_diffs {
        write_str(out, &item.rule_id);
        out.push(item.kind.rank());
        write_opt_u8(
            out,
            item.before_severity.map(I18nGlossaryRuleSeverityView::rank),
        );
        write_opt_u8(
            out,
            item.after_severity.map(I18nGlossaryRuleSeverityView::rank),
        );
        write_opt_u8(out, item.before_enabled.map(u8::from));
        write_opt_u8(out, item.after_enabled.map(u8::from));
    }
}

fn write_snapshot_row_bytes(out: &mut Vec<u8>, row: &I18nGlossaryTermSnapshotRow) {
    write_u64(out, row.snapshot_seq);
    out.push(u8::from(row.is_active));
    write_str(out, &row.glossary_id);
    write_str(out, &row.base_locale);
    write_usize(out, row.term_count);
    write_usize(out, row.rule_count);
    write_usize(out, row.enabled_rule_count);
    write_usize(out, row.target_locale_count);
    write_usize(out, row.conflict_term_count);
    write_usize(out, row.forbidden_violation_count);
    write_usize(out, row.missing_translation_term_count);
    write_usize(out, row.dnt_mismatch_count);
    write_usize(out, row.ambiguous_term_count);
    write_u32(out, row.translation_coverage_bps);
    out.push(row.verdict.rank());
    out.push(u8::from(row.is_publishable));
    write_str(out, &row.reviewer_id);
    write_u64(out, row.review_epoch);
    write_u32(out, row.info_count);
    write_u32(out, row.warning_count);
    write_u32(out, row.error_count);
    write_u32(out, row.blocking_count);
    out.push(u8::from(row.compliance_policy_consistent));
    write_str_slice(out, &row.findings);
    out.push(row.highest_alert_severity.rank());
    write_str_slice(out, &row.tags);
    write_str_str_map(out, &row.metadata);
    write_str(out, &row.payload_blake3_hex);
    write_str(out, &row.content_blake3_hex);
    out.push(u8::from(row.payload_digest_verified));
    out.push(u8::from(row.content_digest_verified));
    out.push(u8::from(row.digest_verified));

    write_usize(out, row.term_rows.len());
    for t in &row.term_rows {
        write_str(out, &t.term_id);
        write_str(out, &t.source_locale);
        write_str(out, &t.source_text);
        write_str_str_map(out, &t.target_translations);
        out.push(t.lock_policy.rank());
        write_usize(out, t.forbidden_terms.len());
        for (loc, set) in &t.forbidden_terms {
            write_str(out, loc);
            write_usize(out, set.len());
            for item in set {
                write_str(out, item);
            }
        }
        write_str_slice(out, &t.ambiguous_terms);
        write_str_slice(out, &t.domain_tags);
        write_str(out, &t.notes);
        write_str_slice(out, &t.missing_locales);
        write_str_slice(out, &t.forbidden_hits);
        write_str_slice(out, &t.conflict_term_ids);
        write_str_slice(out, &t.do_not_translate_mismatch_locales);
        out.push(u8::from(t.has_issues));
        out.push(t.severity.rank());
    }

    write_usize(out, row.rule_rows.len());
    for r in &row.rule_rows {
        write_str(out, &r.rule_id);
        out.push(r.kind.rank());
        out.push(r.severity.rank());
        out.push(r.panel_severity.rank());
        out.push(u8::from(r.enabled));
        write_str_slice(out, &r.target_locales);
        write_str_slice(out, &r.domain_tags);
        write_str(out, &r.description);
    }
}

fn write_filter_bytes(out: &mut Vec<u8>, filter: &I18nGlossaryTermFilter) {
    write_opt_str(out, filter.term_id_filter.as_deref());
    write_opt_str(out, filter.glossary_id_filter.as_deref());
    write_opt_str(out, filter.locale_filter.as_deref());
    write_opt_str(out, filter.domain_tag_filter.as_deref());
    write_opt_u8(
        out,
        filter
            .lock_policy_filter
            .map(I18nGlossaryLockPolicyView::rank),
    );
    write_opt_u8(
        out,
        filter
            .verdict_filter
            .map(I18nGlossaryComplianceVerdictView::rank),
    );
    write_opt_u8(
        out,
        filter
            .min_alert_severity
            .map(I18nGlossaryTermPanelSeverity::rank),
    );
    write_opt_u8(
        out,
        filter
            .alert_kind_filter
            .map(I18nGlossaryTermAlertKind::rank),
    );
    out.push(u8::from(filter.only_active));
    out.push(u8::from(filter.only_tampered));
    out.push(u8::from(filter.only_with_issues));
    out.push(u8::from(filter.only_missing_translations));
    out.push(u8::from(filter.only_quarantined));
    write_opt_str(out, filter.search_query.as_deref());
    out.push(filter.sort_order.rank());
    out.push(filter.entry_sort_order.rank());
}

fn write_summary_bytes(out: &mut Vec<u8>, summary: &I18nGlossaryTermSummary) {
    write_usize(out, summary.total_snapshot_count);
    write_usize(out, summary.displayed_snapshot_count);
    write_usize(out, summary.verified_snapshot_count);
    write_usize(out, summary.tampered_snapshot_count);
    write_opt_u64(out, summary.active_seq);
    write_opt_u64(out, summary.latest_seq);
    write_opt_u64(out, summary.oldest_seq);
    write_opt_u8(
        out,
        summary
            .strictest_verdict
            .map(I18nGlossaryComplianceVerdictView::rank),
    );
    write_usize(out, summary.total_term_count);
    write_usize(out, summary.total_rule_count);
    write_usize(out, summary.total_enabled_rule_count);
    write_usize(out, summary.total_conflict_term_count);
    write_usize(out, summary.total_forbidden_violation_count);
    write_usize(out, summary.total_missing_translation_term_count);
    write_usize(out, summary.total_dnt_mismatch_count);
    write_usize(out, summary.total_ambiguous_term_count);
    write_u32(out, summary.average_coverage_bps);
    out.push(summary.active_recovery_source.rank());
    write_usize(out, summary.quarantined_file_count);
    write_usize(out, summary.removed_temp_file_count);
    write_usize(out, summary.cleaned_backup_count);
    write_usize(out, summary.restored_history_count);
    write_opt_usize(out, summary.max_history_limit);
    write_opt_u32(out, summary.history_utilization_bps);
    write_u32(out, summary.health_score_permille);
    out.push(summary.health_status.rank());
    write_usize(out, summary.total_alert_count);
    write_str_usize_map(out, &summary.severity_counts);
    write_str_usize_map(out, &summary.alert_kind_counts);
    write_str_usize_map(out, &summary.lock_policy_counts);
    write_str_usize_map(out, &summary.verdict_counts);
    write_opt_u8(
        out,
        summary
            .highest_severity
            .map(I18nGlossaryTermPanelSeverity::rank),
    );
    write_str(out, &summary.one_line_summary);
}

fn encode_lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn write_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn write_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn write_usize(out: &mut Vec<u8>, v: usize) {
    write_u64(out, v as u64);
}

fn write_opt_u8(out: &mut Vec<u8>, v: Option<u8>) {
    match v {
        Some(val) => {
            out.push(1);
            out.push(val);
        }
        None => out.push(0),
    }
}

fn write_opt_u32(out: &mut Vec<u8>, v: Option<u32>) {
    match v {
        Some(val) => {
            out.push(1);
            write_u32(out, val);
        }
        None => out.push(0),
    }
}

fn write_opt_u64(out: &mut Vec<u8>, v: Option<u64>) {
    match v {
        Some(val) => {
            out.push(1);
            write_u64(out, val);
        }
        None => out.push(0),
    }
}

fn write_opt_usize(out: &mut Vec<u8>, v: Option<usize>) {
    match v {
        Some(val) => {
            out.push(1);
            write_usize(out, val);
        }
        None => out.push(0),
    }
}

fn write_str(out: &mut Vec<u8>, s: &str) {
    write_usize(out, s.len());
    out.extend_from_slice(s.as_bytes());
}

fn write_opt_str(out: &mut Vec<u8>, s: Option<&str>) {
    match s {
        Some(val) => {
            out.push(1);
            write_str(out, val);
        }
        None => out.push(0),
    }
}

fn write_str_slice(out: &mut Vec<u8>, items: &[String]) {
    write_usize(out, items.len());
    for item in items {
        write_str(out, item);
    }
}

fn write_str_str_map(out: &mut Vec<u8>, map: &BTreeMap<String, String>) {
    write_usize(out, map.len());
    for (k, v) in map {
        write_str(out, k);
        write_str(out, v);
    }
}

fn write_str_usize_map(out: &mut Vec<u8>, map: &BTreeMap<String, usize>) {
    write_usize(out, map.len());
    for (k, v) in map {
        write_str(out, k);
        write_usize(out, *v);
    }
}

#[cfg(feature = "debug-overlay")]
impl From<unbound_engine_persist::I18nGlossaryLockPolicy> for I18nGlossaryLockPolicyView {
    fn from(value: unbound_engine_persist::I18nGlossaryLockPolicy) -> Self {
        match value {
            unbound_engine_persist::I18nGlossaryLockPolicy::StrictLocked => Self::StrictLocked,
            unbound_engine_persist::I18nGlossaryLockPolicy::Preferred => Self::Preferred,
            unbound_engine_persist::I18nGlossaryLockPolicy::DoNotTranslate => Self::DoNotTranslate,
            unbound_engine_persist::I18nGlossaryLockPolicy::ContextualReview => {
                Self::ContextualReview
            }
        }
    }
}

#[cfg(feature = "debug-overlay")]
impl From<unbound_engine_persist::I18nGlossaryRuleKind> for I18nGlossaryRuleKindView {
    fn from(value: unbound_engine_persist::I18nGlossaryRuleKind) -> Self {
        match value {
            unbound_engine_persist::I18nGlossaryRuleKind::ExactMatch => Self::ExactMatch,
            unbound_engine_persist::I18nGlossaryRuleKind::ForbidTerms => Self::ForbidTerms,
            unbound_engine_persist::I18nGlossaryRuleKind::PreservePlaceholders => {
                Self::PreservePlaceholders
            }
            unbound_engine_persist::I18nGlossaryRuleKind::CaseSensitivity => Self::CaseSensitivity,
            unbound_engine_persist::I18nGlossaryRuleKind::DoNotTranslateMatch => {
                Self::DoNotTranslateMatch
            }
            unbound_engine_persist::I18nGlossaryRuleKind::DisambiguateAmbiguous => {
                Self::DisambiguateAmbiguous
            }
        }
    }
}

#[cfg(feature = "debug-overlay")]
impl From<unbound_engine_persist::I18nGlossaryRuleSeverity> for I18nGlossaryRuleSeverityView {
    fn from(value: unbound_engine_persist::I18nGlossaryRuleSeverity) -> Self {
        match value {
            unbound_engine_persist::I18nGlossaryRuleSeverity::Info => Self::Info,
            unbound_engine_persist::I18nGlossaryRuleSeverity::Warning => Self::Warning,
            unbound_engine_persist::I18nGlossaryRuleSeverity::Error => Self::Error,
            unbound_engine_persist::I18nGlossaryRuleSeverity::Blocking => Self::Blocking,
        }
    }
}

#[cfg(feature = "debug-overlay")]
impl From<unbound_engine_persist::I18nGlossaryComplianceVerdict>
    for I18nGlossaryComplianceVerdictView
{
    fn from(value: unbound_engine_persist::I18nGlossaryComplianceVerdict) -> Self {
        match value {
            unbound_engine_persist::I18nGlossaryComplianceVerdict::Compliant => Self::Compliant,
            unbound_engine_persist::I18nGlossaryComplianceVerdict::CompliantWithWarnings => {
                Self::CompliantWithWarnings
            }
            unbound_engine_persist::I18nGlossaryComplianceVerdict::RequireReview => {
                Self::RequireReview
            }
            unbound_engine_persist::I18nGlossaryComplianceVerdict::Rejected => Self::Rejected,
        }
    }
}

#[cfg(feature = "debug-overlay")]
impl From<unbound_engine_persist::I18nGlossaryDiffKind> for I18nGlossaryTermDiffKindView {
    fn from(value: unbound_engine_persist::I18nGlossaryDiffKind) -> Self {
        match value {
            unbound_engine_persist::I18nGlossaryDiffKind::Added => Self::Added,
            unbound_engine_persist::I18nGlossaryDiffKind::Removed => Self::Removed,
            unbound_engine_persist::I18nGlossaryDiffKind::Modified => Self::Modified,
        }
    }
}

#[cfg(feature = "debug-overlay")]
impl From<unbound_engine_persist::I18nGlossaryTermRecoverySource>
    for I18nGlossaryTermRecoverySourceView
{
    fn from(value: unbound_engine_persist::I18nGlossaryTermRecoverySource) -> Self {
        match value {
            unbound_engine_persist::I18nGlossaryTermRecoverySource::PrimaryIntact => {
                Self::PrimaryIntact
            }
            unbound_engine_persist::I18nGlossaryTermRecoverySource::Empty => Self::Empty,
            unbound_engine_persist::I18nGlossaryTermRecoverySource::BackupFile => Self::BackupFile,
            unbound_engine_persist::I18nGlossaryTermRecoverySource::LatestValidHistory => {
                Self::LatestValidHistory
            }
            unbound_engine_persist::I18nGlossaryTermRecoverySource::DegradedToEmpty => {
                Self::DegradedToEmpty
            }
        }
    }
}

#[cfg(feature = "debug-overlay")]
impl From<&unbound_engine_persist::I18nGlossaryTermEntry> for I18nGlossaryTermEntryInput {
    fn from(value: &unbound_engine_persist::I18nGlossaryTermEntry) -> Self {
        Self {
            term_id: value.term_id.clone(),
            source_locale: value.source_locale.clone(),
            source_text: value.source_text.clone(),
            target_translations: value.target_translations.clone(),
            lock_policy: value.lock_policy.into(),
            forbidden_terms: value.forbidden_terms.clone(),
            ambiguous_terms: value.ambiguous_terms.clone(),
            domain_tags: value.domain_tags.clone(),
            notes: value.notes.clone(),
        }
    }
}

#[cfg(feature = "debug-overlay")]
impl From<&unbound_engine_persist::I18nGlossaryConsistencyRule>
    for I18nGlossaryConsistencyRuleInput
{
    fn from(value: &unbound_engine_persist::I18nGlossaryConsistencyRule) -> Self {
        Self {
            rule_id: value.rule_id.clone(),
            kind: value.kind.into(),
            severity: value.severity.into(),
            enabled: value.enabled,
            target_locales: value.target_locales.clone(),
            domain_tags: value.domain_tags.clone(),
            description: value.description.clone(),
        }
    }
}

#[cfg(feature = "debug-overlay")]
impl From<&unbound_engine_persist::I18nGlossaryComplianceReview>
    for I18nGlossaryComplianceReviewInput
{
    fn from(value: &unbound_engine_persist::I18nGlossaryComplianceReview) -> Self {
        Self {
            reviewer_id: value.reviewer_id.clone(),
            review_epoch: value.review_epoch,
            verdict: value.verdict.into(),
            info_count: value.info_count,
            warning_count: value.warning_count,
            error_count: value.error_count,
            blocking_count: value.blocking_count,
            findings: value.findings.clone(),
        }
    }
}

#[cfg(feature = "debug-overlay")]
impl From<&unbound_engine_persist::I18nGlossaryTermSnapshot> for I18nGlossaryTermSnapshotInput {
    fn from(value: &unbound_engine_persist::I18nGlossaryTermSnapshot) -> Self {
        let payload_digest_verified =
            value.compute_payload_blake3_hex() == value.payload_blake3_hex;
        let content_digest_verified =
            value.compute_content_blake3_hex() == value.content_blake3_hex;
        Self {
            snapshot_seq: value.snapshot_seq,
            glossary_id: value.glossary_id.clone(),
            base_locale: value.base_locale.clone(),
            terms: value
                .terms
                .values()
                .map(I18nGlossaryTermEntryInput::from)
                .collect(),
            rules: value
                .rules
                .values()
                .map(I18nGlossaryConsistencyRuleInput::from)
                .collect(),
            compliance_review: I18nGlossaryComplianceReviewInput::from(&value.compliance_review),
            tags: value.tags.clone(),
            metadata: value.metadata.clone(),
            payload_blake3_hex: value.payload_blake3_hex.clone(),
            content_blake3_hex: value.content_blake3_hex.clone(),
            payload_digest_verified,
            content_digest_verified,
        }
    }
}

#[cfg(feature = "debug-overlay")]
impl From<&unbound_engine_persist::I18nGlossaryTermQuarantineRecord>
    for I18nGlossaryTermQuarantineInput
{
    fn from(value: &unbound_engine_persist::I18nGlossaryTermQuarantineRecord) -> Self {
        Self {
            original_path: value.original_path.clone(),
            quarantined_path: value.quarantined_path.clone(),
            raw_blake3_hex: value.raw_blake3_hex.clone(),
            error_code: String::from(value.error_code),
            reason: value.reason.clone(),
        }
    }
}

#[cfg(feature = "debug-overlay")]
impl From<&unbound_engine_persist::I18nGlossaryTermRecoveryReport>
    for I18nGlossaryTermRecoveryInput
{
    fn from(value: &unbound_engine_persist::I18nGlossaryTermRecoveryReport) -> Self {
        Self {
            active_recovery_source: value.active_recovery_source.into(),
            active_seq: value.active_seq,
            removed_temp_files: value.removed_temp_files.clone(),
            cleaned_backups: value.cleaned_backups.clone(),
            restored_history_sequences: value.restored_history_sequences.clone(),
            quarantined_files: value
                .quarantined_files
                .iter()
                .map(I18nGlossaryTermQuarantineInput::from)
                .collect(),
            pruned_quarantine_files: value.pruned_quarantine_files.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_term(
        term_id: &str,
        source_text: &str,
        zh_text: &str,
        lock_policy: I18nGlossaryLockPolicyView,
        domains: &[&str],
    ) -> I18nGlossaryTermEntryInput {
        let mut target_translations = BTreeMap::new();
        target_translations.insert(String::from("zh-Hans-CN"), zh_text.to_owned());
        I18nGlossaryTermEntryInput {
            term_id: term_id.to_owned(),
            source_locale: String::from("en-US"),
            source_text: source_text.to_owned(),
            target_translations,
            lock_policy,
            forbidden_terms: BTreeMap::new(),
            ambiguous_terms: BTreeSet::new(),
            domain_tags: domains.iter().map(|d| (*d).to_owned()).collect(),
            notes: String::from("unit test"),
        }
    }

    #[test]
    fn unit_severity_classification_helpers_cover_all_tiers() {
        assert_eq!(
            classify_glossary_alert_severity(I18nGlossaryTermAlertKind::SequenceGapDetected),
            I18nGlossaryTermPanelSeverity::Info
        );
        assert_eq!(
            classify_glossary_alert_severity(I18nGlossaryTermAlertKind::MissingTranslation),
            I18nGlossaryTermPanelSeverity::Warning
        );
        assert_eq!(
            classify_glossary_alert_severity(I18nGlossaryTermAlertKind::TermConflictDetected),
            I18nGlossaryTermPanelSeverity::Error
        );
        assert_eq!(
            classify_glossary_alert_severity(I18nGlossaryTermAlertKind::ForbiddenTermViolation),
            I18nGlossaryTermPanelSeverity::Critical
        );
        assert_eq!(
            classify_glossary_recovery_severity(I18nGlossaryTermRecoverySourceView::PrimaryIntact),
            I18nGlossaryTermPanelSeverity::Info
        );
        assert_eq!(
            classify_glossary_recovery_severity(I18nGlossaryTermRecoverySourceView::BackupFile),
            I18nGlossaryTermPanelSeverity::Warning
        );
        assert_eq!(
            classify_glossary_recovery_severity(
                I18nGlossaryTermRecoverySourceView::DegradedToEmpty
            ),
            I18nGlossaryTermPanelSeverity::Critical
        );
        assert_eq!(
            classify_glossary_rule_severity(I18nGlossaryRuleSeverityView::Info),
            I18nGlossaryTermPanelSeverity::Info
        );
        assert_eq!(
            classify_glossary_rule_severity(I18nGlossaryRuleSeverityView::Warning),
            I18nGlossaryTermPanelSeverity::Warning
        );
        assert_eq!(
            classify_glossary_rule_severity(I18nGlossaryRuleSeverityView::Error),
            I18nGlossaryTermPanelSeverity::Error
        );
        assert_eq!(
            classify_glossary_rule_severity(I18nGlossaryRuleSeverityView::Blocking),
            I18nGlossaryTermPanelSeverity::Critical
        );
        assert_eq!(
            classify_glossary_verdict_severity(I18nGlossaryComplianceVerdictView::Compliant),
            I18nGlossaryTermPanelSeverity::Info
        );
        assert_eq!(
            classify_glossary_verdict_severity(I18nGlossaryComplianceVerdictView::RequireReview),
            I18nGlossaryTermPanelSeverity::Warning
        );
        assert_eq!(
            classify_glossary_verdict_severity(I18nGlossaryComplianceVerdictView::Rejected),
            I18nGlossaryTermPanelSeverity::Error
        );
    }

    #[test]
    fn unit_diff_detects_term_rule_and_verdict_changes() {
        let snap_1 = I18nGlossaryTermSnapshotInput {
            snapshot_seq: 1,
            glossary_id: String::from("glossary-v1"),
            base_locale: String::from("en-US"),
            terms: vec![sample_term(
                "combat.stamina",
                "Stamina",
                "耐力",
                I18nGlossaryLockPolicyView::StrictLocked,
                &["combat"],
            )],
            rules: vec![I18nGlossaryConsistencyRuleInput {
                rule_id: String::from("rule.forbid"),
                kind: I18nGlossaryRuleKindView::ForbidTerms,
                severity: I18nGlossaryRuleSeverityView::Blocking,
                enabled: true,
                target_locales: BTreeSet::from([String::from("zh-Hans-CN")]),
                domain_tags: BTreeSet::from([String::from("combat")]),
                description: String::from("reject forbidden terms"),
            }],
            compliance_review: I18nGlossaryComplianceReviewInput {
                reviewer_id: String::from("lqa.bot"),
                review_epoch: 1,
                verdict: I18nGlossaryComplianceVerdictView::Compliant,
                info_count: 0,
                warning_count: 0,
                error_count: 0,
                blocking_count: 0,
                findings: Vec::new(),
            },
            tags: BTreeSet::new(),
            metadata: BTreeMap::new(),
            payload_blake3_hex: String::from("payload_1"),
            content_blake3_hex: String::from("content_1"),
            payload_digest_verified: true,
            content_digest_verified: true,
        };

        let mut modified_term = sample_term(
            "combat.stamina",
            "Stamina",
            "体力值",
            I18nGlossaryLockPolicyView::Preferred,
            &["combat"],
        );
        modified_term
            .target_translations
            .insert(String::from("ja-JP"), String::from("スタミナ"));

        let snap_2 = I18nGlossaryTermSnapshotInput {
            snapshot_seq: 2,
            glossary_id: String::from("glossary-v2"),
            base_locale: String::from("en-US"),
            terms: vec![
                modified_term,
                sample_term(
                    "ui.settings",
                    "Settings",
                    "设置",
                    I18nGlossaryLockPolicyView::StrictLocked,
                    &["ui"],
                ),
            ],
            rules: vec![I18nGlossaryConsistencyRuleInput {
                rule_id: String::from("rule.forbid"),
                kind: I18nGlossaryRuleKindView::ForbidTerms,
                severity: I18nGlossaryRuleSeverityView::Blocking,
                enabled: false,
                target_locales: BTreeSet::from([String::from("zh-Hans-CN")]),
                domain_tags: BTreeSet::from([String::from("combat")]),
                description: String::from("reject forbidden terms"),
            }],
            compliance_review: I18nGlossaryComplianceReviewInput {
                reviewer_id: String::from("lqa.bot"),
                review_epoch: 2,
                verdict: I18nGlossaryComplianceVerdictView::RequireReview,
                info_count: 0,
                warning_count: 1,
                error_count: 1,
                blocking_count: 0,
                findings: vec![String::from("term translation changed")],
            },
            tags: BTreeSet::new(),
            metadata: BTreeMap::new(),
            payload_blake3_hex: String::from("payload_2"),
            content_blake3_hex: String::from("content_2"),
            payload_digest_verified: true,
            content_digest_verified: true,
        };

        let diff = diff_i18n_glossary_term_panel_snapshots(&snap_1, &snap_2);
        assert!(!diff.is_empty());
        assert!(diff.verdict_changed);
        assert_eq!(diff.added_term_count, 1);
        assert_eq!(diff.modified_term_count, 1);
        assert_eq!(diff.modified_rule_count, 1);
        assert_eq!(diff.diff_blake3_hex.len(), 64);
    }

    #[cfg(feature = "debug-overlay")]
    #[test]
    fn unit_persist_store_readonly_bridge_projects_verified_snapshots() {
        use std::path::PathBuf;
        use unbound_engine_persist::{
            I18nGlossaryComplianceReview, I18nGlossaryComplianceVerdict,
            I18nGlossaryConsistencyRule, I18nGlossaryLockPolicy, I18nGlossaryRuleKind,
            I18nGlossaryRuleSeverity, I18nGlossaryTermEntry, I18nGlossaryTermSnapshot,
            I18nGlossaryTermStore, I18nGlossaryTermStoreConfig,
        };

        let unique_dir: PathBuf = std::env::temp_dir().join(format!(
            "unbound_i18n_glossary_panel_ut_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&unique_dir);
        let cfg = I18nGlossaryTermStoreConfig {
            max_history: 8,
            max_quarantine_files: 4,
        };
        let store = I18nGlossaryTermStore::with_config(&unique_dir, cfg).expect("open store");
        let term = I18nGlossaryTermEntry::new(
            "combat.stamina",
            "en-US",
            "Stamina",
            BTreeMap::from([(String::from("zh-Hans-CN"), String::from("耐力"))]),
            I18nGlossaryLockPolicy::StrictLocked,
            BTreeMap::new(),
            BTreeSet::new(),
            BTreeSet::from([String::from("combat")]),
            "unit test term",
        )
        .expect("valid term");
        let rule = I18nGlossaryConsistencyRule::new(
            "rule.exact",
            I18nGlossaryRuleKind::ExactMatch,
            I18nGlossaryRuleSeverity::Blocking,
            true,
            BTreeSet::from([String::from("zh-Hans-CN")]),
            BTreeSet::from([String::from("combat")]),
            "enforce exact match",
        )
        .expect("valid rule");
        let review = I18nGlossaryComplianceReview::new(
            "lqa.ci",
            10,
            I18nGlossaryComplianceVerdict::Compliant,
            0,
            0,
            0,
            0,
            Vec::new(),
        )
        .expect("valid review");
        let snap1 = I18nGlossaryTermSnapshot::new(
            1,
            "glossary-ut-1",
            "en-US",
            vec![term],
            vec![rule],
            review,
        )
        .expect("build snap1");
        store.save_snapshot(&snap1).expect("save snap1");

        let panel = I18nGlossaryTermPanel::from_persist_store_readonly(&store)
            .expect("bind persist store readonly");
        let view = panel.snapshot();
        assert!(view.verify_state_hash());
        assert_eq!(view.active_seq, Some(1));
        assert_eq!(view.summary.total_snapshot_count, 1);
        assert_eq!(view.summary.verified_snapshot_count, 1);
        assert_eq!(view.summary.tampered_snapshot_count, 0);
        assert_eq!(view.summary.max_history_limit, Some(8));
        assert_eq!(
            view.summary.health_status,
            I18nGlossaryTermHealthStatus::Healthy
        );

        let _ = std::fs::remove_dir_all(&unique_dir);
    }
}
