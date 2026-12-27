//! Mod 本地化覆写层增量补丁无头 UI 视图模型（Spec `#297`）。
//!
//! 对齐持久层 `mod_i18n_overlay_delta_patch_store`（PR `#562`）的数据契约，提供：
//! - 只读快照投影与多维筛选 / 关键字检索 / 稳定排序 / 安全分页；
//! - 覆写层（Layer）、文本条目（Entry）、锁定策略（Policy）与占位符契约（PlaceholderContract）
//!   四类增量的结构化差异行预览与占位符契约/冲突诊断；
//! - 审批门禁（Protected/Immutable 锁定校验、策略降级校验、前置摘要校验）与回滚预览；
//! - 两阶段 BLAKE3 确认令牌的单条/批量审阅状态机与审阅批注；
//! - 确定性 LF 编码的摘要、JSON 与 RON 导出（支持 `*_into(&mut String)` 缓冲复用）及严格反序列化。
//!
//! 约束：纯无头逻辑、零新外部依赖、零浮点、零墙钟时间、全量 `BTreeMap`/`BTreeSet`。

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};

use unbound_engine_core::{Blake3Hasher, hash_to_hex};

/// 视图快照 Schema 版本号。
pub const MOD_I18N_OVERLAY_DELTA_VIEW_SCHEMA_VERSION: u32 = 1;
/// 默认每页条目数。
pub const MOD_I18N_OVERLAY_DELTA_DEFAULT_PAGE_SIZE: usize = 20;
/// 允许的最大每页条目数。
pub const MOD_I18N_OVERLAY_DELTA_MAX_PAGE_SIZE: usize = 200;
/// 单个覆写文本允许的最大字节数（对齐持久层契约）。
pub const MOD_I18N_OVERLAY_DELTA_MAX_TEXT_LEN: usize = 4096;
/// 单条消息契约允许的最大占位符数量（对齐持久层契约）。
pub const MOD_I18N_OVERLAY_DELTA_MAX_PLACEHOLDERS: usize = 32;

/// 状态摘要 BLAKE3 域分离前缀。
pub const MOD_I18N_OVERLAY_DELTA_STATE_DIGEST_DOMAIN: &[u8] =
    b"unbound.ui.mod_i18n_overlay_delta_patch.state.v1";
/// 视图快照摘要 BLAKE3 域分离前缀。
pub const MOD_I18N_OVERLAY_DELTA_VIEW_DIGEST_DOMAIN: &[u8] =
    b"unbound.ui.mod_i18n_overlay_delta_patch.view.v1";
/// 单条增量项摘要 BLAKE3 域分离前缀。
pub const MOD_I18N_OVERLAY_DELTA_ITEM_DIGEST_DOMAIN: &[u8] =
    b"unbound.ui.mod_i18n_overlay_delta_patch.item.v1";
/// 批次摘要 BLAKE3 域分离前缀。
pub const MOD_I18N_OVERLAY_DELTA_BATCH_DIGEST_DOMAIN: &[u8] =
    b"unbound.ui.mod_i18n_overlay_delta_patch.batch.v1";
/// 差异摘要 BLAKE3 域分离前缀。
pub const MOD_I18N_OVERLAY_DELTA_DIFF_DIGEST_DOMAIN: &[u8] =
    b"unbound.ui.mod_i18n_overlay_delta_patch.diff.v1";
/// 单条审阅决策令牌 BLAKE3 域分离前缀。
pub const MOD_I18N_OVERLAY_DELTA_TOKEN_DOMAIN: &[u8] =
    b"unbound.ui.mod_i18n_overlay_delta_patch.decision_token.v1";
/// 批量审阅决策令牌 BLAKE3 域分离前缀。
pub const MOD_I18N_OVERLAY_DELTA_BATCH_TOKEN_DOMAIN: &[u8] =
    b"unbound.ui.mod_i18n_overlay_delta_patch.batch_token.v1";

/// 增量记录所属类别（对齐持久层 4 类 delta）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModI18nOverlayDeltaKind {
    /// Mod 覆写层元数据（优先级与说明）。
    Layer,
    /// Mod 本地化文本条目覆写。
    Entry,
    /// 命名空间或键级锁定策略变更。
    Policy,
    /// 键级占位符契约变更。
    PlaceholderContract,
}

impl ModI18nOverlayDeltaKind {
    /// 返回规范字符串标识。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Layer => "layer",
            Self::Entry => "entry",
            Self::Policy => "policy",
            Self::PlaceholderContract => "placeholder_contract",
        }
    }

    /// 从规范字符串解析类别。
    pub fn from_str_strict(s: &str) -> Option<Self> {
        match s {
            "layer" | "Layer" => Some(Self::Layer),
            "entry" | "Entry" => Some(Self::Entry),
            "policy" | "Policy" => Some(Self::Policy),
            "placeholder_contract" | "PlaceholderContract" => Some(Self::PlaceholderContract),
            _ => None,
        }
    }
}

/// 增量操作类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModI18nOverlayDeltaOpKind {
    /// 新增。
    Add,
    /// 修改。
    Modify,
    /// 移除。
    Remove,
}

impl ModI18nOverlayDeltaOpKind {
    /// 返回规范字符串标识。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Add => "add",
            Self::Modify => "modify",
            Self::Remove => "remove",
        }
    }

    /// 从规范字符串解析操作类型。
    pub fn from_str_strict(s: &str) -> Option<Self> {
        match s {
            "add" | "Add" => Some(Self::Add),
            "modify" | "Modify" => Some(Self::Modify),
            "remove" | "Remove" => Some(Self::Remove),
            _ => None,
        }
    }
}

/// 覆写锁定策略级别（严格序：`Unlocked < Protected < Immutable`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModI18nOverlayLockPolicy {
    /// 允许自由覆写。
    Unlocked,
    /// 受保护，需显式审批。
    Protected,
    /// 不可变，需显式不可变覆盖审批。
    Immutable,
}

impl ModI18nOverlayLockPolicy {
    /// 返回规范字符串标识。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unlocked => "unlocked",
            Self::Protected => "protected",
            Self::Immutable => "immutable",
        }
    }

    /// 从规范字符串解析锁定策略。
    pub fn from_str_strict(s: &str) -> Option<Self> {
        match s {
            "unlocked" | "Unlocked" => Some(Self::Unlocked),
            "protected" | "Protected" => Some(Self::Protected),
            "immutable" | "Immutable" => Some(Self::Immutable),
            _ => None,
        }
    }
}

/// 锁定策略目标粒度。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModI18nOverlayPolicyTargetKind {
    /// 命名空间前缀。
    Namespace,
    /// 单个消息键。
    Key,
}

impl ModI18nOverlayPolicyTargetKind {
    /// 返回规范字符串标识。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Namespace => "namespace",
            Self::Key => "key",
        }
    }

    /// 从规范字符串解析策略目标类型。
    pub fn from_str_strict(s: &str) -> Option<Self> {
        match s {
            "namespace" | "Namespace" => Some(Self::Namespace),
            "key" | "Key" => Some(Self::Key),
            _ => None,
        }
    }
}

/// 占位符契约检查状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModI18nOverlayPlaceholderContractStatus {
    /// 占位符完全满足契约。
    Valid,
    /// 存在需关注的契约变更或警告。
    Warning,
    /// 存在缺失、多余或语法非法占位符。
    Broken,
}

impl ModI18nOverlayPlaceholderContractStatus {
    /// 返回规范字符串标识。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Valid => "valid",
            Self::Warning => "warning",
            Self::Broken => "broken",
        }
    }

    /// 从规范字符串解析状态。
    pub fn from_str_strict(s: &str) -> Option<Self> {
        match s {
            "valid" | "Valid" => Some(Self::Valid),
            "warning" | "Warning" => Some(Self::Warning),
            "broken" | "Broken" => Some(Self::Broken),
            _ => None,
        }
    }
}

/// 占位符差异状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModI18nOverlayPlaceholderDiffStatus {
    /// 契约与目标文本一致。
    Matched,
    /// 契约要求但目标文本缺失。
    Missing,
    /// 目标文本出现但契约未声明。
    Unexpected,
    /// 契约新增占位符。
    AddedToContract,
    /// 契约移除占位符。
    RemovedFromContract,
}

impl ModI18nOverlayPlaceholderDiffStatus {
    /// 返回规范字符串标识。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Matched => "matched",
            Self::Missing => "missing",
            Self::Unexpected => "unexpected",
            Self::AddedToContract => "added_to_contract",
            Self::RemovedFromContract => "removed_from_contract",
        }
    }

    /// 从规范字符串解析差异状态。
    pub fn from_str_strict(s: &str) -> Option<Self> {
        match s {
            "matched" | "Matched" => Some(Self::Matched),
            "missing" | "Missing" => Some(Self::Missing),
            "unexpected" | "Unexpected" => Some(Self::Unexpected),
            "added_to_contract" | "AddedToContract" => Some(Self::AddedToContract),
            "removed_from_contract" | "RemovedFromContract" => Some(Self::RemovedFromContract),
            _ => None,
        }
    }
}

/// 单项占位符对比视图。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModI18nOverlayPlaceholderDiffView {
    /// 占位符名称。
    pub name: String,
    /// 是否存在于契约中。
    pub in_contract: bool,
    /// 是否存在于变更前文本/契约。
    pub in_base: bool,
    /// 是否存在于变更后文本/契约。
    pub in_target: bool,
    /// 对比状态。
    pub status: ModI18nOverlayPlaceholderDiffStatus,
}

/// 差异行类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModI18nOverlayDiffLineKind {
    /// 上下文保持不变。
    Context,
    /// 新增字段值。
    Added,
    /// 修改字段值。
    Changed,
    /// 移除字段值。
    Removed,
}

impl ModI18nOverlayDiffLineKind {
    /// 返回规范字符串标识。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Context => "context",
            Self::Added => "added",
            Self::Changed => "changed",
            Self::Removed => "removed",
        }
    }

    /// 从规范字符串解析差异行类型。
    pub fn from_str_strict(s: &str) -> Option<Self> {
        match s {
            "context" | "Context" => Some(Self::Context),
            "added" | "Added" => Some(Self::Added),
            "changed" | "Changed" => Some(Self::Changed),
            "removed" | "Removed" => Some(Self::Removed),
            _ => None,
        }
    }
}

/// 结构化差异行视图（用于正向变更预览与回滚预览）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModI18nOverlayDiffLineView {
    /// 字段名（如 `text`、`priority`、`notes`、`lock_policy`、`placeholders`）。
    pub field: String,
    /// 差异类型。
    pub kind: ModI18nOverlayDiffLineKind,
    /// 变更前值（新增时为 `None`）。
    pub before: Option<String>,
    /// 变更后值（移除时为 `None`）。
    pub after: Option<String>,
}

/// 风险严重等级（严格序：`Info < Warning < Blocking`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModI18nOverlayDeltaRiskSeverity {
    /// 提示级信息。
    Info,
    /// 警告级风险（可审阅通过）。
    Warning,
    /// 阻断级风险（禁止直接批准）。
    Blocking,
}

impl ModI18nOverlayDeltaRiskSeverity {
    /// 返回规范字符串标识。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Blocking => "blocking",
        }
    }

    /// 从规范字符串解析严重等级。
    pub fn from_str_strict(s: &str) -> Option<Self> {
        match s {
            "info" | "Info" => Some(Self::Info),
            "warning" | "Warning" => Some(Self::Warning),
            "blocking" | "Blocking" => Some(Self::Blocking),
            _ => None,
        }
    }
}

/// 风险与冲突诊断类别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModI18nOverlayDeltaRiskKind {
    /// 基线清单 BLAKE3 摘要漂移。
    BaseManifestDigestDrift,
    /// 条目引用的补丁批次不存在。
    OrphanPatchReference,
    /// 非法 Mod ID。
    InvalidModId,
    /// 非法消息键或命名空间。
    InvalidMessageKey,
    /// 非法 BCP-47 语言标签。
    InvalidLocaleTag,
    /// 同一批次内存在重复增量锚点。
    DuplicateDeltaAnchor,
    /// 未经审批修改 Protected/Immutable 覆写目标。
    LockedOverlayMutationUnapproved,
    /// 未经审批降级或移除锁定策略。
    PolicyDowngradeUnapproved,
    /// 占位符语法错误（未闭合、嵌套或非法字符）。
    PlaceholderSyntaxMalformed,
    /// 缺失契约要求的占位符。
    PlaceholderMissing,
    /// 出现契约未声明的多余占位符。
    PlaceholderUnexpected,
    /// 覆写文本为空或超出最大长度限制。
    EmptyOrOversizedOverlayText,
    /// 文本包含非法 BiDi 控制字符。
    IllegalBidiControlChar,
    /// 前置条件不匹配。
    PreconditionMismatch,
    /// 不支持回滚或批次缺少回滚计划。
    RollbackUnavailable,
    /// 同批次多个 Mod 层指向相同优先级。
    ModPriorityCollision,
    /// 基线与目标默认语言发生变化。
    ManifestDefaultLocaleChanged,
    /// 外部注入的自定义诊断项。
    Custom,
}

impl ModI18nOverlayDeltaRiskKind {
    /// 返回规范字符串标识。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BaseManifestDigestDrift => "base_manifest_digest_drift",
            Self::OrphanPatchReference => "orphan_patch_reference",
            Self::InvalidModId => "invalid_mod_id",
            Self::InvalidMessageKey => "invalid_message_key",
            Self::InvalidLocaleTag => "invalid_locale_tag",
            Self::DuplicateDeltaAnchor => "duplicate_delta_anchor",
            Self::LockedOverlayMutationUnapproved => "locked_overlay_mutation_unapproved",
            Self::PolicyDowngradeUnapproved => "policy_downgrade_unapproved",
            Self::PlaceholderSyntaxMalformed => "placeholder_syntax_malformed",
            Self::PlaceholderMissing => "placeholder_missing",
            Self::PlaceholderUnexpected => "placeholder_unexpected",
            Self::EmptyOrOversizedOverlayText => "empty_or_oversized_overlay_text",
            Self::IllegalBidiControlChar => "illegal_bidi_control_char",
            Self::PreconditionMismatch => "precondition_mismatch",
            Self::RollbackUnavailable => "rollback_unavailable",
            Self::ModPriorityCollision => "mod_priority_collision",
            Self::ManifestDefaultLocaleChanged => "manifest_default_locale_changed",
            Self::Custom => "custom",
        }
    }

    /// 从规范字符串解析风险类别。
    pub fn from_str_strict(s: &str) -> Option<Self> {
        match s {
            "base_manifest_digest_drift" | "BaseManifestDigestDrift" => {
                Some(Self::BaseManifestDigestDrift)
            }
            "orphan_patch_reference" | "OrphanPatchReference" => Some(Self::OrphanPatchReference),
            "invalid_mod_id" | "InvalidModId" => Some(Self::InvalidModId),
            "invalid_message_key" | "InvalidMessageKey" => Some(Self::InvalidMessageKey),
            "invalid_locale_tag" | "InvalidLocaleTag" => Some(Self::InvalidLocaleTag),
            "duplicate_delta_anchor" | "DuplicateDeltaAnchor" => Some(Self::DuplicateDeltaAnchor),
            "locked_overlay_mutation_unapproved" | "LockedOverlayMutationUnapproved" => {
                Some(Self::LockedOverlayMutationUnapproved)
            }
            "policy_downgrade_unapproved" | "PolicyDowngradeUnapproved" => {
                Some(Self::PolicyDowngradeUnapproved)
            }
            "placeholder_syntax_malformed" | "PlaceholderSyntaxMalformed" => {
                Some(Self::PlaceholderSyntaxMalformed)
            }
            "placeholder_missing" | "PlaceholderMissing" => Some(Self::PlaceholderMissing),
            "placeholder_unexpected" | "PlaceholderUnexpected" => Some(Self::PlaceholderUnexpected),
            "empty_or_oversized_overlay_text" | "EmptyOrOversizedOverlayText" => {
                Some(Self::EmptyOrOversizedOverlayText)
            }
            "illegal_bidi_control_char" | "IllegalBidiControlChar" => {
                Some(Self::IllegalBidiControlChar)
            }
            "precondition_mismatch" | "PreconditionMismatch" => Some(Self::PreconditionMismatch),
            "rollback_unavailable" | "RollbackUnavailable" => Some(Self::RollbackUnavailable),
            "mod_priority_collision" | "ModPriorityCollision" => Some(Self::ModPriorityCollision),
            "manifest_default_locale_changed" | "ManifestDefaultLocaleChanged" => {
                Some(Self::ManifestDefaultLocaleChanged)
            }
            "custom" | "Custom" => Some(Self::Custom),
            _ => None,
        }
    }
}

/// 审阅结论判定。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModI18nOverlayDeltaReviewVerdict {
    /// 无阻断或警告风险，可直接审阅通过。
    Ready,
    /// 存在警告级风险，需人工复核。
    NeedsReview,
    /// 存在阻断级风险，禁止批准。
    Blocked,
}

impl ModI18nOverlayDeltaReviewVerdict {
    /// 返回规范字符串标识。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ready => "ready",
            Self::NeedsReview => "needs_review",
            Self::Blocked => "blocked",
        }
    }

    /// 从规范字符串解析结论。
    pub fn from_str_strict(s: &str) -> Option<Self> {
        match s {
            "ready" | "Ready" => Some(Self::Ready),
            "needs_review" | "NeedsReview" => Some(Self::NeedsReview),
            "blocked" | "Blocked" => Some(Self::Blocked),
            _ => None,
        }
    }
}

/// 审阅状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModI18nOverlayDeltaReviewStatus {
    /// 待审阅。
    Pending,
    /// 已批准。
    Approved,
    /// 已驳回。
    Rejected,
    /// 已延后。
    Deferred,
    /// 已回滚。
    RolledBack,
}

impl ModI18nOverlayDeltaReviewStatus {
    /// 返回规范字符串标识。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Approved => "approved",
            Self::Rejected => "rejected",
            Self::Deferred => "deferred",
            Self::RolledBack => "rolled_back",
        }
    }

    /// 从规范字符串解析审阅状态。
    pub fn from_str_strict(s: &str) -> Option<Self> {
        match s {
            "pending" | "Pending" => Some(Self::Pending),
            "approved" | "Approved" => Some(Self::Approved),
            "rejected" | "Rejected" => Some(Self::Rejected),
            "deferred" | "Deferred" => Some(Self::Deferred),
            "rolled_back" | "RolledBack" => Some(Self::RolledBack),
            _ => None,
        }
    }
}

/// 两阶段审阅决策目标动作。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModI18nOverlayDeltaDecisionTarget {
    /// 批准增量。
    Approve,
    /// 驳回增量。
    Reject,
    /// 延后处理。
    Defer,
    /// 触发回滚。
    Rollback,
    /// 重置为待审阅。
    ResetPending,
}

impl ModI18nOverlayDeltaDecisionTarget {
    /// 返回规范字符串标识。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Approve => "approve",
            Self::Reject => "reject",
            Self::Defer => "defer",
            Self::Rollback => "rollback",
            Self::ResetPending => "reset_pending",
        }
    }

    /// 从规范字符串解析决策目标。
    pub fn from_str_strict(s: &str) -> Option<Self> {
        match s {
            "approve" | "Approve" => Some(Self::Approve),
            "reject" | "Reject" => Some(Self::Reject),
            "defer" | "Defer" => Some(Self::Defer),
            "rollback" | "Rollback" => Some(Self::Rollback),
            "reset_pending" | "ResetPending" => Some(Self::ResetPending),
            _ => None,
        }
    }

    /// 映射为目标审阅状态。
    pub const fn resulting_status(self) -> ModI18nOverlayDeltaReviewStatus {
        match self {
            Self::Approve => ModI18nOverlayDeltaReviewStatus::Approved,
            Self::Reject => ModI18nOverlayDeltaReviewStatus::Rejected,
            Self::Defer => ModI18nOverlayDeltaReviewStatus::Deferred,
            Self::Rollback => ModI18nOverlayDeltaReviewStatus::RolledBack,
            Self::ResetPending => ModI18nOverlayDeltaReviewStatus::Pending,
        }
    }
}

/// 两阶段审阅状态机阶段。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModI18nOverlayDeltaReviewPhase {
    /// 空闲。
    Idle,
    /// 已发起决策，等待确认令牌。
    AwaitingConfirmation,
    /// 已提交生效。
    Committed,
    /// 已取消。
    Cancelled,
}

impl ModI18nOverlayDeltaReviewPhase {
    /// 返回规范字符串标识。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::AwaitingConfirmation => "awaiting_confirmation",
            Self::Committed => "committed",
            Self::Cancelled => "cancelled",
        }
    }

    /// 从规范字符串解析阶段。
    pub fn from_str_strict(s: &str) -> Option<Self> {
        match s {
            "idle" | "Idle" => Some(Self::Idle),
            "awaiting_confirmation" | "AwaitingConfirmation" => Some(Self::AwaitingConfirmation),
            "committed" | "Committed" => Some(Self::Committed),
            "cancelled" | "Cancelled" => Some(Self::Cancelled),
            _ => None,
        }
    }
}

/// 排序方式。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModI18nOverlayDeltaSortOrder {
    /// 风险等级降序，其次锚点升序。
    RiskThenAnchor,
    /// 锚点升序。
    AnchorAsc,
    /// 所属批次快照序号降序，其次锚点升序。
    PatchSeqDesc,
    /// Mod ID 与语言标签升序，其次消息键升序。
    ModThenLocaleAsc,
    /// 审阅状态优先，其次风险等级降序。
    ReviewStatusThenRisk,
    /// 增量类别与操作类型优先，其次锚点升序。
    KindThenOpAsc,
}

impl ModI18nOverlayDeltaSortOrder {
    /// 返回规范字符串标识。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RiskThenAnchor => "risk_then_anchor",
            Self::AnchorAsc => "anchor_asc",
            Self::PatchSeqDesc => "patch_seq_desc",
            Self::ModThenLocaleAsc => "mod_then_locale_asc",
            Self::ReviewStatusThenRisk => "review_status_then_risk",
            Self::KindThenOpAsc => "kind_then_op_asc",
        }
    }

    /// 从规范字符串解析排序方式。
    pub fn from_str_strict(s: &str) -> Option<Self> {
        match s {
            "risk_then_anchor" | "RiskThenAnchor" => Some(Self::RiskThenAnchor),
            "anchor_asc" | "AnchorAsc" => Some(Self::AnchorAsc),
            "patch_seq_desc" | "PatchSeqDesc" => Some(Self::PatchSeqDesc),
            "mod_then_locale_asc" | "ModThenLocaleAsc" => Some(Self::ModThenLocaleAsc),
            "review_status_then_risk" | "ReviewStatusThenRisk" => Some(Self::ReviewStatusThenRisk),
            "kind_then_op_asc" | "KindThenOpAsc" => Some(Self::KindThenOpAsc),
            _ => None,
        }
    }
}

/// 外部注入的自定义风险输入。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModI18nOverlayDeltaRiskInput {
    /// 风险类别。
    pub kind: ModI18nOverlayDeltaRiskKind,
    /// 严重等级。
    pub severity: ModI18nOverlayDeltaRiskSeverity,
    /// 风险诊断代码。
    pub code: String,
    /// 风险详情说明。
    pub message: String,
}

/// 外部注入的初始批注输入。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModI18nOverlayDeltaAnnotationInput {
    /// 批注作者。
    pub author: String,
    /// 批注正文。
    pub body: String,
    /// 关联审阅修订号。
    pub revision: u64,
}

/// 补丁批次输入（对齐 `ModI18nOverlayDeltaPatchSnapshot` 元数据与审批选项）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModI18nOverlayDeltaBatchInput {
    /// 补丁唯一标识。
    pub patch_id: String,
    /// 逻辑快照序号。
    pub snapshot_seq: u64,
    /// 逻辑补丁版本。
    pub logical_patch_version: u64,
    /// 基线清单标识。
    pub base_manifest_id: String,
    /// 目标清单标识。
    pub target_manifest_id: String,
    /// 基线默认语言标签。
    pub base_default_locale: String,
    /// 目标默认语言标签。
    pub target_default_locale: String,
    /// 补丁声明的基线清单 BLAKE3 摘要。
    pub base_manifest_blake3_hex: String,
    /// 运行时期望的基线清单 BLAKE3 摘要（不一致时触发基线漂移阻断）。
    pub expected_base_manifest_blake3_hex: Option<String>,
    /// 目标清单 BLAKE3 摘要。
    pub target_manifest_blake3_hex: String,
    /// 补丁载荷 BLAKE3 摘要。
    pub payload_blake3_hex: String,
    /// 补丁整体内容 BLAKE3 摘要。
    pub content_blake3_hex: String,
    /// 是否具备可用回滚计划。
    pub rollback_plan_available: bool,
    /// 回滚目标摘要（可选）。
    pub rollback_digest_blake3: Option<String>,
    /// 是否已应用至活动状态。
    pub applied_to_active: bool,
    /// 是否全局允许 Protected 覆写审批。
    pub allow_protected_override: bool,
    /// 是否全局允许 Immutable 覆写审批。
    pub allow_immutable_override: bool,
    /// 已审批的受保护命名空间集合。
    pub approved_protected_namespaces: BTreeSet<String>,
    /// 已审批的受保护消息键集合。
    pub approved_protected_keys: BTreeSet<String>,
    /// 已审批的 Mod 集合。
    pub approved_mods: BTreeSet<String>,
    /// 批次标签。
    pub tags: BTreeSet<String>,
    /// 批次扩展键值元数据。
    pub metadata: BTreeMap<String, String>,
}

/// 单条覆写层增量项输入。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModI18nOverlayDeltaEntryInput {
    /// 条目唯一标识。
    pub entry_id: String,
    /// 所属补丁批次标识。
    pub patch_id: String,
    /// 增量类别（Layer / Entry / Policy / PlaceholderContract）。
    pub delta_kind: ModI18nOverlayDeltaKind,
    /// 操作类型（Add / Modify / Remove）。
    pub op_kind: ModI18nOverlayDeltaOpKind,
    /// Mod ID（Layer / Entry 必填）。
    pub mod_id: Option<String>,
    /// 语言标签（Entry 必填）。
    pub locale: Option<String>,
    /// 消息键或策略目标（Entry / Policy / PlaceholderContract 必填）。
    pub message_key: Option<String>,
    /// 锁定策略目标粒度（Policy 必填）。
    pub policy_target_kind: Option<ModI18nOverlayPolicyTargetKind>,
    /// 当前生效锁定策略（用于审批门禁判定）。
    pub effective_lock_policy: ModI18nOverlayLockPolicy,
    /// Layer 变更前优先级。
    pub base_priority: Option<u32>,
    /// Layer 变更后优先级。
    pub target_priority: Option<u32>,
    /// Layer 变更前说明。
    pub base_notes: Option<String>,
    /// Layer 变更后说明。
    pub target_notes: Option<String>,
    /// Entry 变更前文本。
    pub base_text: Option<String>,
    /// Entry 变更后文本。
    pub target_text: Option<String>,
    /// Policy 变更前锁定策略。
    pub base_lock_policy: Option<ModI18nOverlayLockPolicy>,
    /// Policy 变更后锁定策略。
    pub target_lock_policy: Option<ModI18nOverlayLockPolicy>,
    /// PlaceholderContract 变更前占位符集合。
    pub base_contract_placeholders: BTreeSet<String>,
    /// PlaceholderContract 变更后占位符集合。
    pub target_contract_placeholders: BTreeSet<String>,
    /// Entry 校验依据的生效占位符契约集合（`Some` 时执行严格占位符集合比对）。
    pub expected_contract_placeholders: Option<BTreeSet<String>>,
    /// 是否已单独审批该条目的锁定覆写或策略降级。
    pub override_approved: bool,
    /// 持久层前置条件是否匹配。
    pub precondition_matched: bool,
    /// 单条目是否支持回滚。
    pub rollback_supported: bool,
    /// 是否已应用至活动状态。
    pub applied_to_active: bool,
    /// 初始审阅状态。
    pub initial_review_status: ModI18nOverlayDeltaReviewStatus,
    /// 外部附加诊断。
    pub extra_risks: Vec<ModI18nOverlayDeltaRiskInput>,
    /// 初始批注列表。
    pub initial_annotations: Vec<ModI18nOverlayDeltaAnnotationInput>,
}

/// 筛选条件。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ModI18nOverlayDeltaFilter {
    /// 按补丁批次筛选。
    pub patch_id: Option<String>,
    /// 按增量类别筛选。
    pub delta_kind: Option<ModI18nOverlayDeltaKind>,
    /// 按操作类型筛选。
    pub op_kind: Option<ModI18nOverlayDeltaOpKind>,
    /// 按 Mod ID 筛选。
    pub mod_id: Option<String>,
    /// 按语言标签筛选。
    pub locale: Option<String>,
    /// 按生效锁定策略筛选。
    pub lock_policy: Option<ModI18nOverlayLockPolicy>,
    /// 按审阅状态筛选。
    pub review_status: Option<ModI18nOverlayDeltaReviewStatus>,
    /// 按审阅判定结论筛选。
    pub verdict: Option<ModI18nOverlayDeltaReviewVerdict>,
    /// 按最低风险等级筛选。
    pub min_risk_severity: Option<ModI18nOverlayDeltaRiskSeverity>,
    /// 仅保留存在阻断级风险的条目。
    pub only_with_blocking_risks: bool,
    /// 仅保留存在占位符契约问题的条目。
    pub only_with_placeholder_issues: bool,
    /// 仅保留未经审批的锁定覆写/降级条目。
    pub only_unapproved_locked: bool,
    /// 仅保留支持回滚的条目。
    pub only_rollback_eligible: bool,
    /// 仅保留包含审阅批注的条目。
    pub only_annotated: bool,
    /// 关键字搜索（不区分 ASCII 大小写）。
    pub search_query: Option<String>,
}

/// 分页状态视图。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModI18nOverlayDeltaPagination {
    /// 当前页索引（从 0 开始）。
    pub page_index: usize,
    /// 每页条目数。
    pub page_size: usize,
    /// 筛选后总条目数。
    pub total_items: usize,
    /// 总页数（至少为 1）。
    pub total_pages: usize,
    /// 是否存在上一页。
    pub has_prev: bool,
    /// 是否存在下一页。
    pub has_next: bool,
}

/// 风险标记只读视图。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModI18nOverlayDeltaRiskFlagView {
    /// 风险类别。
    pub kind: ModI18nOverlayDeltaRiskKind,
    /// 严重等级。
    pub severity: ModI18nOverlayDeltaRiskSeverity,
    /// 稳定诊断代码。
    pub code: String,
    /// 诊断说明。
    pub message: String,
}

/// 审阅批注只读视图。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModI18nOverlayDeltaAnnotationView {
    /// 批注唯一标识（稳定分配）。
    pub annotation_id: String,
    /// 作者。
    pub author: String,
    /// 正文。
    pub body: String,
    /// 修订号。
    pub revision: u64,
}

/// 回滚预览只读视图。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModI18nOverlayRollbackPreviewView {
    /// 是否可执行回滚。
    pub eligible: bool,
    /// 回滚摘要说明。
    pub summary: String,
    /// 回滚方向差异行（从目标态恢复至基线态）。
    pub preview_lines: Vec<ModI18nOverlayDiffLineView>,
}

/// 单条增量项只读视图。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModI18nOverlayDeltaPatchItemView {
    /// 条目唯一标识。
    pub entry_id: String,
    /// 所属补丁批次标识。
    pub patch_id: String,
    /// 所属批次快照序号。
    pub patch_snapshot_seq: u64,
    /// 稳定锚点键（用于排序与去重诊断）。
    pub anchor_key: String,
    /// 增量类别。
    pub delta_kind: ModI18nOverlayDeltaKind,
    /// 操作类型。
    pub op_kind: ModI18nOverlayDeltaOpKind,
    /// Mod ID（可选）。
    pub mod_id: Option<String>,
    /// 语言标签（可选）。
    pub locale: Option<String>,
    /// 消息键或策略目标（可选）。
    pub message_key: Option<String>,
    /// 锁定策略目标粒度（可选）。
    pub policy_target_kind: Option<ModI18nOverlayPolicyTargetKind>,
    /// 生效锁定策略。
    pub effective_lock_policy: ModI18nOverlayLockPolicy,
    /// 锁定覆写是否满足审批条件。
    pub lock_approval_satisfied: bool,
    /// 占位符契约状态。
    pub placeholder_contract_status: ModI18nOverlayPlaceholderContractStatus,
    /// 占位符对比明细。
    pub placeholder_diffs: Vec<ModI18nOverlayPlaceholderDiffView>,
    /// 正向差异行预览。
    pub diff_lines: Vec<ModI18nOverlayDiffLineView>,
    /// 回滚预览。
    pub rollback_preview: ModI18nOverlayRollbackPreviewView,
    /// 是否已应用至活动状态。
    pub applied_to_active: bool,
    /// 当前审阅状态。
    pub review_status: ModI18nOverlayDeltaReviewStatus,
    /// 自动审阅判定。
    pub verdict: ModI18nOverlayDeltaReviewVerdict,
    /// 最高风险等级。
    pub highest_risk_severity: Option<ModI18nOverlayDeltaRiskSeverity>,
    /// 风险诊断列表。
    pub risk_flags: Vec<ModI18nOverlayDeltaRiskFlagView>,
    /// 批注列表。
    pub annotations: Vec<ModI18nOverlayDeltaAnnotationView>,
    /// 条目内容 BLAKE3 摘要。
    pub item_digest_blake3: String,
}

/// 补丁批次只读汇总视图。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModI18nOverlayDeltaBatchSummaryView {
    /// 补丁唯一标识。
    pub patch_id: String,
    /// 逻辑快照序号。
    pub snapshot_seq: u64,
    /// 逻辑补丁版本。
    pub logical_patch_version: u64,
    /// 基线清单标识。
    pub base_manifest_id: String,
    /// 目标清单标识。
    pub target_manifest_id: String,
    /// 基线默认语言。
    pub base_default_locale: String,
    /// 目标默认语言。
    pub target_default_locale: String,
    /// 基线清单摘要。
    pub base_manifest_blake3_hex: String,
    /// 目标清单摘要。
    pub target_manifest_blake3_hex: String,
    /// 补丁载荷摘要。
    pub payload_blake3_hex: String,
    /// 补丁整体摘要。
    pub content_blake3_hex: String,
    /// 是否检测到基线摘要漂移。
    pub base_digest_drifted: bool,
    /// 是否具备回滚计划。
    pub rollback_plan_available: bool,
    /// 回滚目标摘要。
    pub rollback_digest_blake3: Option<String>,
    /// 是否已应用至活动状态。
    pub applied_to_active: bool,
    /// 批次内总条目数。
    pub total_entries: usize,
    /// 批次内阻断条目数。
    pub blocked_entries: usize,
    /// 批次内警告条目数。
    pub warning_entries: usize,
    /// 批次内已批准条目数。
    pub approved_entries: usize,
    /// 批次内可回滚条目数。
    pub rollback_eligible_entries: usize,
    /// 批次标签。
    pub tags: BTreeSet<String>,
    /// 批次摘要 BLAKE3。
    pub batch_digest_blake3: String,
}

/// 全局差异统计摘要。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModI18nOverlayDeltaDiffSummaryView {
    /// Layer 增量数。
    pub layer_delta_count: usize,
    /// Entry 增量数。
    pub entry_delta_count: usize,
    /// Policy 增量数。
    pub policy_delta_count: usize,
    /// PlaceholderContract 增量数。
    pub contract_delta_count: usize,
    /// Add 操作数。
    pub add_count: usize,
    /// Modify 操作数。
    pub modify_count: usize,
    /// Remove 操作数。
    pub remove_count: usize,
    /// 占位符契约破损条目数。
    pub broken_placeholder_count: usize,
    /// 未审批锁定覆写条目数。
    pub unapproved_locked_count: usize,
    /// 差异汇总 BLAKE3 摘要。
    pub diff_digest_blake3: String,
}

/// 单条两阶段决策状态视图。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModI18nOverlayDeltaDecisionStateView {
    /// 当前阶段。
    pub phase: ModI18nOverlayDeltaReviewPhase,
    /// 目标条目标识。
    pub target_entry_id: Option<String>,
    /// 决策目标动作。
    pub target_decision: Option<ModI18nOverlayDeltaDecisionTarget>,
    /// 期望确认令牌（仅在 `AwaitingConfirmation` 时存在）。
    pub expected_token: Option<String>,
    /// 发起时视图修订号。
    pub initiated_revision: Option<u64>,
    /// 决策原因说明。
    pub reason: Option<String>,
}

/// 批量两阶段决策状态视图。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModI18nOverlayDeltaBatchDecisionStateView {
    /// 当前阶段。
    pub phase: ModI18nOverlayDeltaReviewPhase,
    /// 目标条目集合（有序去重）。
    pub target_entry_ids: Vec<String>,
    /// 决策目标动作。
    pub target_decision: Option<ModI18nOverlayDeltaDecisionTarget>,
    /// 期望确认令牌（仅在 `AwaitingConfirmation` 时存在）。
    pub expected_token: Option<String>,
    /// 发起时视图修订号。
    pub initiated_revision: Option<u64>,
    /// 决策原因说明。
    pub reason: Option<String>,
}

/// 顶部聚合计数汇总。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModI18nOverlayDeltaPatchSummary {
    /// 总批次数。
    pub total_batches: usize,
    /// 总条目数。
    pub total_entries: usize,
    /// 筛选后条目数。
    pub filtered_entries: usize,
    /// 待审阅数。
    pub pending_count: usize,
    /// 已批准数。
    pub approved_count: usize,
    /// 已驳回数。
    pub rejected_count: usize,
    /// 已延后数。
    pub deferred_count: usize,
    /// 已回滚数。
    pub rolled_back_count: usize,
    /// 就绪判定数。
    pub ready_verdict_count: usize,
    /// 需复核判定数。
    pub needs_review_verdict_count: usize,
    /// 阻断判定数。
    pub blocked_verdict_count: usize,
    /// 可回滚条目数。
    pub rollback_eligible_count: usize,
    /// 含批注条目数。
    pub annotated_entry_count: usize,
}

/// 只读完整视图快照。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModI18nOverlayDeltaPatchView {
    /// Schema 版本号。
    pub schema_version: u32,
    /// 视图单调递增修订号。
    pub view_revision: u64,
    /// 当前筛选条件。
    pub filter: ModI18nOverlayDeltaFilter,
    /// 当前排序方式。
    pub sort_order: ModI18nOverlayDeltaSortOrder,
    /// 分页信息。
    pub pagination: ModI18nOverlayDeltaPagination,
    /// 当前选中的条目 ID。
    pub selected_entry_id: Option<String>,
    /// 顶部聚合汇总。
    pub summary: ModI18nOverlayDeltaPatchSummary,
    /// 差异统计汇总。
    pub diff_summary: ModI18nOverlayDeltaDiffSummaryView,
    /// 批次汇总列表。
    pub batches: Vec<ModI18nOverlayDeltaBatchSummaryView>,
    /// 当前页条目列表。
    pub items: Vec<ModI18nOverlayDeltaPatchItemView>,
    /// 单条决策状态。
    pub decision_state: ModI18nOverlayDeltaDecisionStateView,
    /// 批量决策状态。
    pub batch_decision_state: ModI18nOverlayDeltaBatchDecisionStateView,
    /// 内部状态摘要 BLAKE3。
    pub state_digest_blake3: String,
    /// 视图快照摘要 BLAKE3。
    pub view_digest_blake3: String,
}

/// UI 动作枚举。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModI18nOverlayDeltaPatchAction {
    /// 替换筛选条件（重置页码至 0）。
    SetFilter(ModI18nOverlayDeltaFilter),
    /// 清空筛选条件。
    ClearFilter,
    /// 切换排序方式（重置页码至 0）。
    SetSortOrder(ModI18nOverlayDeltaSortOrder),
    /// 跳转页码。
    SetPage(usize),
    /// 调整每页条目数（夹逼至 `1..=MAX_PAGE_SIZE`，重置页码至 0）。
    SetPageSize(usize),
    /// 选中条目。
    SelectEntry(Option<String>),
    /// 为条目添加审阅批注。
    AddAnnotation {
        /// 目标条目 ID。
        entry_id: String,
        /// 作者。
        author: String,
        /// 批注内容。
        body: String,
    },
    /// 删除指定审阅批注。
    RemoveAnnotation {
        /// 目标条目 ID。
        entry_id: String,
        /// 批注 ID。
        annotation_id: String,
    },
    /// 发起单条两阶段决策。
    BeginDecision {
        /// 目标条目 ID。
        entry_id: String,
        /// 目标决策动作。
        target: ModI18nOverlayDeltaDecisionTarget,
        /// 原因说明。
        reason: String,
    },
    /// 确认单条两阶段决策。
    ConfirmDecision {
        /// 确认令牌。
        token: String,
        /// 客户端观测到的视图修订号。
        expected_revision: u64,
    },
    /// 取消单条两阶段决策。
    CancelDecision,
    /// 发起批量两阶段决策。
    BeginBatchDecision {
        /// 目标条目 ID 列表。
        entry_ids: Vec<String>,
        /// 目标决策动作。
        target: ModI18nOverlayDeltaDecisionTarget,
        /// 原因说明。
        reason: String,
    },
    /// 确认批量两阶段决策。
    ConfirmBatchDecision {
        /// 确认令牌。
        token: String,
        /// 客户端观测到的视图修订号。
        expected_revision: u64,
    },
    /// 取消批量两阶段决策。
    CancelBatchDecision,
}

/// 视图模型对外发出的意图（供上层持久层/宿主执行）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModI18nOverlayDeltaPatchIntent {
    /// 单条审阅状态已提交变更。
    DecisionCommitted {
        /// 所属补丁 ID。
        patch_id: String,
        /// 条目 ID。
        entry_id: String,
        /// 决策目标。
        target: ModI18nOverlayDeltaDecisionTarget,
        /// 生效后的审阅状态。
        new_status: ModI18nOverlayDeltaReviewStatus,
        /// 原因说明。
        reason: String,
        /// 对应确认令牌。
        confirmation_token: String,
    },
    /// 批量审阅状态已提交变更。
    BatchDecisionCommitted {
        /// 目标条目 ID 列表。
        entry_ids: Vec<String>,
        /// 决策目标。
        target: ModI18nOverlayDeltaDecisionTarget,
        /// 生效后的审阅状态。
        new_status: ModI18nOverlayDeltaReviewStatus,
        /// 原因说明。
        reason: String,
        /// 对应确认令牌。
        confirmation_token: String,
    },
    /// 批注已新增。
    AnnotationAdded {
        /// 条目 ID。
        entry_id: String,
        /// 批注 ID。
        annotation_id: String,
    },
    /// 批注已移除。
    AnnotationRemoved {
        /// 条目 ID。
        entry_id: String,
        /// 批注 ID。
        annotation_id: String,
    },
}

/// 动作派发结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModI18nOverlayDeltaPatchActionOutcome {
    /// 动作是否引起状态或投影变化。
    pub changed: bool,
    /// 动作后的视图修订号。
    pub view_revision: u64,
    /// 本次产生的意图列表。
    pub emitted_intents: Vec<ModI18nOverlayDeltaPatchIntent>,
}

/// 动作执行错误。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModI18nOverlayDeltaPatchError {
    /// 目标条目不存在。
    EntryNotFound(String),
    /// 目标批注不存在。
    AnnotationNotFound {
        /// 条目 ID。
        entry_id: String,
        /// 批注 ID。
        annotation_id: String,
    },
    /// 字段为空或非法。
    EmptyInput(&'static str),
    /// 存在阻断级风险，禁止批准。
    BlockedByRiskFlags {
        /// 条目 ID。
        entry_id: String,
        /// 阻断原因代码列表。
        blocking_codes: Vec<String>,
    },
    /// 不支持回滚。
    RollbackNotSupported(String),
    /// 当前无待确认的决策会话。
    NoPendingDecision,
    /// 视图修订号已过期。
    StaleViewRevision {
        /// 期望修订号。
        expected: u64,
        /// 当前实际修订号。
        actual: u64,
    },
    /// 确认令牌不匹配。
    InvalidConfirmationToken,
    /// 批量目标条目集合为空。
    EmptyBatchSelection,
}

impl fmt::Display for ModI18nOverlayDeltaPatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EntryNotFound(id) => write!(f, "entry not found: {id}"),
            Self::AnnotationNotFound {
                entry_id,
                annotation_id,
            } => write!(
                f,
                "annotation `{annotation_id}` not found on entry `{entry_id}`"
            ),
            Self::EmptyInput(field) => write!(f, "empty input field: {field}"),
            Self::BlockedByRiskFlags {
                entry_id,
                blocking_codes,
            } => write!(
                f,
                "entry `{entry_id}` is blocked by risk flags: {}",
                blocking_codes.join(", ")
            ),
            Self::RollbackNotSupported(id) => {
                write!(f, "rollback is not supported for entry `{id}`")
            }
            Self::NoPendingDecision => write!(f, "no pending decision to confirm or cancel"),
            Self::StaleViewRevision { expected, actual } => {
                write!(
                    f,
                    "stale view revision: expected {expected}, actual {actual}"
                )
            }
            Self::InvalidConfirmationToken => write!(f, "invalid confirmation token"),
            Self::EmptyBatchSelection => write!(f, "batch decision entry list is empty"),
        }
    }
}

impl std::error::Error for ModI18nOverlayDeltaPatchError {}

/// 严格编解码错误。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModI18nOverlayDeltaPatchCodecError {
    /// 语法或词法解析失败。
    ParseError(String),
    /// 检测到不支持的浮点数。
    FloatNotAllowed(String),
    /// 存在未知字段。
    UnknownField(String),
    /// 存在重复字段。
    DuplicateField(String),
    /// 缺少必填字段。
    MissingField(&'static str),
    /// 非法枚举或字段值。
    InvalidValue {
        /// 字段名。
        field: &'static str,
        /// 详情。
        detail: String,
    },
    /// Schema 版本不匹配。
    SchemaVersionMismatch {
        /// 期望版本。
        expected: u32,
        /// 实际版本。
        actual: u32,
    },
    /// 视图摘要校验失败（疑似篡改）。
    ViewDigestMismatch {
        /// 声明摘要。
        claimed: String,
        /// 重算摘要。
        computed: String,
    },
}

impl fmt::Display for ModI18nOverlayDeltaPatchCodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ParseError(msg) => write!(f, "parse error: {msg}"),
            Self::FloatNotAllowed(tok) => write!(f, "floating-point literal not allowed: {tok}"),
            Self::UnknownField(name) => write!(f, "unknown field: {name}"),
            Self::DuplicateField(name) => write!(f, "duplicate field: {name}"),
            Self::MissingField(name) => write!(f, "missing required field: {name}"),
            Self::InvalidValue { field, detail } => {
                write!(f, "invalid value for `{field}`: {detail}")
            }
            Self::SchemaVersionMismatch { expected, actual } => {
                write!(
                    f,
                    "schema version mismatch: expected {expected}, actual {actual}"
                )
            }
            Self::ViewDigestMismatch { claimed, computed } => {
                write!(
                    f,
                    "view digest mismatch: claimed {claimed}, computed {computed}"
                )
            }
        }
    }
}

impl std::error::Error for ModI18nOverlayDeltaPatchCodecError {}

/// 提取文本中的 `{placeholder}` 占位符集合（支持 `{{` / `}}` 转义，严格拒绝语法错误）。
pub fn extract_mod_i18n_overlay_placeholders(text: &str) -> Result<BTreeSet<String>, String> {
    let mut out = BTreeSet::new();
    let bytes = text.as_bytes();
    let mut idx = 0usize;
    while idx < bytes.len() {
        match bytes[idx] {
            b'{' => {
                if idx + 1 < bytes.len() && bytes[idx + 1] == b'{' {
                    idx += 2;
                    continue;
                }
                let start = idx + 1;
                let mut end = start;
                while end < bytes.len() && bytes[end] != b'}' {
                    if bytes[end] == b'{' {
                        return Err("nested `{` inside placeholder".to_string());
                    }
                    end += 1;
                }
                if end >= bytes.len() {
                    return Err("unclosed `{` in placeholder".to_string());
                }
                let name = &text[start..end];
                if !is_valid_placeholder_name(name) {
                    return Err(format!("invalid placeholder name `{name}`"));
                }
                out.insert(name.to_string());
                if out.len() > MOD_I18N_OVERLAY_DELTA_MAX_PLACEHOLDERS {
                    return Err(format!(
                        "placeholder count exceeds max {}",
                        MOD_I18N_OVERLAY_DELTA_MAX_PLACEHOLDERS
                    ));
                }
                idx = end + 1;
            }
            b'}' => {
                if idx + 1 < bytes.len() && bytes[idx + 1] == b'}' {
                    idx += 2;
                    continue;
                }
                return Err("unmatched `}` in template".to_string());
            }
            _ => {
                idx += 1;
            }
        }
    }
    Ok(out)
}

fn is_valid_placeholder_name(name: &str) -> bool {
    let len = name.len();
    if len == 0 || len > 64 {
        return false;
    }
    name.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

fn is_valid_mod_id(mod_id: &str) -> bool {
    let len = mod_id.len();
    if !(2..=64).contains(&len) || mod_id.contains("..") {
        return false;
    }
    let bytes = mod_id.as_bytes();
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(*b, b'.' | b'_' | b'-'))
}

fn is_valid_message_key_or_namespace(key: &str) -> bool {
    let len = key.len();
    if !(2..=128).contains(&len) || key.contains("..") || key.ends_with('.') {
        return false;
    }
    let bytes = key.as_bytes();
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(*b, b'.' | b'_' | b'-'))
}

fn is_valid_locale_tag(locale: &str) -> bool {
    let len = locale.len();
    if !(2..=35).contains(&len) {
        return false;
    }
    let mut parts = locale.split('-');
    let Some(lang) = parts.next() else {
        return false;
    };
    if !(2..=3).contains(&lang.len()) || !lang.bytes().all(|b| b.is_ascii_lowercase()) {
        return false;
    }
    for subtag in parts {
        if subtag.is_empty() || subtag.len() > 8 {
            return false;
        }
        if !subtag.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return false;
        }
    }
    true
}

fn contains_illegal_bidi_or_control(text: &str) -> bool {
    text.chars().any(|ch| {
        matches!(
            ch,
            '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{200E}' | '\u{200F}'
        ) || (ch.is_control() && !matches!(ch, '\n' | '\t'))
    })
}

fn namespace_matches(namespace: &str, key: &str) -> bool {
    key == namespace
        || (key.len() > namespace.len()
            && key.starts_with(namespace)
            && key.as_bytes()[namespace.len()] == b'.')
}

/// 计算单条审阅决策的确定性 BLAKE3 确认令牌。
pub fn compute_mod_i18n_overlay_delta_decision_token(
    state_digest_blake3: &str,
    entry_id: &str,
    target: ModI18nOverlayDeltaDecisionTarget,
    view_revision: u64,
) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(MOD_I18N_OVERLAY_DELTA_TOKEN_DOMAIN);
    hash_str(&mut hasher, state_digest_blake3);
    hash_str(&mut hasher, entry_id);
    hash_str(&mut hasher, target.as_str());
    hasher.write_bytes(&view_revision.to_le_bytes());
    hash_to_hex(&hasher.finalize())
}

/// 计算批量审阅决策的确定性 BLAKE3 确认令牌。
pub fn compute_mod_i18n_overlay_delta_batch_token(
    state_digest_blake3: &str,
    entry_ids: &[String],
    target: ModI18nOverlayDeltaDecisionTarget,
    view_revision: u64,
) -> String {
    let canonical: BTreeSet<&str> = entry_ids.iter().map(String::as_str).collect();
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(MOD_I18N_OVERLAY_DELTA_BATCH_TOKEN_DOMAIN);
    hash_str(&mut hasher, state_digest_blake3);
    hash_str(&mut hasher, target.as_str());
    hasher.write_bytes(&view_revision.to_le_bytes());
    hasher.write_bytes(&(canonical.len() as u64).to_le_bytes());
    for id in canonical {
        hash_str(&mut hasher, id);
    }
    hash_to_hex(&hasher.finalize())
}

#[derive(Debug, Clone)]
struct BatchRecord {
    input: ModI18nOverlayDeltaBatchInput,
    base_digest_drifted: bool,
    batch_digest_blake3: String,
}

#[derive(Debug, Clone)]
struct EntryRecord {
    input: ModI18nOverlayDeltaEntryInput,
    patch_snapshot_seq: u64,
    anchor_key: String,
    lock_approval_satisfied: bool,
    placeholder_contract_status: ModI18nOverlayPlaceholderContractStatus,
    placeholder_diffs: Vec<ModI18nOverlayPlaceholderDiffView>,
    diff_lines: Vec<ModI18nOverlayDiffLineView>,
    rollback_preview: ModI18nOverlayRollbackPreviewView,
    review_status: ModI18nOverlayDeltaReviewStatus,
    risk_flags: Vec<ModI18nOverlayDeltaRiskFlagView>,
    annotations: Vec<ModI18nOverlayDeltaAnnotationView>,
    next_annotation_seq: u64,
}

impl EntryRecord {
    fn highest_risk_severity(&self) -> Option<ModI18nOverlayDeltaRiskSeverity> {
        self.risk_flags.iter().map(|r| r.severity).max()
    }

    fn verdict(&self) -> ModI18nOverlayDeltaReviewVerdict {
        match self.highest_risk_severity() {
            Some(ModI18nOverlayDeltaRiskSeverity::Blocking) => {
                ModI18nOverlayDeltaReviewVerdict::Blocked
            }
            Some(ModI18nOverlayDeltaRiskSeverity::Warning) => {
                ModI18nOverlayDeltaReviewVerdict::NeedsReview
            }
            _ => ModI18nOverlayDeltaReviewVerdict::Ready,
        }
    }

    fn blocking_codes(&self) -> Vec<String> {
        self.risk_flags
            .iter()
            .filter(|r| r.severity == ModI18nOverlayDeltaRiskSeverity::Blocking)
            .map(|r| r.code.clone())
            .collect()
    }

    fn has_unapproved_locked_risk(&self) -> bool {
        self.risk_flags.iter().any(|r| {
            matches!(
                r.kind,
                ModI18nOverlayDeltaRiskKind::LockedOverlayMutationUnapproved
                    | ModI18nOverlayDeltaRiskKind::PolicyDowngradeUnapproved
            )
        })
    }

    fn compute_item_digest(&self) -> String {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(MOD_I18N_OVERLAY_DELTA_ITEM_DIGEST_DOMAIN);
        hash_str(&mut hasher, &self.input.entry_id);
        hash_str(&mut hasher, &self.input.patch_id);
        hasher.write_bytes(&self.patch_snapshot_seq.to_le_bytes());
        hash_str(&mut hasher, &self.anchor_key);
        hash_str(&mut hasher, self.input.delta_kind.as_str());
        hash_str(&mut hasher, self.input.op_kind.as_str());
        hash_opt_str(&mut hasher, self.input.mod_id.as_deref());
        hash_opt_str(&mut hasher, self.input.locale.as_deref());
        hash_opt_str(&mut hasher, self.input.message_key.as_deref());
        hash_opt_str(
            &mut hasher,
            self.input
                .policy_target_kind
                .map(ModI18nOverlayPolicyTargetKind::as_str),
        );
        hash_str(&mut hasher, self.input.effective_lock_policy.as_str());
        hasher.write_bytes(&[u8::from(self.lock_approval_satisfied)]);
        hash_str(&mut hasher, self.placeholder_contract_status.as_str());
        hasher.write_bytes(&(self.placeholder_diffs.len() as u64).to_le_bytes());
        for pd in &self.placeholder_diffs {
            hash_str(&mut hasher, &pd.name);
            hasher.write_bytes(&[
                u8::from(pd.in_contract),
                u8::from(pd.in_base),
                u8::from(pd.in_target),
            ]);
            hash_str(&mut hasher, pd.status.as_str());
        }
        hasher.write_bytes(&(self.diff_lines.len() as u64).to_le_bytes());
        for line in &self.diff_lines {
            hash_diff_line(&mut hasher, line);
        }
        hasher.write_bytes(&[u8::from(self.rollback_preview.eligible)]);
        hash_str(&mut hasher, &self.rollback_preview.summary);
        hasher.write_bytes(&(self.rollback_preview.preview_lines.len() as u64).to_le_bytes());
        for line in &self.rollback_preview.preview_lines {
            hash_diff_line(&mut hasher, line);
        }
        hasher.write_bytes(&[u8::from(self.input.applied_to_active)]);
        hash_str(&mut hasher, self.review_status.as_str());
        hash_str(&mut hasher, self.verdict().as_str());
        hasher.write_bytes(&(self.risk_flags.len() as u64).to_le_bytes());
        for rf in &self.risk_flags {
            hash_str(&mut hasher, rf.kind.as_str());
            hash_str(&mut hasher, rf.severity.as_str());
            hash_str(&mut hasher, &rf.code);
            hash_str(&mut hasher, &rf.message);
        }
        hasher.write_bytes(&(self.annotations.len() as u64).to_le_bytes());
        for ann in &self.annotations {
            hash_str(&mut hasher, &ann.annotation_id);
            hash_str(&mut hasher, &ann.author);
            hash_str(&mut hasher, &ann.body);
            hasher.write_bytes(&ann.revision.to_le_bytes());
        }
        hash_to_hex(&hasher.finalize())
    }

    fn to_item_view(&self) -> ModI18nOverlayDeltaPatchItemView {
        ModI18nOverlayDeltaPatchItemView {
            entry_id: self.input.entry_id.clone(),
            patch_id: self.input.patch_id.clone(),
            patch_snapshot_seq: self.patch_snapshot_seq,
            anchor_key: self.anchor_key.clone(),
            delta_kind: self.input.delta_kind,
            op_kind: self.input.op_kind,
            mod_id: self.input.mod_id.clone(),
            locale: self.input.locale.clone(),
            message_key: self.input.message_key.clone(),
            policy_target_kind: self.input.policy_target_kind,
            effective_lock_policy: self.input.effective_lock_policy,
            lock_approval_satisfied: self.lock_approval_satisfied,
            placeholder_contract_status: self.placeholder_contract_status,
            placeholder_diffs: self.placeholder_diffs.clone(),
            diff_lines: self.diff_lines.clone(),
            rollback_preview: self.rollback_preview.clone(),
            applied_to_active: self.input.applied_to_active,
            review_status: self.review_status,
            verdict: self.verdict(),
            highest_risk_severity: self.highest_risk_severity(),
            risk_flags: self.risk_flags.clone(),
            annotations: self.annotations.clone(),
            item_digest_blake3: self.compute_item_digest(),
        }
    }
}

/// Mod 本地化覆写层增量补丁无头 UI 视图模型。
#[derive(Debug, Clone)]
pub struct ModI18nOverlayDeltaPatchViewModel {
    batches: BTreeMap<String, BatchRecord>,
    entries: BTreeMap<String, EntryRecord>,
    filter: ModI18nOverlayDeltaFilter,
    sort_order: ModI18nOverlayDeltaSortOrder,
    page_index: usize,
    page_size: usize,
    selected_entry_id: Option<String>,
    decision_state: ModI18nOverlayDeltaDecisionStateView,
    batch_decision_state: ModI18nOverlayDeltaBatchDecisionStateView,
    view_revision: u64,
    pending_intents: Vec<ModI18nOverlayDeltaPatchIntent>,
}

impl ModI18nOverlayDeltaPatchViewModel {
    /// 根据批次与条目输入构造确定性无头视图模型（与输入切片顺序无关）。
    pub fn new(
        batches: Vec<ModI18nOverlayDeltaBatchInput>,
        entries: Vec<ModI18nOverlayDeltaEntryInput>,
    ) -> Self {
        let mut batch_map = BTreeMap::new();
        for batch in batches {
            let base_digest_drifted = batch
                .expected_base_manifest_blake3_hex
                .as_deref()
                .is_some_and(|exp| exp != batch.base_manifest_blake3_hex);
            let batch_digest_blake3 = compute_batch_input_digest(&batch, base_digest_drifted);
            batch_map.insert(
                batch.patch_id.clone(),
                BatchRecord {
                    input: batch,
                    base_digest_drifted,
                    batch_digest_blake3,
                },
            );
        }

        // 统计同批次内的重复锚点与 Layer 优先级碰撞（顺序无关）。
        let mut sorted_entries = entries;
        sorted_entries.sort_by(|a, b| a.entry_id.cmp(&b.entry_id));

        let mut anchor_counts: BTreeMap<(String, String), usize> = BTreeMap::new();
        let mut layer_priority_counts: BTreeMap<(String, u32), usize> = BTreeMap::new();
        for entry in &sorted_entries {
            let anchor = build_anchor_key(entry);
            *anchor_counts
                .entry((entry.patch_id.clone(), anchor))
                .or_insert(0) += 1;
            if entry.delta_kind == ModI18nOverlayDeltaKind::Layer
                && entry.op_kind != ModI18nOverlayDeltaOpKind::Remove
                && let Some(prio) = entry.target_priority
            {
                *layer_priority_counts
                    .entry((entry.patch_id.clone(), prio))
                    .or_insert(0) += 1;
            }
        }

        let mut entry_map = BTreeMap::new();
        for entry in sorted_entries {
            let batch_opt = batch_map.get(&entry.patch_id);
            let patch_snapshot_seq = batch_opt.map_or(0, |b| b.input.snapshot_seq);
            let anchor_key = build_anchor_key(&entry);
            let is_duplicate_anchor = anchor_counts
                .get(&(entry.patch_id.clone(), anchor_key.clone()))
                .copied()
                .unwrap_or(0)
                > 1;
            let has_priority_collision = entry.delta_kind == ModI18nOverlayDeltaKind::Layer
                && entry.op_kind != ModI18nOverlayDeltaOpKind::Remove
                && entry.target_priority.is_some_and(|prio| {
                    layer_priority_counts
                        .get(&(entry.patch_id.clone(), prio))
                        .copied()
                        .unwrap_or(0)
                        > 1
                });

            let record = build_entry_record(
                entry,
                batch_opt,
                patch_snapshot_seq,
                anchor_key,
                is_duplicate_anchor,
                has_priority_collision,
            );
            entry_map.insert(record.input.entry_id.clone(), record);
        }

        Self {
            batches: batch_map,
            entries: entry_map,
            filter: ModI18nOverlayDeltaFilter::default(),
            sort_order: ModI18nOverlayDeltaSortOrder::RiskThenAnchor,
            page_index: 0,
            page_size: MOD_I18N_OVERLAY_DELTA_DEFAULT_PAGE_SIZE,
            selected_entry_id: None,
            decision_state: idle_decision_state(),
            batch_decision_state: idle_batch_decision_state(),
            view_revision: 1,
            pending_intents: Vec::new(),
        }
    }

    /// 返回当前单调递增视图修订号。
    pub const fn view_revision(&self) -> u64 {
        self.view_revision
    }

    /// 查看尚未消费的待发意图。
    pub fn pending_intents(&self) -> &[ModI18nOverlayDeltaPatchIntent] {
        &self.pending_intents
    }

    /// 取出并清空待发意图。
    pub fn drain_pending_intents(&mut self) -> Vec<ModI18nOverlayDeltaPatchIntent> {
        std::mem::take(&mut self.pending_intents)
    }

    /// 计算当前内部状态的确定性 BLAKE3 摘要。
    pub fn state_digest_blake3(&self) -> String {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(MOD_I18N_OVERLAY_DELTA_STATE_DIGEST_DOMAIN);
        hasher.write_bytes(&MOD_I18N_OVERLAY_DELTA_VIEW_SCHEMA_VERSION.to_le_bytes());
        hasher.write_bytes(&(self.batches.len() as u64).to_le_bytes());
        for batch in self.batches.values() {
            hash_str(&mut hasher, &batch.batch_digest_blake3);
        }
        hasher.write_bytes(&(self.entries.len() as u64).to_le_bytes());
        for entry in self.entries.values() {
            hash_str(&mut hasher, &entry.compute_item_digest());
        }
        hash_filter(&mut hasher, &self.filter);
        hash_str(&mut hasher, self.sort_order.as_str());
        hasher.write_bytes(&(self.page_index as u64).to_le_bytes());
        hasher.write_bytes(&(self.page_size as u64).to_le_bytes());
        hash_opt_str(&mut hasher, self.selected_entry_id.as_deref());
        hash_to_hex(&hasher.finalize())
    }

    /// 链式派发动作（便于测试与流式构建）。
    pub fn with_action(
        mut self,
        action: ModI18nOverlayDeltaPatchAction,
    ) -> Result<Self, ModI18nOverlayDeltaPatchError> {
        let _ = self.dispatch(action)?;
        Ok(self)
    }

    /// 派发 UI 动作并返回结果与产生的意图。
    pub fn dispatch(
        &mut self,
        action: ModI18nOverlayDeltaPatchAction,
    ) -> Result<ModI18nOverlayDeltaPatchActionOutcome, ModI18nOverlayDeltaPatchError> {
        let mut changed = false;
        let mut emitted = Vec::new();

        match action {
            ModI18nOverlayDeltaPatchAction::SetFilter(filter) => {
                let normalized = normalize_filter(filter);
                if self.filter != normalized || self.page_index != 0 {
                    self.filter = normalized;
                    self.page_index = 0;
                    changed = true;
                }
            }
            ModI18nOverlayDeltaPatchAction::ClearFilter => {
                let default_filter = ModI18nOverlayDeltaFilter::default();
                if self.filter != default_filter || self.page_index != 0 {
                    self.filter = default_filter;
                    self.page_index = 0;
                    changed = true;
                }
            }
            ModI18nOverlayDeltaPatchAction::SetSortOrder(order) => {
                if self.sort_order != order || self.page_index != 0 {
                    self.sort_order = order;
                    self.page_index = 0;
                    changed = true;
                }
            }
            ModI18nOverlayDeltaPatchAction::SetPage(page) => {
                let total_pages = self.compute_total_pages();
                let clamped = page.min(total_pages.saturating_sub(1));
                if self.page_index != clamped {
                    self.page_index = clamped;
                    changed = true;
                }
            }
            ModI18nOverlayDeltaPatchAction::SetPageSize(size) => {
                let clamped = size.clamp(1, MOD_I18N_OVERLAY_DELTA_MAX_PAGE_SIZE);
                if self.page_size != clamped || self.page_index != 0 {
                    self.page_size = clamped;
                    self.page_index = 0;
                    changed = true;
                }
            }
            ModI18nOverlayDeltaPatchAction::SelectEntry(entry_id) => {
                if let Some(ref id) = entry_id
                    && !self.entries.contains_key(id)
                {
                    return Err(ModI18nOverlayDeltaPatchError::EntryNotFound(id.clone()));
                }
                if self.selected_entry_id != entry_id {
                    self.selected_entry_id = entry_id;
                    changed = true;
                }
            }
            ModI18nOverlayDeltaPatchAction::AddAnnotation {
                entry_id,
                author,
                body,
            } => {
                let author_trimmed = author.trim();
                let body_trimmed = body.trim();
                if author_trimmed.is_empty() {
                    return Err(ModI18nOverlayDeltaPatchError::EmptyInput("author"));
                }
                if body_trimmed.is_empty() {
                    return Err(ModI18nOverlayDeltaPatchError::EmptyInput("body"));
                }
                let next_rev = self.view_revision.saturating_add(1);
                let Some(record) = self.entries.get_mut(&entry_id) else {
                    return Err(ModI18nOverlayDeltaPatchError::EntryNotFound(entry_id));
                };
                let seq = record.next_annotation_seq;
                record.next_annotation_seq = record.next_annotation_seq.saturating_add(1);
                let annotation_id = format!("ann-{}-{seq:04}", record.input.entry_id);
                record.annotations.push(ModI18nOverlayDeltaAnnotationView {
                    annotation_id: annotation_id.clone(),
                    author: author_trimmed.to_string(),
                    body: body_trimmed.to_string(),
                    revision: next_rev,
                });
                emitted.push(ModI18nOverlayDeltaPatchIntent::AnnotationAdded {
                    entry_id,
                    annotation_id,
                });
                changed = true;
            }
            ModI18nOverlayDeltaPatchAction::RemoveAnnotation {
                entry_id,
                annotation_id,
            } => {
                let Some(record) = self.entries.get_mut(&entry_id) else {
                    return Err(ModI18nOverlayDeltaPatchError::EntryNotFound(entry_id));
                };
                let before = record.annotations.len();
                record
                    .annotations
                    .retain(|ann| ann.annotation_id != annotation_id);
                if record.annotations.len() == before {
                    return Err(ModI18nOverlayDeltaPatchError::AnnotationNotFound {
                        entry_id,
                        annotation_id,
                    });
                }
                emitted.push(ModI18nOverlayDeltaPatchIntent::AnnotationRemoved {
                    entry_id,
                    annotation_id,
                });
                changed = true;
            }
            ModI18nOverlayDeltaPatchAction::BeginDecision {
                entry_id,
                target,
                reason,
            } => {
                let reason_trimmed = reason.trim();
                if reason_trimmed.is_empty() {
                    return Err(ModI18nOverlayDeltaPatchError::EmptyInput("reason"));
                }
                let Some(record) = self.entries.get(&entry_id) else {
                    return Err(ModI18nOverlayDeltaPatchError::EntryNotFound(entry_id));
                };
                validate_decision_eligibility(record, target)?;
                let next_rev = self.view_revision.saturating_add(1);
                let state_digest = self.state_digest_blake3();
                let token = compute_mod_i18n_overlay_delta_decision_token(
                    &state_digest,
                    &entry_id,
                    target,
                    next_rev,
                );
                self.decision_state = ModI18nOverlayDeltaDecisionStateView {
                    phase: ModI18nOverlayDeltaReviewPhase::AwaitingConfirmation,
                    target_entry_id: Some(entry_id),
                    target_decision: Some(target),
                    expected_token: Some(token),
                    initiated_revision: Some(next_rev),
                    reason: Some(reason_trimmed.to_string()),
                };
                changed = true;
            }
            ModI18nOverlayDeltaPatchAction::ConfirmDecision {
                token,
                expected_revision,
            } => {
                if self.decision_state.phase != ModI18nOverlayDeltaReviewPhase::AwaitingConfirmation
                {
                    return Err(ModI18nOverlayDeltaPatchError::NoPendingDecision);
                }
                if expected_revision != self.view_revision
                    || self.decision_state.initiated_revision != Some(self.view_revision)
                {
                    return Err(ModI18nOverlayDeltaPatchError::StaleViewRevision {
                        expected: expected_revision,
                        actual: self.view_revision,
                    });
                }
                if self.decision_state.expected_token.as_deref() != Some(token.as_str()) {
                    return Err(ModI18nOverlayDeltaPatchError::InvalidConfirmationToken);
                }
                let entry_id = self
                    .decision_state
                    .target_entry_id
                    .clone()
                    .ok_or(ModI18nOverlayDeltaPatchError::NoPendingDecision)?;
                let target = self
                    .decision_state
                    .target_decision
                    .ok_or(ModI18nOverlayDeltaPatchError::NoPendingDecision)?;
                let reason = self.decision_state.reason.clone().unwrap_or_default();

                let Some(record) = self.entries.get(&entry_id) else {
                    return Err(ModI18nOverlayDeltaPatchError::EntryNotFound(entry_id));
                };
                validate_decision_eligibility(record, target)?;
                let new_status = target.resulting_status();
                let patch_id = record.input.patch_id.clone();

                if let Some(record_mut) = self.entries.get_mut(&entry_id) {
                    record_mut.review_status = new_status;
                }
                self.decision_state = ModI18nOverlayDeltaDecisionStateView {
                    phase: ModI18nOverlayDeltaReviewPhase::Committed,
                    target_entry_id: Some(entry_id.clone()),
                    target_decision: Some(target),
                    expected_token: None,
                    initiated_revision: Some(self.view_revision),
                    reason: Some(reason.clone()),
                };
                emitted.push(ModI18nOverlayDeltaPatchIntent::DecisionCommitted {
                    patch_id,
                    entry_id,
                    target,
                    new_status,
                    reason,
                    confirmation_token: token,
                });
                changed = true;
            }
            ModI18nOverlayDeltaPatchAction::CancelDecision => {
                if self.decision_state.phase != ModI18nOverlayDeltaReviewPhase::AwaitingConfirmation
                {
                    return Err(ModI18nOverlayDeltaPatchError::NoPendingDecision);
                }
                self.decision_state.phase = ModI18nOverlayDeltaReviewPhase::Cancelled;
                self.decision_state.expected_token = None;
                changed = true;
            }
            ModI18nOverlayDeltaPatchAction::BeginBatchDecision {
                entry_ids,
                target,
                reason,
            } => {
                let reason_trimmed = reason.trim();
                if reason_trimmed.is_empty() {
                    return Err(ModI18nOverlayDeltaPatchError::EmptyInput("reason"));
                }
                let unique_ids: Vec<String> = entry_ids
                    .into_iter()
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect();
                if unique_ids.is_empty() {
                    return Err(ModI18nOverlayDeltaPatchError::EmptyBatchSelection);
                }
                for id in &unique_ids {
                    let Some(record) = self.entries.get(id) else {
                        return Err(ModI18nOverlayDeltaPatchError::EntryNotFound(id.clone()));
                    };
                    validate_decision_eligibility(record, target)?;
                }
                let next_rev = self.view_revision.saturating_add(1);
                let state_digest = self.state_digest_blake3();
                let token = compute_mod_i18n_overlay_delta_batch_token(
                    &state_digest,
                    &unique_ids,
                    target,
                    next_rev,
                );
                self.batch_decision_state = ModI18nOverlayDeltaBatchDecisionStateView {
                    phase: ModI18nOverlayDeltaReviewPhase::AwaitingConfirmation,
                    target_entry_ids: unique_ids,
                    target_decision: Some(target),
                    expected_token: Some(token),
                    initiated_revision: Some(next_rev),
                    reason: Some(reason_trimmed.to_string()),
                };
                changed = true;
            }
            ModI18nOverlayDeltaPatchAction::ConfirmBatchDecision {
                token,
                expected_revision,
            } => {
                if self.batch_decision_state.phase
                    != ModI18nOverlayDeltaReviewPhase::AwaitingConfirmation
                {
                    return Err(ModI18nOverlayDeltaPatchError::NoPendingDecision);
                }
                if expected_revision != self.view_revision
                    || self.batch_decision_state.initiated_revision != Some(self.view_revision)
                {
                    return Err(ModI18nOverlayDeltaPatchError::StaleViewRevision {
                        expected: expected_revision,
                        actual: self.view_revision,
                    });
                }
                if self.batch_decision_state.expected_token.as_deref() != Some(token.as_str()) {
                    return Err(ModI18nOverlayDeltaPatchError::InvalidConfirmationToken);
                }
                let ids = self.batch_decision_state.target_entry_ids.clone();
                let target = self
                    .batch_decision_state
                    .target_decision
                    .ok_or(ModI18nOverlayDeltaPatchError::NoPendingDecision)?;
                let reason = self.batch_decision_state.reason.clone().unwrap_or_default();
                for id in &ids {
                    let Some(record) = self.entries.get(id) else {
                        return Err(ModI18nOverlayDeltaPatchError::EntryNotFound(id.clone()));
                    };
                    validate_decision_eligibility(record, target)?;
                }
                let new_status = target.resulting_status();
                for id in &ids {
                    if let Some(record_mut) = self.entries.get_mut(id) {
                        record_mut.review_status = new_status;
                    }
                }
                self.batch_decision_state = ModI18nOverlayDeltaBatchDecisionStateView {
                    phase: ModI18nOverlayDeltaReviewPhase::Committed,
                    target_entry_ids: ids.clone(),
                    target_decision: Some(target),
                    expected_token: None,
                    initiated_revision: Some(self.view_revision),
                    reason: Some(reason.clone()),
                };
                emitted.push(ModI18nOverlayDeltaPatchIntent::BatchDecisionCommitted {
                    entry_ids: ids,
                    target,
                    new_status,
                    reason,
                    confirmation_token: token,
                });
                changed = true;
            }
            ModI18nOverlayDeltaPatchAction::CancelBatchDecision => {
                if self.batch_decision_state.phase
                    != ModI18nOverlayDeltaReviewPhase::AwaitingConfirmation
                {
                    return Err(ModI18nOverlayDeltaPatchError::NoPendingDecision);
                }
                self.batch_decision_state.phase = ModI18nOverlayDeltaReviewPhase::Cancelled;
                self.batch_decision_state.expected_token = None;
                changed = true;
            }
        }

        if changed {
            self.view_revision = self.view_revision.saturating_add(1);
        }
        self.pending_intents.extend(emitted.iter().cloned());

        Ok(ModI18nOverlayDeltaPatchActionOutcome {
            changed,
            view_revision: self.view_revision,
            emitted_intents: emitted,
        })
    }

    /// 生成只读确定性视图快照。
    pub fn snapshot(&self) -> ModI18nOverlayDeltaPatchView {
        let mut matched: Vec<&EntryRecord> = self
            .entries
            .values()
            .filter(|rec| matches_filter(rec, &self.filter))
            .collect();
        sort_entry_records(&mut matched, self.sort_order);

        let total_filtered = matched.len();
        let total_pages = if total_filtered == 0 {
            1
        } else {
            total_filtered.div_ceil(self.page_size)
        };
        let clamped_page = self.page_index.min(total_pages.saturating_sub(1));
        let start = clamped_page.saturating_mul(self.page_size);
        let end = start.saturating_add(self.page_size).min(total_filtered);

        let items: Vec<ModI18nOverlayDeltaPatchItemView> = matched[start..end]
            .iter()
            .map(|rec| rec.to_item_view())
            .collect();

        let pagination = ModI18nOverlayDeltaPagination {
            page_index: clamped_page,
            page_size: self.page_size,
            total_items: total_filtered,
            total_pages,
            has_prev: clamped_page > 0,
            has_next: clamped_page + 1 < total_pages,
        };

        let summary = self.build_summary(total_filtered);
        let diff_summary = self.build_diff_summary();
        let batches = self.build_batch_summaries();
        let state_digest_blake3 = self.state_digest_blake3();

        let mut view = ModI18nOverlayDeltaPatchView {
            schema_version: MOD_I18N_OVERLAY_DELTA_VIEW_SCHEMA_VERSION,
            view_revision: self.view_revision,
            filter: self.filter.clone(),
            sort_order: self.sort_order,
            pagination,
            selected_entry_id: self.selected_entry_id.clone(),
            summary,
            diff_summary,
            batches,
            items,
            decision_state: self.decision_state.clone(),
            batch_decision_state: self.batch_decision_state.clone(),
            state_digest_blake3,
            view_digest_blake3: String::new(),
        };
        view.view_digest_blake3 = compute_view_digest(&view);
        view
    }

    fn compute_total_pages(&self) -> usize {
        let count = self
            .entries
            .values()
            .filter(|rec| matches_filter(rec, &self.filter))
            .count();
        if count == 0 {
            1
        } else {
            count.div_ceil(self.page_size)
        }
    }

    fn build_summary(&self, filtered_entries: usize) -> ModI18nOverlayDeltaPatchSummary {
        let mut pending_count = 0usize;
        let mut approved_count = 0usize;
        let mut rejected_count = 0usize;
        let mut deferred_count = 0usize;
        let mut rolled_back_count = 0usize;
        let mut ready_verdict_count = 0usize;
        let mut needs_review_verdict_count = 0usize;
        let mut blocked_verdict_count = 0usize;
        let mut rollback_eligible_count = 0usize;
        let mut annotated_entry_count = 0usize;

        for rec in self.entries.values() {
            match rec.review_status {
                ModI18nOverlayDeltaReviewStatus::Pending => pending_count += 1,
                ModI18nOverlayDeltaReviewStatus::Approved => approved_count += 1,
                ModI18nOverlayDeltaReviewStatus::Rejected => rejected_count += 1,
                ModI18nOverlayDeltaReviewStatus::Deferred => deferred_count += 1,
                ModI18nOverlayDeltaReviewStatus::RolledBack => rolled_back_count += 1,
            }
            match rec.verdict() {
                ModI18nOverlayDeltaReviewVerdict::Ready => ready_verdict_count += 1,
                ModI18nOverlayDeltaReviewVerdict::NeedsReview => needs_review_verdict_count += 1,
                ModI18nOverlayDeltaReviewVerdict::Blocked => blocked_verdict_count += 1,
            }
            if rec.rollback_preview.eligible {
                rollback_eligible_count += 1;
            }
            if !rec.annotations.is_empty() {
                annotated_entry_count += 1;
            }
        }

        ModI18nOverlayDeltaPatchSummary {
            total_batches: self.batches.len(),
            total_entries: self.entries.len(),
            filtered_entries,
            pending_count,
            approved_count,
            rejected_count,
            deferred_count,
            rolled_back_count,
            ready_verdict_count,
            needs_review_verdict_count,
            blocked_verdict_count,
            rollback_eligible_count,
            annotated_entry_count,
        }
    }

    fn build_diff_summary(&self) -> ModI18nOverlayDeltaDiffSummaryView {
        let mut layer_delta_count = 0usize;
        let mut entry_delta_count = 0usize;
        let mut policy_delta_count = 0usize;
        let mut contract_delta_count = 0usize;
        let mut add_count = 0usize;
        let mut modify_count = 0usize;
        let mut remove_count = 0usize;
        let mut broken_placeholder_count = 0usize;
        let mut unapproved_locked_count = 0usize;

        for rec in self.entries.values() {
            match rec.input.delta_kind {
                ModI18nOverlayDeltaKind::Layer => layer_delta_count += 1,
                ModI18nOverlayDeltaKind::Entry => entry_delta_count += 1,
                ModI18nOverlayDeltaKind::Policy => policy_delta_count += 1,
                ModI18nOverlayDeltaKind::PlaceholderContract => contract_delta_count += 1,
            }
            match rec.input.op_kind {
                ModI18nOverlayDeltaOpKind::Add => add_count += 1,
                ModI18nOverlayDeltaOpKind::Modify => modify_count += 1,
                ModI18nOverlayDeltaOpKind::Remove => remove_count += 1,
            }
            if rec.placeholder_contract_status == ModI18nOverlayPlaceholderContractStatus::Broken {
                broken_placeholder_count += 1;
            }
            if rec.has_unapproved_locked_risk() {
                unapproved_locked_count += 1;
            }
        }

        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(MOD_I18N_OVERLAY_DELTA_DIFF_DIGEST_DOMAIN);
        for val in [
            layer_delta_count,
            entry_delta_count,
            policy_delta_count,
            contract_delta_count,
            add_count,
            modify_count,
            remove_count,
            broken_placeholder_count,
            unapproved_locked_count,
        ] {
            hasher.write_bytes(&(val as u64).to_le_bytes());
        }
        let diff_digest_blake3 = hash_to_hex(&hasher.finalize());

        ModI18nOverlayDeltaDiffSummaryView {
            layer_delta_count,
            entry_delta_count,
            policy_delta_count,
            contract_delta_count,
            add_count,
            modify_count,
            remove_count,
            broken_placeholder_count,
            unapproved_locked_count,
            diff_digest_blake3,
        }
    }

    fn build_batch_summaries(&self) -> Vec<ModI18nOverlayDeltaBatchSummaryView> {
        let mut out = Vec::with_capacity(self.batches.len());
        for batch in self.batches.values() {
            let mut total_entries = 0usize;
            let mut blocked_entries = 0usize;
            let mut warning_entries = 0usize;
            let mut approved_entries = 0usize;
            let mut rollback_eligible_entries = 0usize;
            for rec in self.entries.values() {
                if rec.input.patch_id != batch.input.patch_id {
                    continue;
                }
                total_entries += 1;
                match rec.verdict() {
                    ModI18nOverlayDeltaReviewVerdict::Blocked => blocked_entries += 1,
                    ModI18nOverlayDeltaReviewVerdict::NeedsReview => warning_entries += 1,
                    ModI18nOverlayDeltaReviewVerdict::Ready => {}
                }
                if rec.review_status == ModI18nOverlayDeltaReviewStatus::Approved {
                    approved_entries += 1;
                }
                if rec.rollback_preview.eligible {
                    rollback_eligible_entries += 1;
                }
            }
            out.push(ModI18nOverlayDeltaBatchSummaryView {
                patch_id: batch.input.patch_id.clone(),
                snapshot_seq: batch.input.snapshot_seq,
                logical_patch_version: batch.input.logical_patch_version,
                base_manifest_id: batch.input.base_manifest_id.clone(),
                target_manifest_id: batch.input.target_manifest_id.clone(),
                base_default_locale: batch.input.base_default_locale.clone(),
                target_default_locale: batch.input.target_default_locale.clone(),
                base_manifest_blake3_hex: batch.input.base_manifest_blake3_hex.clone(),
                target_manifest_blake3_hex: batch.input.target_manifest_blake3_hex.clone(),
                payload_blake3_hex: batch.input.payload_blake3_hex.clone(),
                content_blake3_hex: batch.input.content_blake3_hex.clone(),
                base_digest_drifted: batch.base_digest_drifted,
                rollback_plan_available: batch.input.rollback_plan_available,
                rollback_digest_blake3: batch.input.rollback_digest_blake3.clone(),
                applied_to_active: batch.input.applied_to_active,
                total_entries,
                blocked_entries,
                warning_entries,
                approved_entries,
                rollback_eligible_entries,
                tags: batch.input.tags.clone(),
                batch_digest_blake3: batch.batch_digest_blake3.clone(),
            });
        }
        out.sort_by(|a, b| {
            b.snapshot_seq
                .cmp(&a.snapshot_seq)
                .then_with(|| a.patch_id.cmp(&b.patch_id))
        });
        out
    }
}

fn idle_decision_state() -> ModI18nOverlayDeltaDecisionStateView {
    ModI18nOverlayDeltaDecisionStateView {
        phase: ModI18nOverlayDeltaReviewPhase::Idle,
        target_entry_id: None,
        target_decision: None,
        expected_token: None,
        initiated_revision: None,
        reason: None,
    }
}

fn idle_batch_decision_state() -> ModI18nOverlayDeltaBatchDecisionStateView {
    ModI18nOverlayDeltaBatchDecisionStateView {
        phase: ModI18nOverlayDeltaReviewPhase::Idle,
        target_entry_ids: Vec::new(),
        target_decision: None,
        expected_token: None,
        initiated_revision: None,
        reason: None,
    }
}

fn validate_decision_eligibility(
    record: &EntryRecord,
    target: ModI18nOverlayDeltaDecisionTarget,
) -> Result<(), ModI18nOverlayDeltaPatchError> {
    match target {
        ModI18nOverlayDeltaDecisionTarget::Approve => {
            let blocking = record.blocking_codes();
            if !blocking.is_empty() {
                return Err(ModI18nOverlayDeltaPatchError::BlockedByRiskFlags {
                    entry_id: record.input.entry_id.clone(),
                    blocking_codes: blocking,
                });
            }
        }
        ModI18nOverlayDeltaDecisionTarget::Rollback => {
            if !record.rollback_preview.eligible {
                return Err(ModI18nOverlayDeltaPatchError::RollbackNotSupported(
                    record.input.entry_id.clone(),
                ));
            }
        }
        ModI18nOverlayDeltaDecisionTarget::Reject
        | ModI18nOverlayDeltaDecisionTarget::Defer
        | ModI18nOverlayDeltaDecisionTarget::ResetPending => {}
    }
    Ok(())
}

fn normalize_filter(mut filter: ModI18nOverlayDeltaFilter) -> ModI18nOverlayDeltaFilter {
    filter.patch_id = filter
        .patch_id
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    filter.mod_id = filter
        .mod_id
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    filter.locale = filter
        .locale
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    filter.search_query = filter
        .search_query
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    filter
}

fn build_anchor_key(entry: &ModI18nOverlayDeltaEntryInput) -> String {
    match entry.delta_kind {
        ModI18nOverlayDeltaKind::Layer => {
            format!("layer:{}", entry.mod_id.as_deref().unwrap_or("<missing>"))
        }
        ModI18nOverlayDeltaKind::Entry => format!(
            "entry:{}:{}:{}",
            entry.mod_id.as_deref().unwrap_or("<missing>"),
            entry.locale.as_deref().unwrap_or("<missing>"),
            entry.message_key.as_deref().unwrap_or("<missing>")
        ),
        ModI18nOverlayDeltaKind::Policy => format!(
            "policy:{}:{}",
            entry
                .policy_target_kind
                .map_or("<missing>", ModI18nOverlayPolicyTargetKind::as_str),
            entry.message_key.as_deref().unwrap_or("<missing>")
        ),
        ModI18nOverlayDeltaKind::PlaceholderContract => format!(
            "contract:{}",
            entry.message_key.as_deref().unwrap_or("<missing>")
        ),
    }
}

fn evaluate_lock_approval(
    entry: &ModI18nOverlayDeltaEntryInput,
    batch_opt: Option<&BatchRecord>,
) -> bool {
    if entry.override_approved {
        return true;
    }
    let Some(batch) = batch_opt else {
        return false;
    };
    let batch_in = &batch.input;
    match entry.effective_lock_policy {
        ModI18nOverlayLockPolicy::Unlocked => true,
        ModI18nOverlayLockPolicy::Immutable => batch_in.allow_immutable_override,
        ModI18nOverlayLockPolicy::Protected => {
            if batch_in.allow_protected_override {
                return true;
            }
            if let Some(ref mod_id) = entry.mod_id
                && batch_in.approved_mods.contains(mod_id)
            {
                return true;
            }
            if let Some(ref key) = entry.message_key {
                if batch_in.approved_protected_keys.contains(key) {
                    return true;
                }
                if batch_in
                    .approved_protected_namespaces
                    .iter()
                    .any(|ns| namespace_matches(ns, key))
                {
                    return true;
                }
            }
            false
        }
    }
}

fn build_entry_record(
    entry: ModI18nOverlayDeltaEntryInput,
    batch_opt: Option<&BatchRecord>,
    patch_snapshot_seq: u64,
    anchor_key: String,
    is_duplicate_anchor: bool,
    has_priority_collision: bool,
) -> EntryRecord {
    let mut risks = Vec::new();

    match batch_opt {
        None => {
            risks.push(ModI18nOverlayDeltaRiskFlagView {
                kind: ModI18nOverlayDeltaRiskKind::OrphanPatchReference,
                severity: ModI18nOverlayDeltaRiskSeverity::Blocking,
                code: "ORPHAN_PATCH_REFERENCE".to_string(),
                message: format!("referenced patch `{}` not found", entry.patch_id),
            });
        }
        Some(batch) => {
            if batch.base_digest_drifted {
                risks.push(ModI18nOverlayDeltaRiskFlagView {
                    kind: ModI18nOverlayDeltaRiskKind::BaseManifestDigestDrift,
                    severity: ModI18nOverlayDeltaRiskSeverity::Blocking,
                    code: "BASE_MANIFEST_DIGEST_DRIFT".to_string(),
                    message: format!(
                        "base manifest digest `{}` mismatches expected",
                        batch.input.base_manifest_blake3_hex
                    ),
                });
            }
            if batch.input.base_default_locale != batch.input.target_default_locale {
                risks.push(ModI18nOverlayDeltaRiskFlagView {
                    kind: ModI18nOverlayDeltaRiskKind::ManifestDefaultLocaleChanged,
                    severity: ModI18nOverlayDeltaRiskSeverity::Info,
                    code: "DEFAULT_LOCALE_CHANGED".to_string(),
                    message: format!(
                        "default locale changed from `{}` to `{}`",
                        batch.input.base_default_locale, batch.input.target_default_locale
                    ),
                });
            }
        }
    }

    if is_duplicate_anchor {
        risks.push(ModI18nOverlayDeltaRiskFlagView {
            kind: ModI18nOverlayDeltaRiskKind::DuplicateDeltaAnchor,
            severity: ModI18nOverlayDeltaRiskSeverity::Blocking,
            code: "DUPLICATE_DELTA_ANCHOR".to_string(),
            message: format!("duplicate delta anchor `{anchor_key}` within patch"),
        });
    }

    if !entry.precondition_matched {
        risks.push(ModI18nOverlayDeltaRiskFlagView {
            kind: ModI18nOverlayDeltaRiskKind::PreconditionMismatch,
            severity: ModI18nOverlayDeltaRiskSeverity::Blocking,
            code: "PRECONDITION_MISMATCH".to_string(),
            message: "delta base state precondition does not match active manifest".to_string(),
        });
    }

    // 校验标识符
    if matches!(
        entry.delta_kind,
        ModI18nOverlayDeltaKind::Layer | ModI18nOverlayDeltaKind::Entry
    ) {
        let mod_ok = entry.mod_id.as_deref().is_some_and(is_valid_mod_id);
        if !mod_ok {
            risks.push(ModI18nOverlayDeltaRiskFlagView {
                kind: ModI18nOverlayDeltaRiskKind::InvalidModId,
                severity: ModI18nOverlayDeltaRiskSeverity::Blocking,
                code: "INVALID_MOD_ID".to_string(),
                message: format!(
                    "invalid mod_id `{}`",
                    entry.mod_id.as_deref().unwrap_or("<missing>")
                ),
            });
        }
    }

    if entry.delta_kind == ModI18nOverlayDeltaKind::Entry {
        let locale_ok = entry.locale.as_deref().is_some_and(is_valid_locale_tag);
        if !locale_ok {
            risks.push(ModI18nOverlayDeltaRiskFlagView {
                kind: ModI18nOverlayDeltaRiskKind::InvalidLocaleTag,
                severity: ModI18nOverlayDeltaRiskSeverity::Blocking,
                code: "INVALID_LOCALE_TAG".to_string(),
                message: format!(
                    "invalid BCP-47 locale tag `{}`",
                    entry.locale.as_deref().unwrap_or("<missing>")
                ),
            });
        }
    }

    if matches!(
        entry.delta_kind,
        ModI18nOverlayDeltaKind::Entry
            | ModI18nOverlayDeltaKind::Policy
            | ModI18nOverlayDeltaKind::PlaceholderContract
    ) {
        let key_ok = entry
            .message_key
            .as_deref()
            .is_some_and(is_valid_message_key_or_namespace);
        if !key_ok {
            risks.push(ModI18nOverlayDeltaRiskFlagView {
                kind: ModI18nOverlayDeltaRiskKind::InvalidMessageKey,
                severity: ModI18nOverlayDeltaRiskSeverity::Blocking,
                code: "INVALID_MESSAGE_KEY".to_string(),
                message: format!(
                    "invalid message key or namespace `{}`",
                    entry.message_key.as_deref().unwrap_or("<missing>")
                ),
            });
        }
    }

    if has_priority_collision {
        risks.push(ModI18nOverlayDeltaRiskFlagView {
            kind: ModI18nOverlayDeltaRiskKind::ModPriorityCollision,
            severity: ModI18nOverlayDeltaRiskSeverity::Warning,
            code: "MOD_PRIORITY_COLLISION".to_string(),
            message: format!(
                "multiple mod layers share target priority {}",
                entry.target_priority.unwrap_or(0)
            ),
        });
    }

    // 锁定策略与审批门禁诊断
    let lock_approval_satisfied = evaluate_lock_approval(&entry, batch_opt);
    match entry.delta_kind {
        ModI18nOverlayDeltaKind::Entry => {
            if entry.effective_lock_policy != ModI18nOverlayLockPolicy::Unlocked
                && !lock_approval_satisfied
            {
                risks.push(ModI18nOverlayDeltaRiskFlagView {
                    kind: ModI18nOverlayDeltaRiskKind::LockedOverlayMutationUnapproved,
                    severity: ModI18nOverlayDeltaRiskSeverity::Blocking,
                    code: "LOCKED_OVERLAY_MUTATION_UNAPPROVED".to_string(),
                    message: format!(
                        "{} overlay mutation requires explicit approval",
                        entry.effective_lock_policy.as_str()
                    ),
                });
            }
        }
        ModI18nOverlayDeltaKind::Policy => {
            let base_p = entry
                .base_lock_policy
                .unwrap_or(ModI18nOverlayLockPolicy::Unlocked);
            let target_p = match entry.op_kind {
                ModI18nOverlayDeltaOpKind::Remove => ModI18nOverlayLockPolicy::Unlocked,
                _ => entry
                    .target_lock_policy
                    .unwrap_or(ModI18nOverlayLockPolicy::Unlocked),
            };
            if target_p < base_p && !lock_approval_satisfied {
                risks.push(ModI18nOverlayDeltaRiskFlagView {
                    kind: ModI18nOverlayDeltaRiskKind::PolicyDowngradeUnapproved,
                    severity: ModI18nOverlayDeltaRiskSeverity::Blocking,
                    code: "POLICY_DOWNGRADE_UNAPPROVED".to_string(),
                    message: format!(
                        "lock policy downgrade from `{}` to `{}` requires approval",
                        base_p.as_str(),
                        target_p.as_str()
                    ),
                });
            }
        }
        ModI18nOverlayDeltaKind::Layer | ModI18nOverlayDeltaKind::PlaceholderContract => {}
    }

    // 文本与占位符契约诊断
    let (placeholder_contract_status, placeholder_diffs) =
        evaluate_placeholders_and_text(&entry, &mut risks);

    // 差异行与回滚预览
    let diff_lines = build_forward_diff_lines(&entry);
    let batch_rollback_available = batch_opt.is_some_and(|b| b.input.rollback_plan_available);
    let rollback_eligible = entry.rollback_supported && batch_rollback_available;
    if !rollback_eligible {
        risks.push(ModI18nOverlayDeltaRiskFlagView {
            kind: ModI18nOverlayDeltaRiskKind::RollbackUnavailable,
            severity: ModI18nOverlayDeltaRiskSeverity::Warning,
            code: "ROLLBACK_UNAVAILABLE".to_string(),
            message: if !batch_rollback_available {
                "batch has no rollback plan".to_string()
            } else {
                "entry does not support rollback".to_string()
            },
        });
    }
    let rollback_preview = build_rollback_preview(&entry, &diff_lines, rollback_eligible);

    // 合并外部风险输入并排序去重
    for extra in &entry.extra_risks {
        risks.push(ModI18nOverlayDeltaRiskFlagView {
            kind: extra.kind,
            severity: extra.severity,
            code: extra.code.clone(),
            message: extra.message.clone(),
        });
    }
    risks.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.kind.cmp(&b.kind))
            .then_with(|| a.code.cmp(&b.code))
            .then_with(|| a.message.cmp(&b.message))
    });
    risks.dedup();

    // 规范化初始批注
    let mut annotations = Vec::with_capacity(entry.initial_annotations.len());
    let mut next_annotation_seq = 1u64;
    for ann in &entry.initial_annotations {
        let author = ann.author.trim();
        let body = ann.body.trim();
        if author.is_empty() || body.is_empty() {
            continue;
        }
        annotations.push(ModI18nOverlayDeltaAnnotationView {
            annotation_id: format!("ann-{}-{next_annotation_seq:04}", entry.entry_id),
            author: author.to_string(),
            body: body.to_string(),
            revision: ann.revision,
        });
        next_annotation_seq = next_annotation_seq.saturating_add(1);
    }

    let review_status = entry.initial_review_status;

    EntryRecord {
        input: entry,
        patch_snapshot_seq,
        anchor_key,
        lock_approval_satisfied,
        placeholder_contract_status,
        placeholder_diffs,
        diff_lines,
        rollback_preview,
        review_status,
        risk_flags: risks,
        annotations,
        next_annotation_seq,
    }
}

fn evaluate_placeholders_and_text(
    entry: &ModI18nOverlayDeltaEntryInput,
    risks: &mut Vec<ModI18nOverlayDeltaRiskFlagView>,
) -> (
    ModI18nOverlayPlaceholderContractStatus,
    Vec<ModI18nOverlayPlaceholderDiffView>,
) {
    match entry.delta_kind {
        ModI18nOverlayDeltaKind::Entry => {
            let mut status = ModI18nOverlayPlaceholderContractStatus::Valid;
            let mut diffs = Vec::new();

            if entry.op_kind != ModI18nOverlayDeltaOpKind::Remove {
                let target_text = entry.target_text.as_deref().unwrap_or("");
                let trimmed = target_text.trim();
                if trimmed.is_empty() || target_text.len() > MOD_I18N_OVERLAY_DELTA_MAX_TEXT_LEN {
                    risks.push(ModI18nOverlayDeltaRiskFlagView {
                        kind: ModI18nOverlayDeltaRiskKind::EmptyOrOversizedOverlayText,
                        severity: ModI18nOverlayDeltaRiskSeverity::Blocking,
                        code: "EMPTY_OR_OVERSIZED_TEXT".to_string(),
                        message: format!(
                            "overlay text must be non-empty and <= {} bytes",
                            MOD_I18N_OVERLAY_DELTA_MAX_TEXT_LEN
                        ),
                    });
                }
                if contains_illegal_bidi_or_control(target_text) {
                    risks.push(ModI18nOverlayDeltaRiskFlagView {
                        kind: ModI18nOverlayDeltaRiskKind::IllegalBidiControlChar,
                        severity: ModI18nOverlayDeltaRiskSeverity::Warning,
                        code: "ILLEGAL_BIDI_CONTROL".to_string(),
                        message: "overlay text contains disallowed BiDi or control character"
                            .to_string(),
                    });
                }

                let base_phs = entry
                    .base_text
                    .as_deref()
                    .and_then(|t| extract_mod_i18n_overlay_placeholders(t).ok())
                    .unwrap_or_default();

                match extract_mod_i18n_overlay_placeholders(target_text) {
                    Err(err_msg) => {
                        status = ModI18nOverlayPlaceholderContractStatus::Broken;
                        risks.push(ModI18nOverlayDeltaRiskFlagView {
                            kind: ModI18nOverlayDeltaRiskKind::PlaceholderSyntaxMalformed,
                            severity: ModI18nOverlayDeltaRiskSeverity::Blocking,
                            code: "PLACEHOLDER_SYNTAX_MALFORMED".to_string(),
                            message: err_msg,
                        });
                    }
                    Ok(target_phs) => {
                        if let Some(ref contract) = entry.expected_contract_placeholders {
                            let all_names: BTreeSet<&str> = contract
                                .iter()
                                .chain(base_phs.iter())
                                .chain(target_phs.iter())
                                .map(String::as_str)
                                .collect();
                            for name in all_names {
                                let in_contract = contract.contains(name);
                                let in_base = base_phs.contains(name);
                                let in_target = target_phs.contains(name);
                                let diff_status = match (in_contract, in_target) {
                                    (true, true) => ModI18nOverlayPlaceholderDiffStatus::Matched,
                                    (true, false) => {
                                        status = ModI18nOverlayPlaceholderContractStatus::Broken;
                                        risks.push(ModI18nOverlayDeltaRiskFlagView {
                                            kind: ModI18nOverlayDeltaRiskKind::PlaceholderMissing,
                                            severity: ModI18nOverlayDeltaRiskSeverity::Blocking,
                                            code: "PLACEHOLDER_MISSING".to_string(),
                                            message: format!(
                                                "missing required placeholder `{{{name}}}`"
                                            ),
                                        });
                                        ModI18nOverlayPlaceholderDiffStatus::Missing
                                    }
                                    (false, true) => {
                                        status = ModI18nOverlayPlaceholderContractStatus::Broken;
                                        risks.push(ModI18nOverlayDeltaRiskFlagView {
                                            kind:
                                                ModI18nOverlayDeltaRiskKind::PlaceholderUnexpected,
                                            severity: ModI18nOverlayDeltaRiskSeverity::Blocking,
                                            code: "PLACEHOLDER_UNEXPECTED".to_string(),
                                            message: format!(
                                                "unexpected placeholder `{{{name}}}` not in contract"
                                            ),
                                        });
                                        ModI18nOverlayPlaceholderDiffStatus::Unexpected
                                    }
                                    (false, false) => {
                                        ModI18nOverlayPlaceholderDiffStatus::RemovedFromContract
                                    }
                                };
                                diffs.push(ModI18nOverlayPlaceholderDiffView {
                                    name: name.to_string(),
                                    in_contract,
                                    in_base,
                                    in_target,
                                    status: diff_status,
                                });
                            }
                        } else {
                            let all_names: BTreeSet<&str> = base_phs
                                .iter()
                                .chain(target_phs.iter())
                                .map(String::as_str)
                                .collect();
                            for name in all_names {
                                let in_base = base_phs.contains(name);
                                let in_target = target_phs.contains(name);
                                diffs.push(ModI18nOverlayPlaceholderDiffView {
                                    name: name.to_string(),
                                    in_contract: false,
                                    in_base,
                                    in_target,
                                    status: if in_base && in_target {
                                        ModI18nOverlayPlaceholderDiffStatus::Matched
                                    } else if in_target {
                                        ModI18nOverlayPlaceholderDiffStatus::AddedToContract
                                    } else {
                                        ModI18nOverlayPlaceholderDiffStatus::RemovedFromContract
                                    },
                                });
                            }
                        }
                    }
                }
            }
            (status, diffs)
        }
        ModI18nOverlayDeltaKind::PlaceholderContract => {
            let mut status = ModI18nOverlayPlaceholderContractStatus::Valid;
            let mut diffs = Vec::new();
            let all_names: BTreeSet<&str> = entry
                .base_contract_placeholders
                .iter()
                .chain(entry.target_contract_placeholders.iter())
                .map(String::as_str)
                .collect();
            for name in all_names {
                if !is_valid_placeholder_name(name) {
                    status = ModI18nOverlayPlaceholderContractStatus::Broken;
                    risks.push(ModI18nOverlayDeltaRiskFlagView {
                        kind: ModI18nOverlayDeltaRiskKind::PlaceholderSyntaxMalformed,
                        severity: ModI18nOverlayDeltaRiskSeverity::Blocking,
                        code: "PLACEHOLDER_SYNTAX_MALFORMED".to_string(),
                        message: format!("invalid contract placeholder name `{name}`"),
                    });
                }
                let in_base = entry.base_contract_placeholders.contains(name);
                let in_target = entry.target_contract_placeholders.contains(name);
                let diff_status = match (in_base, in_target) {
                    (true, true) => ModI18nOverlayPlaceholderDiffStatus::Matched,
                    (false, true) => {
                        if status == ModI18nOverlayPlaceholderContractStatus::Valid {
                            status = ModI18nOverlayPlaceholderContractStatus::Warning;
                        }
                        ModI18nOverlayPlaceholderDiffStatus::AddedToContract
                    }
                    (true, false) => {
                        if status == ModI18nOverlayPlaceholderContractStatus::Valid {
                            status = ModI18nOverlayPlaceholderContractStatus::Warning;
                        }
                        ModI18nOverlayPlaceholderDiffStatus::RemovedFromContract
                    }
                    (false, false) => ModI18nOverlayPlaceholderDiffStatus::Matched,
                };
                diffs.push(ModI18nOverlayPlaceholderDiffView {
                    name: name.to_string(),
                    in_contract: in_target,
                    in_base,
                    in_target,
                    status: diff_status,
                });
            }
            (status, diffs)
        }
        ModI18nOverlayDeltaKind::Layer | ModI18nOverlayDeltaKind::Policy => {
            (ModI18nOverlayPlaceholderContractStatus::Valid, Vec::new())
        }
    }
}

fn build_forward_diff_lines(
    entry: &ModI18nOverlayDeltaEntryInput,
) -> Vec<ModI18nOverlayDiffLineView> {
    let mut lines = Vec::new();
    match entry.delta_kind {
        ModI18nOverlayDeltaKind::Layer => {
            push_opt_diff(
                &mut lines,
                "priority",
                entry.base_priority.map(|v| v.to_string()),
                entry.target_priority.map(|v| v.to_string()),
            );
            push_opt_diff(
                &mut lines,
                "notes",
                entry.base_notes.clone(),
                entry.target_notes.clone(),
            );
        }
        ModI18nOverlayDeltaKind::Entry => {
            push_opt_diff(
                &mut lines,
                "text",
                entry.base_text.clone(),
                entry.target_text.clone(),
            );
        }
        ModI18nOverlayDeltaKind::Policy => {
            push_opt_diff(
                &mut lines,
                "lock_policy",
                entry.base_lock_policy.map(|p| p.as_str().to_string()),
                entry.target_lock_policy.map(|p| p.as_str().to_string()),
            );
        }
        ModI18nOverlayDeltaKind::PlaceholderContract => {
            let before = if entry.base_contract_placeholders.is_empty()
                && entry.op_kind == ModI18nOverlayDeltaOpKind::Add
            {
                None
            } else {
                Some(join_set(&entry.base_contract_placeholders))
            };
            let after = if entry.target_contract_placeholders.is_empty()
                && entry.op_kind == ModI18nOverlayDeltaOpKind::Remove
            {
                None
            } else {
                Some(join_set(&entry.target_contract_placeholders))
            };
            push_opt_diff(&mut lines, "placeholders", before, after);
        }
    }
    lines
}

fn push_opt_diff(
    lines: &mut Vec<ModI18nOverlayDiffLineView>,
    field: &str,
    before: Option<String>,
    after: Option<String>,
) {
    let kind = match (&before, &after) {
        (None, None) => return,
        (None, Some(_)) => ModI18nOverlayDiffLineKind::Added,
        (Some(_), None) => ModI18nOverlayDiffLineKind::Removed,
        (Some(a), Some(b)) if a == b => ModI18nOverlayDiffLineKind::Context,
        (Some(_), Some(_)) => ModI18nOverlayDiffLineKind::Changed,
    };
    lines.push(ModI18nOverlayDiffLineView {
        field: field.to_string(),
        kind,
        before,
        after,
    });
}

fn build_rollback_preview(
    entry: &ModI18nOverlayDeltaEntryInput,
    forward_lines: &[ModI18nOverlayDiffLineView],
    eligible: bool,
) -> ModI18nOverlayRollbackPreviewView {
    if !eligible {
        return ModI18nOverlayRollbackPreviewView {
            eligible: false,
            summary: "rollback unavailable".to_string(),
            preview_lines: Vec::new(),
        };
    }
    let inverse_op = match entry.op_kind {
        ModI18nOverlayDeltaOpKind::Add => "remove added delta",
        ModI18nOverlayDeltaOpKind::Modify => "restore previous value",
        ModI18nOverlayDeltaOpKind::Remove => "restore removed delta",
    };
    let preview_lines = forward_lines
        .iter()
        .map(|line| {
            let kind = match line.kind {
                ModI18nOverlayDiffLineKind::Added => ModI18nOverlayDiffLineKind::Removed,
                ModI18nOverlayDiffLineKind::Removed => ModI18nOverlayDiffLineKind::Added,
                ModI18nOverlayDiffLineKind::Changed => ModI18nOverlayDiffLineKind::Changed,
                ModI18nOverlayDiffLineKind::Context => ModI18nOverlayDiffLineKind::Context,
            };
            ModI18nOverlayDiffLineView {
                field: line.field.clone(),
                kind,
                before: line.after.clone(),
                after: line.before.clone(),
            }
        })
        .collect();
    ModI18nOverlayRollbackPreviewView {
        eligible: true,
        summary: format!(
            "{inverse_op} ({}:{})",
            entry.delta_kind.as_str(),
            entry.op_kind.as_str()
        ),
        preview_lines,
    }
}

fn join_set(set: &BTreeSet<String>) -> String {
    let mut out = String::new();
    for (idx, item) in set.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        out.push_str(item);
    }
    out
}

fn matches_filter(rec: &EntryRecord, filter: &ModI18nOverlayDeltaFilter) -> bool {
    if let Some(ref patch_id) = filter.patch_id
        && &rec.input.patch_id != patch_id
    {
        return false;
    }
    if let Some(kind) = filter.delta_kind
        && rec.input.delta_kind != kind
    {
        return false;
    }
    if let Some(op) = filter.op_kind
        && rec.input.op_kind != op
    {
        return false;
    }
    if let Some(ref mod_id) = filter.mod_id
        && rec.input.mod_id.as_deref() != Some(mod_id.as_str())
    {
        return false;
    }
    if let Some(ref locale) = filter.locale
        && rec.input.locale.as_deref() != Some(locale.as_str())
    {
        return false;
    }
    if let Some(policy) = filter.lock_policy
        && rec.input.effective_lock_policy != policy
    {
        return false;
    }
    if let Some(status) = filter.review_status
        && rec.review_status != status
    {
        return false;
    }
    if let Some(verdict) = filter.verdict
        && rec.verdict() != verdict
    {
        return false;
    }
    if let Some(min_sev) = filter.min_risk_severity
        && !rec.highest_risk_severity().is_some_and(|s| s >= min_sev)
    {
        return false;
    }
    if filter.only_with_blocking_risks
        && rec.highest_risk_severity() != Some(ModI18nOverlayDeltaRiskSeverity::Blocking)
    {
        return false;
    }
    if filter.only_with_placeholder_issues
        && rec.placeholder_contract_status == ModI18nOverlayPlaceholderContractStatus::Valid
    {
        return false;
    }
    if filter.only_unapproved_locked && !rec.has_unapproved_locked_risk() {
        return false;
    }
    if filter.only_rollback_eligible && !rec.rollback_preview.eligible {
        return false;
    }
    if filter.only_annotated && rec.annotations.is_empty() {
        return false;
    }
    if let Some(ref q) = filter.search_query {
        let needle = q.to_ascii_lowercase();
        let hay_match = |s: &str| s.to_ascii_lowercase().contains(&needle);
        let opt_match = |o: Option<&str>| o.is_some_and(hay_match);
        let matched = hay_match(&rec.input.entry_id)
            || hay_match(&rec.input.patch_id)
            || hay_match(&rec.anchor_key)
            || opt_match(rec.input.mod_id.as_deref())
            || opt_match(rec.input.locale.as_deref())
            || opt_match(rec.input.message_key.as_deref())
            || opt_match(rec.input.base_text.as_deref())
            || opt_match(rec.input.target_text.as_deref())
            || opt_match(rec.input.base_notes.as_deref())
            || opt_match(rec.input.target_notes.as_deref())
            || rec
                .risk_flags
                .iter()
                .any(|r| hay_match(&r.code) || hay_match(&r.message))
            || rec
                .annotations
                .iter()
                .any(|a| hay_match(&a.author) || hay_match(&a.body));
        if !matched {
            return false;
        }
    }
    true
}

fn sort_entry_records(records: &mut [&EntryRecord], order: ModI18nOverlayDeltaSortOrder) {
    records.sort_by(|a, b| match order {
        ModI18nOverlayDeltaSortOrder::RiskThenAnchor => b
            .highest_risk_severity()
            .cmp(&a.highest_risk_severity())
            .then_with(|| a.anchor_key.cmp(&b.anchor_key))
            .then_with(|| a.input.entry_id.cmp(&b.input.entry_id)),
        ModI18nOverlayDeltaSortOrder::AnchorAsc => a
            .anchor_key
            .cmp(&b.anchor_key)
            .then_with(|| a.input.entry_id.cmp(&b.input.entry_id)),
        ModI18nOverlayDeltaSortOrder::PatchSeqDesc => b
            .patch_snapshot_seq
            .cmp(&a.patch_snapshot_seq)
            .then_with(|| a.anchor_key.cmp(&b.anchor_key))
            .then_with(|| a.input.entry_id.cmp(&b.input.entry_id)),
        ModI18nOverlayDeltaSortOrder::ModThenLocaleAsc => a
            .input
            .mod_id
            .cmp(&b.input.mod_id)
            .then_with(|| a.input.locale.cmp(&b.input.locale))
            .then_with(|| a.input.message_key.cmp(&b.input.message_key))
            .then_with(|| a.input.entry_id.cmp(&b.input.entry_id)),
        ModI18nOverlayDeltaSortOrder::ReviewStatusThenRisk => a
            .review_status
            .cmp(&b.review_status)
            .then_with(|| b.highest_risk_severity().cmp(&a.highest_risk_severity()))
            .then_with(|| a.anchor_key.cmp(&b.anchor_key))
            .then_with(|| a.input.entry_id.cmp(&b.input.entry_id)),
        ModI18nOverlayDeltaSortOrder::KindThenOpAsc => a
            .input
            .delta_kind
            .cmp(&b.input.delta_kind)
            .then_with(|| a.input.op_kind.cmp(&b.input.op_kind))
            .then_with(|| a.anchor_key.cmp(&b.anchor_key))
            .then_with(|| a.input.entry_id.cmp(&b.input.entry_id)),
    });
}

fn compute_batch_input_digest(
    batch: &ModI18nOverlayDeltaBatchInput,
    base_digest_drifted: bool,
) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(MOD_I18N_OVERLAY_DELTA_BATCH_DIGEST_DOMAIN);
    hash_str(&mut hasher, &batch.patch_id);
    hasher.write_bytes(&batch.snapshot_seq.to_le_bytes());
    hasher.write_bytes(&batch.logical_patch_version.to_le_bytes());
    hash_str(&mut hasher, &batch.base_manifest_id);
    hash_str(&mut hasher, &batch.target_manifest_id);
    hash_str(&mut hasher, &batch.base_default_locale);
    hash_str(&mut hasher, &batch.target_default_locale);
    hash_str(&mut hasher, &batch.base_manifest_blake3_hex);
    hash_str(&mut hasher, &batch.target_manifest_blake3_hex);
    hash_str(&mut hasher, &batch.payload_blake3_hex);
    hash_str(&mut hasher, &batch.content_blake3_hex);
    hasher.write_bytes(&[
        u8::from(base_digest_drifted),
        u8::from(batch.rollback_plan_available),
        u8::from(batch.applied_to_active),
    ]);
    hash_opt_str(&mut hasher, batch.rollback_digest_blake3.as_deref());
    hasher.write_bytes(&(batch.tags.len() as u64).to_le_bytes());
    for tag in &batch.tags {
        hash_str(&mut hasher, tag);
    }
    hash_to_hex(&hasher.finalize())
}

fn compute_view_digest(view: &ModI18nOverlayDeltaPatchView) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(MOD_I18N_OVERLAY_DELTA_VIEW_DIGEST_DOMAIN);
    hasher.write_bytes(&view.schema_version.to_le_bytes());
    hasher.write_bytes(&view.view_revision.to_le_bytes());
    hash_filter(&mut hasher, &view.filter);
    hash_str(&mut hasher, view.sort_order.as_str());
    hasher.write_bytes(&(view.pagination.page_index as u64).to_le_bytes());
    hasher.write_bytes(&(view.pagination.page_size as u64).to_le_bytes());
    hasher.write_bytes(&(view.pagination.total_items as u64).to_le_bytes());
    hasher.write_bytes(&(view.pagination.total_pages as u64).to_le_bytes());
    hasher.write_bytes(&[
        u8::from(view.pagination.has_prev),
        u8::from(view.pagination.has_next),
    ]);
    hash_opt_str(&mut hasher, view.selected_entry_id.as_deref());
    for val in [
        view.summary.total_batches,
        view.summary.total_entries,
        view.summary.filtered_entries,
        view.summary.pending_count,
        view.summary.approved_count,
        view.summary.rejected_count,
        view.summary.deferred_count,
        view.summary.rolled_back_count,
        view.summary.ready_verdict_count,
        view.summary.needs_review_verdict_count,
        view.summary.blocked_verdict_count,
        view.summary.rollback_eligible_count,
        view.summary.annotated_entry_count,
    ] {
        hasher.write_bytes(&(val as u64).to_le_bytes());
    }
    hash_str(&mut hasher, &view.diff_summary.diff_digest_blake3);
    hasher.write_bytes(&(view.batches.len() as u64).to_le_bytes());
    for b in &view.batches {
        hash_str(&mut hasher, &b.batch_digest_blake3);
        for val in [
            b.total_entries,
            b.blocked_entries,
            b.warning_entries,
            b.approved_entries,
            b.rollback_eligible_entries,
        ] {
            hasher.write_bytes(&(val as u64).to_le_bytes());
        }
    }
    hasher.write_bytes(&(view.items.len() as u64).to_le_bytes());
    for item in &view.items {
        hash_str(&mut hasher, &item.item_digest_blake3);
    }
    hash_str(&mut hasher, view.decision_state.phase.as_str());
    hash_opt_str(&mut hasher, view.decision_state.target_entry_id.as_deref());
    hash_opt_str(
        &mut hasher,
        view.decision_state
            .target_decision
            .map(ModI18nOverlayDeltaDecisionTarget::as_str),
    );
    hash_opt_str(&mut hasher, view.decision_state.expected_token.as_deref());
    hash_opt_u64(&mut hasher, view.decision_state.initiated_revision);
    hash_opt_str(&mut hasher, view.decision_state.reason.as_deref());

    hash_str(&mut hasher, view.batch_decision_state.phase.as_str());
    hasher.write_bytes(&(view.batch_decision_state.target_entry_ids.len() as u64).to_le_bytes());
    for id in &view.batch_decision_state.target_entry_ids {
        hash_str(&mut hasher, id);
    }
    hash_opt_str(
        &mut hasher,
        view.batch_decision_state
            .target_decision
            .map(ModI18nOverlayDeltaDecisionTarget::as_str),
    );
    hash_opt_str(
        &mut hasher,
        view.batch_decision_state.expected_token.as_deref(),
    );
    hash_opt_u64(&mut hasher, view.batch_decision_state.initiated_revision);
    hash_opt_str(&mut hasher, view.batch_decision_state.reason.as_deref());

    hash_str(&mut hasher, &view.state_digest_blake3);
    hash_to_hex(&hasher.finalize())
}

fn hash_str(hasher: &mut Blake3Hasher, value: &str) {
    hasher.write_bytes(&(value.len() as u64).to_le_bytes());
    hasher.write_bytes(value.as_bytes());
}

fn hash_opt_str(hasher: &mut Blake3Hasher, value: Option<&str>) {
    match value {
        None => hasher.write_bytes(&[0]),
        Some(s) => {
            hasher.write_bytes(&[1]);
            hash_str(hasher, s);
        }
    }
}

fn hash_opt_u64(hasher: &mut Blake3Hasher, value: Option<u64>) {
    match value {
        None => hasher.write_bytes(&[0]),
        Some(v) => {
            hasher.write_bytes(&[1]);
            hasher.write_bytes(&v.to_le_bytes());
        }
    }
}

fn hash_diff_line(hasher: &mut Blake3Hasher, line: &ModI18nOverlayDiffLineView) {
    hash_str(hasher, &line.field);
    hash_str(hasher, line.kind.as_str());
    hash_opt_str(hasher, line.before.as_deref());
    hash_opt_str(hasher, line.after.as_deref());
}

fn hash_filter(hasher: &mut Blake3Hasher, filter: &ModI18nOverlayDeltaFilter) {
    hash_opt_str(hasher, filter.patch_id.as_deref());
    hash_opt_str(
        hasher,
        filter.delta_kind.map(ModI18nOverlayDeltaKind::as_str),
    );
    hash_opt_str(
        hasher,
        filter.op_kind.map(ModI18nOverlayDeltaOpKind::as_str),
    );
    hash_opt_str(hasher, filter.mod_id.as_deref());
    hash_opt_str(hasher, filter.locale.as_deref());
    hash_opt_str(
        hasher,
        filter.lock_policy.map(ModI18nOverlayLockPolicy::as_str),
    );
    hash_opt_str(
        hasher,
        filter
            .review_status
            .map(ModI18nOverlayDeltaReviewStatus::as_str),
    );
    hash_opt_str(
        hasher,
        filter.verdict.map(ModI18nOverlayDeltaReviewVerdict::as_str),
    );
    hash_opt_str(
        hasher,
        filter
            .min_risk_severity
            .map(ModI18nOverlayDeltaRiskSeverity::as_str),
    );
    hasher.write_bytes(&[
        u8::from(filter.only_with_blocking_risks),
        u8::from(filter.only_with_placeholder_issues),
        u8::from(filter.only_unapproved_locked),
        u8::from(filter.only_rollback_eligible),
        u8::from(filter.only_annotated),
    ]);
    hash_opt_str(hasher, filter.search_query.as_deref());
}

// ============================================================================
// 确定性摘要 / JSON / RON 导出（支持缓冲复用）
// ============================================================================

/// 格式化单行/多行人类可读摘要文本（LF 换行）。
pub fn format_mod_i18n_overlay_delta_patch_summary(view: &ModI18nOverlayDeltaPatchView) -> String {
    let mut out = String::new();
    format_mod_i18n_overlay_delta_patch_summary_into(view, &mut out);
    out
}

/// 复用目标缓冲区写入确定性摘要文本（清空后覆写，纯 LF）。
pub fn format_mod_i18n_overlay_delta_patch_summary_into(
    view: &ModI18nOverlayDeltaPatchView,
    out: &mut String,
) {
    out.clear();
    let _ = writeln!(
        out,
        "ModI18nOverlayDeltaPatchView v{} rev={} batches={} entries={}/{} page={}/{}",
        view.schema_version,
        view.view_revision,
        view.summary.total_batches,
        view.summary.filtered_entries,
        view.summary.total_entries,
        view.pagination.page_index + 1,
        view.pagination.total_pages,
    );
    let _ = writeln!(
        out,
        "Status: pending={} approved={} rejected={} deferred={} rolled_back={}",
        view.summary.pending_count,
        view.summary.approved_count,
        view.summary.rejected_count,
        view.summary.deferred_count,
        view.summary.rolled_back_count,
    );
    let _ = writeln!(
        out,
        "Verdicts: ready={} needs_review={} blocked={} rollback_eligible={}",
        view.summary.ready_verdict_count,
        view.summary.needs_review_verdict_count,
        view.summary.blocked_verdict_count,
        view.summary.rollback_eligible_count,
    );
    let _ = writeln!(
        out,
        "Deltas: layer={} entry={} policy={} contract={} (add={} modify={} remove={}) broken_ph={} unapproved_lock={}",
        view.diff_summary.layer_delta_count,
        view.diff_summary.entry_delta_count,
        view.diff_summary.policy_delta_count,
        view.diff_summary.contract_delta_count,
        view.diff_summary.add_count,
        view.diff_summary.modify_count,
        view.diff_summary.remove_count,
        view.diff_summary.broken_placeholder_count,
        view.diff_summary.unapproved_locked_count,
    );
    let _ = writeln!(
        out,
        "Digests: state={} view={}",
        view.state_digest_blake3, view.view_digest_blake3
    );
}

/// 将视图快照编码为确定性规范 JSON 字符串（纯 LF）。
pub fn format_mod_i18n_overlay_delta_patch_view_json(
    view: &ModI18nOverlayDeltaPatchView,
) -> String {
    let mut out = String::new();
    format_mod_i18n_overlay_delta_patch_view_json_into(view, &mut out);
    out
}

/// 复用目标缓冲区编码规范 JSON（纯 LF）。
pub fn format_mod_i18n_overlay_delta_patch_view_json_into(
    view: &ModI18nOverlayDeltaPatchView,
    out: &mut String,
) {
    out.clear();
    out.push_str("{\n");
    let _ = writeln!(out, "  \"schema_version\": {},", view.schema_version);
    let _ = writeln!(out, "  \"view_revision\": {},", view.view_revision);
    out.push_str("  \"filter\": ");
    write_filter_json(&view.filter, out);
    out.push_str(",\n");
    out.push_str("  \"sort_order\": ");
    write_json_str(view.sort_order.as_str(), out);
    out.push_str(",\n");
    out.push_str("  \"pagination\": ");
    write_pagination_json(&view.pagination, out);
    out.push_str(",\n");
    out.push_str("  \"selected_entry_id\": ");
    write_opt_json_str(view.selected_entry_id.as_deref(), out);
    out.push_str(",\n");
    out.push_str("  \"summary\": ");
    write_summary_json(&view.summary, out);
    out.push_str(",\n");
    out.push_str("  \"diff_summary\": ");
    write_diff_summary_json(&view.diff_summary, out);
    out.push_str(",\n");
    out.push_str("  \"batches\": [");
    for (idx, batch) in view.batches.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push('\n');
        out.push_str("    ");
        write_batch_json(batch, out);
    }
    if !view.batches.is_empty() {
        out.push_str("\n  ");
    }
    out.push_str("],\n");
    out.push_str("  \"items\": [");
    for (idx, item) in view.items.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push('\n');
        out.push_str("    ");
        write_item_json(item, out);
    }
    if !view.items.is_empty() {
        out.push_str("\n  ");
    }
    out.push_str("],\n");
    out.push_str("  \"decision_state\": ");
    write_decision_state_json(&view.decision_state, out);
    out.push_str(",\n");
    out.push_str("  \"batch_decision_state\": ");
    write_batch_decision_state_json(&view.batch_decision_state, out);
    out.push_str(",\n");
    out.push_str("  \"state_digest_blake3\": ");
    write_json_str(&view.state_digest_blake3, out);
    out.push_str(",\n");
    out.push_str("  \"view_digest_blake3\": ");
    write_json_str(&view.view_digest_blake3, out);
    out.push_str("\n}\n");
}

/// 将视图快照编码为确定性规范 RON 字符串（纯 LF）。
pub fn format_mod_i18n_overlay_delta_patch_view_ron(view: &ModI18nOverlayDeltaPatchView) -> String {
    let mut out = String::new();
    format_mod_i18n_overlay_delta_patch_view_ron_into(view, &mut out);
    out
}

/// 复用目标缓冲区编码规范 RON（纯 LF）。
pub fn format_mod_i18n_overlay_delta_patch_view_ron_into(
    view: &ModI18nOverlayDeltaPatchView,
    out: &mut String,
) {
    out.clear();
    out.push_str("(\n");
    let _ = writeln!(out, "    schema_version: {},", view.schema_version);
    let _ = writeln!(out, "    view_revision: {},", view.view_revision);
    out.push_str("    filter: ");
    write_filter_ron(&view.filter, out);
    out.push_str(",\n");
    out.push_str("    sort_order: ");
    write_json_str(view.sort_order.as_str(), out);
    out.push_str(",\n");
    out.push_str("    pagination: ");
    write_pagination_ron(&view.pagination, out);
    out.push_str(",\n");
    out.push_str("    selected_entry_id: ");
    write_opt_ron_str(view.selected_entry_id.as_deref(), out);
    out.push_str(",\n");
    out.push_str("    summary: ");
    write_summary_ron(&view.summary, out);
    out.push_str(",\n");
    out.push_str("    diff_summary: ");
    write_diff_summary_ron(&view.diff_summary, out);
    out.push_str(",\n");
    out.push_str("    batches: [");
    for (idx, batch) in view.batches.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push('\n');
        out.push_str("        ");
        write_batch_ron(batch, out);
    }
    if !view.batches.is_empty() {
        out.push_str("\n    ");
    }
    out.push_str("],\n");
    out.push_str("    items: [");
    for (idx, item) in view.items.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push('\n');
        out.push_str("        ");
        write_item_ron(item, out);
    }
    if !view.items.is_empty() {
        out.push_str("\n    ");
    }
    out.push_str("],\n");
    out.push_str("    decision_state: ");
    write_decision_state_ron(&view.decision_state, out);
    out.push_str(",\n");
    out.push_str("    batch_decision_state: ");
    write_batch_decision_state_ron(&view.batch_decision_state, out);
    out.push_str(",\n");
    out.push_str("    state_digest_blake3: ");
    write_json_str(&view.state_digest_blake3, out);
    out.push_str(",\n");
    out.push_str("    view_digest_blake3: ");
    write_json_str(&view.view_digest_blake3, out);
    out.push_str(",\n)\n");
}

fn write_json_str(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn write_opt_json_str(v: Option<&str>, out: &mut String) {
    match v {
        None => out.push_str("null"),
        Some(s) => write_json_str(s, out),
    }
}

fn write_opt_ron_str(v: Option<&str>, out: &mut String) {
    match v {
        None => out.push_str("None"),
        Some(s) => {
            out.push_str("Some(");
            write_json_str(s, out);
            out.push(')');
        }
    }
}

fn write_opt_u64_json(v: Option<u64>, out: &mut String) {
    match v {
        None => out.push_str("null"),
        Some(n) => {
            let _ = write!(out, "{n}");
        }
    }
}

fn write_opt_u64_ron(v: Option<u64>, out: &mut String) {
    match v {
        None => out.push_str("None"),
        Some(n) => {
            let _ = write!(out, "Some({n})");
        }
    }
}

fn write_filter_json(f: &ModI18nOverlayDeltaFilter, out: &mut String) {
    out.push('{');
    out.push_str("\"patch_id\":");
    write_opt_json_str(f.patch_id.as_deref(), out);
    out.push_str(",\"delta_kind\":");
    write_opt_json_str(f.delta_kind.map(ModI18nOverlayDeltaKind::as_str), out);
    out.push_str(",\"op_kind\":");
    write_opt_json_str(f.op_kind.map(ModI18nOverlayDeltaOpKind::as_str), out);
    out.push_str(",\"mod_id\":");
    write_opt_json_str(f.mod_id.as_deref(), out);
    out.push_str(",\"locale\":");
    write_opt_json_str(f.locale.as_deref(), out);
    out.push_str(",\"lock_policy\":");
    write_opt_json_str(f.lock_policy.map(ModI18nOverlayLockPolicy::as_str), out);
    out.push_str(",\"review_status\":");
    write_opt_json_str(
        f.review_status.map(ModI18nOverlayDeltaReviewStatus::as_str),
        out,
    );
    out.push_str(",\"verdict\":");
    write_opt_json_str(f.verdict.map(ModI18nOverlayDeltaReviewVerdict::as_str), out);
    out.push_str(",\"min_risk_severity\":");
    write_opt_json_str(
        f.min_risk_severity
            .map(ModI18nOverlayDeltaRiskSeverity::as_str),
        out,
    );
    let _ = write!(
        out,
        ",\"only_with_blocking_risks\":{},\"only_with_placeholder_issues\":{},\"only_unapproved_locked\":{},\"only_rollback_eligible\":{},\"only_annotated\":{}",
        f.only_with_blocking_risks,
        f.only_with_placeholder_issues,
        f.only_unapproved_locked,
        f.only_rollback_eligible,
        f.only_annotated,
    );
    out.push_str(",\"search_query\":");
    write_opt_json_str(f.search_query.as_deref(), out);
    out.push('}');
}

fn write_filter_ron(f: &ModI18nOverlayDeltaFilter, out: &mut String) {
    out.push('(');
    out.push_str("patch_id:");
    write_opt_ron_str(f.patch_id.as_deref(), out);
    out.push_str(",delta_kind:");
    write_opt_ron_str(f.delta_kind.map(ModI18nOverlayDeltaKind::as_str), out);
    out.push_str(",op_kind:");
    write_opt_ron_str(f.op_kind.map(ModI18nOverlayDeltaOpKind::as_str), out);
    out.push_str(",mod_id:");
    write_opt_ron_str(f.mod_id.as_deref(), out);
    out.push_str(",locale:");
    write_opt_ron_str(f.locale.as_deref(), out);
    out.push_str(",lock_policy:");
    write_opt_ron_str(f.lock_policy.map(ModI18nOverlayLockPolicy::as_str), out);
    out.push_str(",review_status:");
    write_opt_ron_str(
        f.review_status.map(ModI18nOverlayDeltaReviewStatus::as_str),
        out,
    );
    out.push_str(",verdict:");
    write_opt_ron_str(f.verdict.map(ModI18nOverlayDeltaReviewVerdict::as_str), out);
    out.push_str(",min_risk_severity:");
    write_opt_ron_str(
        f.min_risk_severity
            .map(ModI18nOverlayDeltaRiskSeverity::as_str),
        out,
    );
    let _ = write!(
        out,
        ",only_with_blocking_risks:{},only_with_placeholder_issues:{},only_unapproved_locked:{},only_rollback_eligible:{},only_annotated:{}",
        f.only_with_blocking_risks,
        f.only_with_placeholder_issues,
        f.only_unapproved_locked,
        f.only_rollback_eligible,
        f.only_annotated,
    );
    out.push_str(",search_query:");
    write_opt_ron_str(f.search_query.as_deref(), out);
    out.push(')');
}

fn write_pagination_json(p: &ModI18nOverlayDeltaPagination, out: &mut String) {
    let _ = write!(
        out,
        "{{\"page_index\":{},\"page_size\":{},\"total_items\":{},\"total_pages\":{},\"has_prev\":{},\"has_next\":{}}}",
        p.page_index, p.page_size, p.total_items, p.total_pages, p.has_prev, p.has_next,
    );
}

fn write_pagination_ron(p: &ModI18nOverlayDeltaPagination, out: &mut String) {
    let _ = write!(
        out,
        "(page_index:{},page_size:{},total_items:{},total_pages:{},has_prev:{},has_next:{})",
        p.page_index, p.page_size, p.total_items, p.total_pages, p.has_prev, p.has_next,
    );
}

fn write_summary_json(s: &ModI18nOverlayDeltaPatchSummary, out: &mut String) {
    let _ = write!(
        out,
        "{{\"total_batches\":{},\"total_entries\":{},\"filtered_entries\":{},\"pending_count\":{},\"approved_count\":{},\"rejected_count\":{},\"deferred_count\":{},\"rolled_back_count\":{},\"ready_verdict_count\":{},\"needs_review_verdict_count\":{},\"blocked_verdict_count\":{},\"rollback_eligible_count\":{},\"annotated_entry_count\":{}}}",
        s.total_batches,
        s.total_entries,
        s.filtered_entries,
        s.pending_count,
        s.approved_count,
        s.rejected_count,
        s.deferred_count,
        s.rolled_back_count,
        s.ready_verdict_count,
        s.needs_review_verdict_count,
        s.blocked_verdict_count,
        s.rollback_eligible_count,
        s.annotated_entry_count,
    );
}

fn write_summary_ron(s: &ModI18nOverlayDeltaPatchSummary, out: &mut String) {
    let _ = write!(
        out,
        "(total_batches:{},total_entries:{},filtered_entries:{},pending_count:{},approved_count:{},rejected_count:{},deferred_count:{},rolled_back_count:{},ready_verdict_count:{},needs_review_verdict_count:{},blocked_verdict_count:{},rollback_eligible_count:{},annotated_entry_count:{})",
        s.total_batches,
        s.total_entries,
        s.filtered_entries,
        s.pending_count,
        s.approved_count,
        s.rejected_count,
        s.deferred_count,
        s.rolled_back_count,
        s.ready_verdict_count,
        s.needs_review_verdict_count,
        s.blocked_verdict_count,
        s.rollback_eligible_count,
        s.annotated_entry_count,
    );
}

fn write_diff_summary_json(d: &ModI18nOverlayDeltaDiffSummaryView, out: &mut String) {
    let _ = write!(
        out,
        "{{\"layer_delta_count\":{},\"entry_delta_count\":{},\"policy_delta_count\":{},\"contract_delta_count\":{},\"add_count\":{},\"modify_count\":{},\"remove_count\":{},\"broken_placeholder_count\":{},\"unapproved_locked_count\":{},\"diff_digest_blake3\":",
        d.layer_delta_count,
        d.entry_delta_count,
        d.policy_delta_count,
        d.contract_delta_count,
        d.add_count,
        d.modify_count,
        d.remove_count,
        d.broken_placeholder_count,
        d.unapproved_locked_count,
    );
    write_json_str(&d.diff_digest_blake3, out);
    out.push('}');
}

fn write_diff_summary_ron(d: &ModI18nOverlayDeltaDiffSummaryView, out: &mut String) {
    let _ = write!(
        out,
        "(layer_delta_count:{},entry_delta_count:{},policy_delta_count:{},contract_delta_count:{},add_count:{},modify_count:{},remove_count:{},broken_placeholder_count:{},unapproved_locked_count:{},diff_digest_blake3:",
        d.layer_delta_count,
        d.entry_delta_count,
        d.policy_delta_count,
        d.contract_delta_count,
        d.add_count,
        d.modify_count,
        d.remove_count,
        d.broken_placeholder_count,
        d.unapproved_locked_count,
    );
    write_json_str(&d.diff_digest_blake3, out);
    out.push(')');
}

fn write_batch_json(b: &ModI18nOverlayDeltaBatchSummaryView, out: &mut String) {
    out.push_str("{\"patch_id\":");
    write_json_str(&b.patch_id, out);
    let _ = write!(
        out,
        ",\"snapshot_seq\":{},\"logical_patch_version\":{},\"base_manifest_id\":",
        b.snapshot_seq, b.logical_patch_version
    );
    write_json_str(&b.base_manifest_id, out);
    out.push_str(",\"target_manifest_id\":");
    write_json_str(&b.target_manifest_id, out);
    out.push_str(",\"base_default_locale\":");
    write_json_str(&b.base_default_locale, out);
    out.push_str(",\"target_default_locale\":");
    write_json_str(&b.target_default_locale, out);
    out.push_str(",\"base_manifest_blake3_hex\":");
    write_json_str(&b.base_manifest_blake3_hex, out);
    out.push_str(",\"target_manifest_blake3_hex\":");
    write_json_str(&b.target_manifest_blake3_hex, out);
    out.push_str(",\"payload_blake3_hex\":");
    write_json_str(&b.payload_blake3_hex, out);
    out.push_str(",\"content_blake3_hex\":");
    write_json_str(&b.content_blake3_hex, out);
    let _ = write!(
        out,
        ",\"base_digest_drifted\":{},\"rollback_plan_available\":{},\"rollback_digest_blake3\":",
        b.base_digest_drifted, b.rollback_plan_available
    );
    write_opt_json_str(b.rollback_digest_blake3.as_deref(), out);
    let _ = write!(
        out,
        ",\"applied_to_active\":{},\"total_entries\":{},\"blocked_entries\":{},\"warning_entries\":{},\"approved_entries\":{},\"rollback_eligible_entries\":{},\"tags\":[",
        b.applied_to_active,
        b.total_entries,
        b.blocked_entries,
        b.warning_entries,
        b.approved_entries,
        b.rollback_eligible_entries,
    );
    for (idx, tag) in b.tags.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_str(tag, out);
    }
    out.push_str("],\"batch_digest_blake3\":");
    write_json_str(&b.batch_digest_blake3, out);
    out.push('}');
}

fn write_batch_ron(b: &ModI18nOverlayDeltaBatchSummaryView, out: &mut String) {
    out.push_str("(patch_id:");
    write_json_str(&b.patch_id, out);
    let _ = write!(
        out,
        ",snapshot_seq:{},logical_patch_version:{},base_manifest_id:",
        b.snapshot_seq, b.logical_patch_version
    );
    write_json_str(&b.base_manifest_id, out);
    out.push_str(",target_manifest_id:");
    write_json_str(&b.target_manifest_id, out);
    out.push_str(",base_default_locale:");
    write_json_str(&b.base_default_locale, out);
    out.push_str(",target_default_locale:");
    write_json_str(&b.target_default_locale, out);
    out.push_str(",base_manifest_blake3_hex:");
    write_json_str(&b.base_manifest_blake3_hex, out);
    out.push_str(",target_manifest_blake3_hex:");
    write_json_str(&b.target_manifest_blake3_hex, out);
    out.push_str(",payload_blake3_hex:");
    write_json_str(&b.payload_blake3_hex, out);
    out.push_str(",content_blake3_hex:");
    write_json_str(&b.content_blake3_hex, out);
    let _ = write!(
        out,
        ",base_digest_drifted:{},rollback_plan_available:{},rollback_digest_blake3:",
        b.base_digest_drifted, b.rollback_plan_available
    );
    write_opt_ron_str(b.rollback_digest_blake3.as_deref(), out);
    let _ = write!(
        out,
        ",applied_to_active:{},total_entries:{},blocked_entries:{},warning_entries:{},approved_entries:{},rollback_eligible_entries:{},tags:[",
        b.applied_to_active,
        b.total_entries,
        b.blocked_entries,
        b.warning_entries,
        b.approved_entries,
        b.rollback_eligible_entries,
    );
    for (idx, tag) in b.tags.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_str(tag, out);
    }
    out.push_str("],batch_digest_blake3:");
    write_json_str(&b.batch_digest_blake3, out);
    out.push(')');
}

fn write_diff_line_json(line: &ModI18nOverlayDiffLineView, out: &mut String) {
    out.push_str("{\"field\":");
    write_json_str(&line.field, out);
    out.push_str(",\"kind\":");
    write_json_str(line.kind.as_str(), out);
    out.push_str(",\"before\":");
    write_opt_json_str(line.before.as_deref(), out);
    out.push_str(",\"after\":");
    write_opt_json_str(line.after.as_deref(), out);
    out.push('}');
}

fn write_diff_line_ron(line: &ModI18nOverlayDiffLineView, out: &mut String) {
    out.push_str("(field:");
    write_json_str(&line.field, out);
    out.push_str(",kind:");
    write_json_str(line.kind.as_str(), out);
    out.push_str(",before:");
    write_opt_ron_str(line.before.as_deref(), out);
    out.push_str(",after:");
    write_opt_ron_str(line.after.as_deref(), out);
    out.push(')');
}

fn write_item_json(item: &ModI18nOverlayDeltaPatchItemView, out: &mut String) {
    out.push_str("{\"entry_id\":");
    write_json_str(&item.entry_id, out);
    out.push_str(",\"patch_id\":");
    write_json_str(&item.patch_id, out);
    let _ = write!(out, ",\"patch_snapshot_seq\":{}", item.patch_snapshot_seq);
    out.push_str(",\"anchor_key\":");
    write_json_str(&item.anchor_key, out);
    out.push_str(",\"delta_kind\":");
    write_json_str(item.delta_kind.as_str(), out);
    out.push_str(",\"op_kind\":");
    write_json_str(item.op_kind.as_str(), out);
    out.push_str(",\"mod_id\":");
    write_opt_json_str(item.mod_id.as_deref(), out);
    out.push_str(",\"locale\":");
    write_opt_json_str(item.locale.as_deref(), out);
    out.push_str(",\"message_key\":");
    write_opt_json_str(item.message_key.as_deref(), out);
    out.push_str(",\"policy_target_kind\":");
    write_opt_json_str(
        item.policy_target_kind
            .map(ModI18nOverlayPolicyTargetKind::as_str),
        out,
    );
    out.push_str(",\"effective_lock_policy\":");
    write_json_str(item.effective_lock_policy.as_str(), out);
    let _ = write!(
        out,
        ",\"lock_approval_satisfied\":{}",
        item.lock_approval_satisfied
    );
    out.push_str(",\"placeholder_contract_status\":");
    write_json_str(item.placeholder_contract_status.as_str(), out);
    out.push_str(",\"placeholder_diffs\":[");
    for (idx, pd) in item.placeholder_diffs.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("{\"name\":");
        write_json_str(&pd.name, out);
        let _ = write!(
            out,
            ",\"in_contract\":{},\"in_base\":{},\"in_target\":{},\"status\":",
            pd.in_contract, pd.in_base, pd.in_target
        );
        write_json_str(pd.status.as_str(), out);
        out.push('}');
    }
    out.push_str("],\"diff_lines\":[");
    for (idx, line) in item.diff_lines.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_diff_line_json(line, out);
    }
    out.push_str("],\"rollback_preview\":{\"eligible\":");
    let _ = write!(out, "{},\"summary\":", item.rollback_preview.eligible);
    write_json_str(&item.rollback_preview.summary, out);
    out.push_str(",\"preview_lines\":[");
    for (idx, line) in item.rollback_preview.preview_lines.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_diff_line_json(line, out);
    }
    out.push_str("]}");
    let _ = write!(out, ",\"applied_to_active\":{}", item.applied_to_active);
    out.push_str(",\"review_status\":");
    write_json_str(item.review_status.as_str(), out);
    out.push_str(",\"verdict\":");
    write_json_str(item.verdict.as_str(), out);
    out.push_str(",\"highest_risk_severity\":");
    write_opt_json_str(
        item.highest_risk_severity
            .map(ModI18nOverlayDeltaRiskSeverity::as_str),
        out,
    );
    out.push_str(",\"risk_flags\":[");
    for (idx, rf) in item.risk_flags.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("{\"kind\":");
        write_json_str(rf.kind.as_str(), out);
        out.push_str(",\"severity\":");
        write_json_str(rf.severity.as_str(), out);
        out.push_str(",\"code\":");
        write_json_str(&rf.code, out);
        out.push_str(",\"message\":");
        write_json_str(&rf.message, out);
        out.push('}');
    }
    out.push_str("],\"annotations\":[");
    for (idx, ann) in item.annotations.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("{\"annotation_id\":");
        write_json_str(&ann.annotation_id, out);
        out.push_str(",\"author\":");
        write_json_str(&ann.author, out);
        out.push_str(",\"body\":");
        write_json_str(&ann.body, out);
        let _ = write!(out, ",\"revision\":{}}}", ann.revision);
    }
    out.push_str("],\"item_digest_blake3\":");
    write_json_str(&item.item_digest_blake3, out);
    out.push('}');
}

fn write_item_ron(item: &ModI18nOverlayDeltaPatchItemView, out: &mut String) {
    out.push_str("(entry_id:");
    write_json_str(&item.entry_id, out);
    out.push_str(",patch_id:");
    write_json_str(&item.patch_id, out);
    let _ = write!(out, ",patch_snapshot_seq:{}", item.patch_snapshot_seq);
    out.push_str(",anchor_key:");
    write_json_str(&item.anchor_key, out);
    out.push_str(",delta_kind:");
    write_json_str(item.delta_kind.as_str(), out);
    out.push_str(",op_kind:");
    write_json_str(item.op_kind.as_str(), out);
    out.push_str(",mod_id:");
    write_opt_ron_str(item.mod_id.as_deref(), out);
    out.push_str(",locale:");
    write_opt_ron_str(item.locale.as_deref(), out);
    out.push_str(",message_key:");
    write_opt_ron_str(item.message_key.as_deref(), out);
    out.push_str(",policy_target_kind:");
    write_opt_ron_str(
        item.policy_target_kind
            .map(ModI18nOverlayPolicyTargetKind::as_str),
        out,
    );
    out.push_str(",effective_lock_policy:");
    write_json_str(item.effective_lock_policy.as_str(), out);
    let _ = write!(
        out,
        ",lock_approval_satisfied:{}",
        item.lock_approval_satisfied
    );
    out.push_str(",placeholder_contract_status:");
    write_json_str(item.placeholder_contract_status.as_str(), out);
    out.push_str(",placeholder_diffs:[");
    for (idx, pd) in item.placeholder_diffs.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("(name:");
        write_json_str(&pd.name, out);
        let _ = write!(
            out,
            ",in_contract:{},in_base:{},in_target:{},status:",
            pd.in_contract, pd.in_base, pd.in_target
        );
        write_json_str(pd.status.as_str(), out);
        out.push(')');
    }
    out.push_str("],diff_lines:[");
    for (idx, line) in item.diff_lines.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_diff_line_ron(line, out);
    }
    out.push_str("],rollback_preview:(eligible:");
    let _ = write!(out, "{},summary:", item.rollback_preview.eligible);
    write_json_str(&item.rollback_preview.summary, out);
    out.push_str(",preview_lines:[");
    for (idx, line) in item.rollback_preview.preview_lines.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_diff_line_ron(line, out);
    }
    out.push_str("])");
    let _ = write!(out, ",applied_to_active:{}", item.applied_to_active);
    out.push_str(",review_status:");
    write_json_str(item.review_status.as_str(), out);
    out.push_str(",verdict:");
    write_json_str(item.verdict.as_str(), out);
    out.push_str(",highest_risk_severity:");
    write_opt_ron_str(
        item.highest_risk_severity
            .map(ModI18nOverlayDeltaRiskSeverity::as_str),
        out,
    );
    out.push_str(",risk_flags:[");
    for (idx, rf) in item.risk_flags.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("(kind:");
        write_json_str(rf.kind.as_str(), out);
        out.push_str(",severity:");
        write_json_str(rf.severity.as_str(), out);
        out.push_str(",code:");
        write_json_str(&rf.code, out);
        out.push_str(",message:");
        write_json_str(&rf.message, out);
        out.push(')');
    }
    out.push_str("],annotations:[");
    for (idx, ann) in item.annotations.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("(annotation_id:");
        write_json_str(&ann.annotation_id, out);
        out.push_str(",author:");
        write_json_str(&ann.author, out);
        out.push_str(",body:");
        write_json_str(&ann.body, out);
        let _ = write!(out, ",revision:{})", ann.revision);
    }
    out.push_str("],item_digest_blake3:");
    write_json_str(&item.item_digest_blake3, out);
    out.push(')');
}

fn write_decision_state_json(d: &ModI18nOverlayDeltaDecisionStateView, out: &mut String) {
    out.push_str("{\"phase\":");
    write_json_str(d.phase.as_str(), out);
    out.push_str(",\"target_entry_id\":");
    write_opt_json_str(d.target_entry_id.as_deref(), out);
    out.push_str(",\"target_decision\":");
    write_opt_json_str(
        d.target_decision
            .map(ModI18nOverlayDeltaDecisionTarget::as_str),
        out,
    );
    out.push_str(",\"expected_token\":");
    write_opt_json_str(d.expected_token.as_deref(), out);
    out.push_str(",\"initiated_revision\":");
    write_opt_u64_json(d.initiated_revision, out);
    out.push_str(",\"reason\":");
    write_opt_json_str(d.reason.as_deref(), out);
    out.push('}');
}

fn write_decision_state_ron(d: &ModI18nOverlayDeltaDecisionStateView, out: &mut String) {
    out.push_str("(phase:");
    write_json_str(d.phase.as_str(), out);
    out.push_str(",target_entry_id:");
    write_opt_ron_str(d.target_entry_id.as_deref(), out);
    out.push_str(",target_decision:");
    write_opt_ron_str(
        d.target_decision
            .map(ModI18nOverlayDeltaDecisionTarget::as_str),
        out,
    );
    out.push_str(",expected_token:");
    write_opt_ron_str(d.expected_token.as_deref(), out);
    out.push_str(",initiated_revision:");
    write_opt_u64_ron(d.initiated_revision, out);
    out.push_str(",reason:");
    write_opt_ron_str(d.reason.as_deref(), out);
    out.push(')');
}

fn write_batch_decision_state_json(
    d: &ModI18nOverlayDeltaBatchDecisionStateView,
    out: &mut String,
) {
    out.push_str("{\"phase\":");
    write_json_str(d.phase.as_str(), out);
    out.push_str(",\"target_entry_ids\":[");
    for (idx, id) in d.target_entry_ids.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_str(id, out);
    }
    out.push_str("],\"target_decision\":");
    write_opt_json_str(
        d.target_decision
            .map(ModI18nOverlayDeltaDecisionTarget::as_str),
        out,
    );
    out.push_str(",\"expected_token\":");
    write_opt_json_str(d.expected_token.as_deref(), out);
    out.push_str(",\"initiated_revision\":");
    write_opt_u64_json(d.initiated_revision, out);
    out.push_str(",\"reason\":");
    write_opt_json_str(d.reason.as_deref(), out);
    out.push('}');
}

fn write_batch_decision_state_ron(d: &ModI18nOverlayDeltaBatchDecisionStateView, out: &mut String) {
    out.push_str("(phase:");
    write_json_str(d.phase.as_str(), out);
    out.push_str(",target_entry_ids:[");
    for (idx, id) in d.target_entry_ids.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_str(id, out);
    }
    out.push_str("],target_decision:");
    write_opt_ron_str(
        d.target_decision
            .map(ModI18nOverlayDeltaDecisionTarget::as_str),
        out,
    );
    out.push_str(",expected_token:");
    write_opt_ron_str(d.expected_token.as_deref(), out);
    out.push_str(",initiated_revision:");
    write_opt_u64_ron(d.initiated_revision, out);
    out.push_str(",reason:");
    write_opt_ron_str(d.reason.as_deref(), out);
    out.push(')');
}

// ============================================================================
// 严格 JSON / RON 反序列化（拒绝未知字段、重复字段、缺失字段、浮点数与摘要篡改）
// ============================================================================

/// 严格解析 JSON 格式视图快照并校验 Schema 版本与 BLAKE3 摘要。
pub fn parse_mod_i18n_overlay_delta_patch_view_json_strict(
    input: &str,
) -> Result<ModI18nOverlayDeltaPatchView, ModI18nOverlayDeltaPatchCodecError> {
    let mut parser = StrictCursor::new(input, CodecMode::Json);
    let root = parser.parse_value()?;
    parser.expect_eof()?;
    decode_view_strict(&root)
}

/// 严格解析 RON 格式视图快照并校验 Schema 版本与 BLAKE3 摘要。
pub fn parse_mod_i18n_overlay_delta_patch_view_ron_strict(
    input: &str,
) -> Result<ModI18nOverlayDeltaPatchView, ModI18nOverlayDeltaPatchCodecError> {
    let mut parser = StrictCursor::new(input, CodecMode::Ron);
    let root = parser.parse_value()?;
    parser.expect_eof()?;
    decode_view_strict(&root)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CodecMode {
    Json,
    Ron,
}

#[derive(Debug, Clone)]
enum ParsedValue {
    Null,
    Bool(bool),
    Uint(u64),
    Str(String),
    Array(Vec<ParsedValue>),
    Map(BTreeMap<String, ParsedValue>),
}

struct StrictCursor<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
    mode: CodecMode,
}

impl<'a> StrictCursor<'a> {
    fn new(src: &'a str, mode: CodecMode) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
            mode,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn expect_eof(&mut self) -> Result<(), ModI18nOverlayDeltaPatchCodecError> {
        self.skip_ws();
        if self.pos < self.bytes.len() {
            return Err(ModI18nOverlayDeltaPatchCodecError::ParseError(format!(
                "trailing token at byte {}",
                self.pos
            )));
        }
        Ok(())
    }

    fn parse_value(&mut self) -> Result<ParsedValue, ModI18nOverlayDeltaPatchCodecError> {
        self.skip_ws();
        let Some(ch) = self.peek() else {
            return Err(ModI18nOverlayDeltaPatchCodecError::ParseError(
                "unexpected EOF".to_string(),
            ));
        };
        match ch {
            b'{' if self.mode == CodecMode::Json => self.parse_object(b'}'),
            b'(' if self.mode == CodecMode::Ron => self.parse_object(b')'),
            b'[' => self.parse_array(),
            b'"' => self.parse_string().map(ParsedValue::Str),
            b'0'..=b'9' | b'-' => self.parse_number(),
            _ => self.parse_keyword_or_option(),
        }
    }

    fn parse_object(
        &mut self,
        closing: u8,
    ) -> Result<ParsedValue, ModI18nOverlayDeltaPatchCodecError> {
        self.pos += 1; // skip '{' or '('
        let mut map = BTreeMap::new();
        loop {
            self.skip_ws();
            if self.peek() == Some(closing) {
                self.pos += 1;
                return Ok(ParsedValue::Map(map));
            }
            let key = match self.mode {
                CodecMode::Json => self.parse_string()?,
                CodecMode::Ron => self.parse_ident()?,
            };
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(ModI18nOverlayDeltaPatchCodecError::ParseError(format!(
                    "expected `:` after field `{key}` at byte {}",
                    self.pos
                )));
            }
            self.pos += 1;
            let value = self.parse_value()?;
            if map.insert(key.clone(), value).is_some() {
                return Err(ModI18nOverlayDeltaPatchCodecError::DuplicateField(key));
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                    self.skip_ws();
                    if self.peek() == Some(closing) {
                        if self.mode == CodecMode::Json {
                            return Err(ModI18nOverlayDeltaPatchCodecError::ParseError(
                                "trailing comma in JSON object".to_string(),
                            ));
                        }
                        self.pos += 1;
                        return Ok(ParsedValue::Map(map));
                    }
                }
                Some(c) if c == closing => {
                    self.pos += 1;
                    return Ok(ParsedValue::Map(map));
                }
                _ => {
                    return Err(ModI18nOverlayDeltaPatchCodecError::ParseError(format!(
                        "expected `,` or closing delimiter at byte {}",
                        self.pos
                    )));
                }
            }
        }
    }

    fn parse_array(&mut self) -> Result<ParsedValue, ModI18nOverlayDeltaPatchCodecError> {
        self.pos += 1; // skip '['
        let mut items = Vec::new();
        loop {
            self.skip_ws();
            if self.peek() == Some(b']') {
                self.pos += 1;
                return Ok(ParsedValue::Array(items));
            }
            items.push(self.parse_value()?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                    self.skip_ws();
                    if self.peek() == Some(b']') {
                        if self.mode == CodecMode::Json {
                            return Err(ModI18nOverlayDeltaPatchCodecError::ParseError(
                                "trailing comma in JSON array".to_string(),
                            ));
                        }
                        self.pos += 1;
                        return Ok(ParsedValue::Array(items));
                    }
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(ParsedValue::Array(items));
                }
                _ => {
                    return Err(ModI18nOverlayDeltaPatchCodecError::ParseError(format!(
                        "expected `,` or `]` at byte {}",
                        self.pos
                    )));
                }
            }
        }
    }

    fn parse_ident(&mut self) -> Result<String, ModI18nOverlayDeltaPatchCodecError> {
        self.skip_ws();
        let start = self.pos;
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b.is_ascii_alphanumeric() || b == b'_' {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(ModI18nOverlayDeltaPatchCodecError::ParseError(format!(
                "expected identifier at byte {}",
                self.pos
            )));
        }
        Ok(self.src[start..self.pos].to_string())
    }

    fn parse_string(&mut self) -> Result<String, ModI18nOverlayDeltaPatchCodecError> {
        self.skip_ws();
        if self.peek() != Some(b'"') {
            return Err(ModI18nOverlayDeltaPatchCodecError::ParseError(format!(
                "expected `\"` at byte {}",
                self.pos
            )));
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            match b {
                b'"' => {
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.pos += 1;
                    let Some(esc) = self.peek() else {
                        return Err(ModI18nOverlayDeltaPatchCodecError::ParseError(
                            "unterminated escape sequence".to_string(),
                        ));
                    };
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            if self.pos + 4 > self.bytes.len() {
                                return Err(ModI18nOverlayDeltaPatchCodecError::ParseError(
                                    "incomplete \\uXXXX escape".to_string(),
                                ));
                            }
                            let hex = &self.src[self.pos..self.pos + 4];
                            let code = u32::from_str_radix(hex, 16).map_err(|_| {
                                ModI18nOverlayDeltaPatchCodecError::ParseError(format!(
                                    "invalid unicode escape \\u{hex}"
                                ))
                            })?;
                            let ch = char::from_u32(code).ok_or_else(|| {
                                ModI18nOverlayDeltaPatchCodecError::ParseError(format!(
                                    "invalid unicode scalar \\u{hex}"
                                ))
                            })?;
                            out.push(ch);
                            self.pos += 4;
                        }
                        _ => {
                            return Err(ModI18nOverlayDeltaPatchCodecError::ParseError(format!(
                                "unsupported escape \\{}",
                                esc as char
                            )));
                        }
                    }
                }
                _ => {
                    let rest = &self.src[self.pos..];
                    let Some(ch) = rest.chars().next() else {
                        break;
                    };
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }
        Err(ModI18nOverlayDeltaPatchCodecError::ParseError(
            "unterminated string literal".to_string(),
        ))
    }

    fn parse_number(&mut self) -> Result<ParsedValue, ModI18nOverlayDeltaPatchCodecError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b.is_ascii_digit() || matches!(b, b'.' | b'e' | b'E' | b'+' | b'-') {
                self.pos += 1;
            } else {
                break;
            }
        }
        let token = &self.src[start..self.pos];
        if token.contains('.') || token.contains('e') || token.contains('E') {
            return Err(ModI18nOverlayDeltaPatchCodecError::FloatNotAllowed(
                token.to_string(),
            ));
        }
        let value = token.parse::<u64>().map_err(|_| {
            ModI18nOverlayDeltaPatchCodecError::ParseError(format!(
                "invalid unsigned integer `{token}`"
            ))
        })?;
        Ok(ParsedValue::Uint(value))
    }

    fn parse_keyword_or_option(
        &mut self,
    ) -> Result<ParsedValue, ModI18nOverlayDeltaPatchCodecError> {
        let ident = self.parse_ident()?;
        match ident.as_str() {
            "true" => Ok(ParsedValue::Bool(true)),
            "false" => Ok(ParsedValue::Bool(false)),
            "null" if self.mode == CodecMode::Json => Ok(ParsedValue::Null),
            "None" if self.mode == CodecMode::Ron => Ok(ParsedValue::Null),
            "Some" if self.mode == CodecMode::Ron => {
                self.skip_ws();
                if self.peek() != Some(b'(') {
                    return Err(ModI18nOverlayDeltaPatchCodecError::ParseError(
                        "expected `(` after `Some`".to_string(),
                    ));
                }
                self.pos += 1;
                let inner = self.parse_value()?;
                self.skip_ws();
                if self.peek() != Some(b')') {
                    return Err(ModI18nOverlayDeltaPatchCodecError::ParseError(
                        "expected `)` closing `Some(...)`".to_string(),
                    ));
                }
                self.pos += 1;
                Ok(inner)
            }
            _ => Err(ModI18nOverlayDeltaPatchCodecError::ParseError(format!(
                "unexpected identifier `{ident}`"
            ))),
        }
    }
}

fn expect_map<'a>(
    v: &'a ParsedValue,
    allowed: &[&'static str],
) -> Result<&'a BTreeMap<String, ParsedValue>, ModI18nOverlayDeltaPatchCodecError> {
    let ParsedValue::Map(map) = v else {
        return Err(ModI18nOverlayDeltaPatchCodecError::ParseError(
            "expected object/struct".to_string(),
        ));
    };
    for key in map.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(ModI18nOverlayDeltaPatchCodecError::UnknownField(
                key.clone(),
            ));
        }
    }
    Ok(map)
}

fn get_req<'a>(
    map: &'a BTreeMap<String, ParsedValue>,
    field: &'static str,
) -> Result<&'a ParsedValue, ModI18nOverlayDeltaPatchCodecError> {
    map.get(field)
        .ok_or(ModI18nOverlayDeltaPatchCodecError::MissingField(field))
}

fn get_str(
    map: &BTreeMap<String, ParsedValue>,
    field: &'static str,
) -> Result<String, ModI18nOverlayDeltaPatchCodecError> {
    match get_req(map, field)? {
        ParsedValue::Str(s) => Ok(s.clone()),
        _ => Err(ModI18nOverlayDeltaPatchCodecError::InvalidValue {
            field,
            detail: "expected string".to_string(),
        }),
    }
}

fn get_opt_str(
    map: &BTreeMap<String, ParsedValue>,
    field: &'static str,
) -> Result<Option<String>, ModI18nOverlayDeltaPatchCodecError> {
    match get_req(map, field)? {
        ParsedValue::Null => Ok(None),
        ParsedValue::Str(s) => Ok(Some(s.clone())),
        _ => Err(ModI18nOverlayDeltaPatchCodecError::InvalidValue {
            field,
            detail: "expected string or null/None".to_string(),
        }),
    }
}

fn get_bool(
    map: &BTreeMap<String, ParsedValue>,
    field: &'static str,
) -> Result<bool, ModI18nOverlayDeltaPatchCodecError> {
    match get_req(map, field)? {
        ParsedValue::Bool(b) => Ok(*b),
        _ => Err(ModI18nOverlayDeltaPatchCodecError::InvalidValue {
            field,
            detail: "expected bool".to_string(),
        }),
    }
}

fn get_u64(
    map: &BTreeMap<String, ParsedValue>,
    field: &'static str,
) -> Result<u64, ModI18nOverlayDeltaPatchCodecError> {
    match get_req(map, field)? {
        ParsedValue::Uint(n) => Ok(*n),
        _ => Err(ModI18nOverlayDeltaPatchCodecError::InvalidValue {
            field,
            detail: "expected unsigned integer".to_string(),
        }),
    }
}

fn get_opt_u64(
    map: &BTreeMap<String, ParsedValue>,
    field: &'static str,
) -> Result<Option<u64>, ModI18nOverlayDeltaPatchCodecError> {
    match get_req(map, field)? {
        ParsedValue::Null => Ok(None),
        ParsedValue::Uint(n) => Ok(Some(*n)),
        _ => Err(ModI18nOverlayDeltaPatchCodecError::InvalidValue {
            field,
            detail: "expected unsigned integer or null/None".to_string(),
        }),
    }
}

fn get_usize(
    map: &BTreeMap<String, ParsedValue>,
    field: &'static str,
) -> Result<usize, ModI18nOverlayDeltaPatchCodecError> {
    let n = get_u64(map, field)?;
    usize::try_from(n).map_err(|_| ModI18nOverlayDeltaPatchCodecError::InvalidValue {
        field,
        detail: "usize overflow".to_string(),
    })
}

fn get_array<'a>(
    map: &'a BTreeMap<String, ParsedValue>,
    field: &'static str,
) -> Result<&'a [ParsedValue], ModI18nOverlayDeltaPatchCodecError> {
    match get_req(map, field)? {
        ParsedValue::Array(arr) => Ok(arr.as_slice()),
        _ => Err(ModI18nOverlayDeltaPatchCodecError::InvalidValue {
            field,
            detail: "expected array".to_string(),
        }),
    }
}

fn parse_enum<T>(
    raw: &str,
    field: &'static str,
    f: fn(&str) -> Option<T>,
) -> Result<T, ModI18nOverlayDeltaPatchCodecError> {
    f(raw).ok_or_else(|| ModI18nOverlayDeltaPatchCodecError::InvalidValue {
        field,
        detail: format!("unknown variant `{raw}`"),
    })
}

fn parse_opt_enum<T>(
    raw: Option<String>,
    field: &'static str,
    f: fn(&str) -> Option<T>,
) -> Result<Option<T>, ModI18nOverlayDeltaPatchCodecError> {
    match raw {
        None => Ok(None),
        Some(s) => parse_enum(&s, field, f).map(Some),
    }
}

fn decode_view_strict(
    root: &ParsedValue,
) -> Result<ModI18nOverlayDeltaPatchView, ModI18nOverlayDeltaPatchCodecError> {
    let map = expect_map(
        root,
        &[
            "schema_version",
            "view_revision",
            "filter",
            "sort_order",
            "pagination",
            "selected_entry_id",
            "summary",
            "diff_summary",
            "batches",
            "items",
            "decision_state",
            "batch_decision_state",
            "state_digest_blake3",
            "view_digest_blake3",
        ],
    )?;

    let schema_u64 = get_u64(map, "schema_version")?;
    let schema_version = u32::try_from(schema_u64).map_err(|_| {
        ModI18nOverlayDeltaPatchCodecError::InvalidValue {
            field: "schema_version",
            detail: "u32 overflow".to_string(),
        }
    })?;
    if schema_version != MOD_I18N_OVERLAY_DELTA_VIEW_SCHEMA_VERSION {
        return Err(ModI18nOverlayDeltaPatchCodecError::SchemaVersionMismatch {
            expected: MOD_I18N_OVERLAY_DELTA_VIEW_SCHEMA_VERSION,
            actual: schema_version,
        });
    }

    let view_revision = get_u64(map, "view_revision")?;
    let filter = decode_filter(get_req(map, "filter")?)?;
    let sort_order = parse_enum(
        &get_str(map, "sort_order")?,
        "sort_order",
        ModI18nOverlayDeltaSortOrder::from_str_strict,
    )?;
    let pagination = decode_pagination(get_req(map, "pagination")?)?;
    let selected_entry_id = get_opt_str(map, "selected_entry_id")?;
    let summary = decode_summary(get_req(map, "summary")?)?;
    let diff_summary = decode_diff_summary(get_req(map, "diff_summary")?)?;

    let mut batches = Vec::new();
    for b in get_array(map, "batches")? {
        batches.push(decode_batch(b)?);
    }

    let mut items = Vec::new();
    for it in get_array(map, "items")? {
        items.push(decode_item(it)?);
    }

    let decision_state = decode_decision_state(get_req(map, "decision_state")?)?;
    let batch_decision_state = decode_batch_decision_state(get_req(map, "batch_decision_state")?)?;
    let state_digest_blake3 = get_str(map, "state_digest_blake3")?;
    let view_digest_blake3 = get_str(map, "view_digest_blake3")?;

    let view = ModI18nOverlayDeltaPatchView {
        schema_version,
        view_revision,
        filter,
        sort_order,
        pagination,
        selected_entry_id,
        summary,
        diff_summary,
        batches,
        items,
        decision_state,
        batch_decision_state,
        state_digest_blake3,
        view_digest_blake3,
    };

    let recomputed = compute_view_digest(&view);
    if recomputed != view.view_digest_blake3 {
        return Err(ModI18nOverlayDeltaPatchCodecError::ViewDigestMismatch {
            claimed: view.view_digest_blake3,
            computed: recomputed,
        });
    }

    Ok(view)
}

fn decode_filter(
    v: &ParsedValue,
) -> Result<ModI18nOverlayDeltaFilter, ModI18nOverlayDeltaPatchCodecError> {
    let map = expect_map(
        v,
        &[
            "patch_id",
            "delta_kind",
            "op_kind",
            "mod_id",
            "locale",
            "lock_policy",
            "review_status",
            "verdict",
            "min_risk_severity",
            "only_with_blocking_risks",
            "only_with_placeholder_issues",
            "only_unapproved_locked",
            "only_rollback_eligible",
            "only_annotated",
            "search_query",
        ],
    )?;
    Ok(ModI18nOverlayDeltaFilter {
        patch_id: get_opt_str(map, "patch_id")?,
        delta_kind: parse_opt_enum(
            get_opt_str(map, "delta_kind")?,
            "delta_kind",
            ModI18nOverlayDeltaKind::from_str_strict,
        )?,
        op_kind: parse_opt_enum(
            get_opt_str(map, "op_kind")?,
            "op_kind",
            ModI18nOverlayDeltaOpKind::from_str_strict,
        )?,
        mod_id: get_opt_str(map, "mod_id")?,
        locale: get_opt_str(map, "locale")?,
        lock_policy: parse_opt_enum(
            get_opt_str(map, "lock_policy")?,
            "lock_policy",
            ModI18nOverlayLockPolicy::from_str_strict,
        )?,
        review_status: parse_opt_enum(
            get_opt_str(map, "review_status")?,
            "review_status",
            ModI18nOverlayDeltaReviewStatus::from_str_strict,
        )?,
        verdict: parse_opt_enum(
            get_opt_str(map, "verdict")?,
            "verdict",
            ModI18nOverlayDeltaReviewVerdict::from_str_strict,
        )?,
        min_risk_severity: parse_opt_enum(
            get_opt_str(map, "min_risk_severity")?,
            "min_risk_severity",
            ModI18nOverlayDeltaRiskSeverity::from_str_strict,
        )?,
        only_with_blocking_risks: get_bool(map, "only_with_blocking_risks")?,
        only_with_placeholder_issues: get_bool(map, "only_with_placeholder_issues")?,
        only_unapproved_locked: get_bool(map, "only_unapproved_locked")?,
        only_rollback_eligible: get_bool(map, "only_rollback_eligible")?,
        only_annotated: get_bool(map, "only_annotated")?,
        search_query: get_opt_str(map, "search_query")?,
    })
}

fn decode_pagination(
    v: &ParsedValue,
) -> Result<ModI18nOverlayDeltaPagination, ModI18nOverlayDeltaPatchCodecError> {
    let map = expect_map(
        v,
        &[
            "page_index",
            "page_size",
            "total_items",
            "total_pages",
            "has_prev",
            "has_next",
        ],
    )?;
    Ok(ModI18nOverlayDeltaPagination {
        page_index: get_usize(map, "page_index")?,
        page_size: get_usize(map, "page_size")?,
        total_items: get_usize(map, "total_items")?,
        total_pages: get_usize(map, "total_pages")?,
        has_prev: get_bool(map, "has_prev")?,
        has_next: get_bool(map, "has_next")?,
    })
}

fn decode_summary(
    v: &ParsedValue,
) -> Result<ModI18nOverlayDeltaPatchSummary, ModI18nOverlayDeltaPatchCodecError> {
    let map = expect_map(
        v,
        &[
            "total_batches",
            "total_entries",
            "filtered_entries",
            "pending_count",
            "approved_count",
            "rejected_count",
            "deferred_count",
            "rolled_back_count",
            "ready_verdict_count",
            "needs_review_verdict_count",
            "blocked_verdict_count",
            "rollback_eligible_count",
            "annotated_entry_count",
        ],
    )?;
    Ok(ModI18nOverlayDeltaPatchSummary {
        total_batches: get_usize(map, "total_batches")?,
        total_entries: get_usize(map, "total_entries")?,
        filtered_entries: get_usize(map, "filtered_entries")?,
        pending_count: get_usize(map, "pending_count")?,
        approved_count: get_usize(map, "approved_count")?,
        rejected_count: get_usize(map, "rejected_count")?,
        deferred_count: get_usize(map, "deferred_count")?,
        rolled_back_count: get_usize(map, "rolled_back_count")?,
        ready_verdict_count: get_usize(map, "ready_verdict_count")?,
        needs_review_verdict_count: get_usize(map, "needs_review_verdict_count")?,
        blocked_verdict_count: get_usize(map, "blocked_verdict_count")?,
        rollback_eligible_count: get_usize(map, "rollback_eligible_count")?,
        annotated_entry_count: get_usize(map, "annotated_entry_count")?,
    })
}

fn decode_diff_summary(
    v: &ParsedValue,
) -> Result<ModI18nOverlayDeltaDiffSummaryView, ModI18nOverlayDeltaPatchCodecError> {
    let map = expect_map(
        v,
        &[
            "layer_delta_count",
            "entry_delta_count",
            "policy_delta_count",
            "contract_delta_count",
            "add_count",
            "modify_count",
            "remove_count",
            "broken_placeholder_count",
            "unapproved_locked_count",
            "diff_digest_blake3",
        ],
    )?;
    Ok(ModI18nOverlayDeltaDiffSummaryView {
        layer_delta_count: get_usize(map, "layer_delta_count")?,
        entry_delta_count: get_usize(map, "entry_delta_count")?,
        policy_delta_count: get_usize(map, "policy_delta_count")?,
        contract_delta_count: get_usize(map, "contract_delta_count")?,
        add_count: get_usize(map, "add_count")?,
        modify_count: get_usize(map, "modify_count")?,
        remove_count: get_usize(map, "remove_count")?,
        broken_placeholder_count: get_usize(map, "broken_placeholder_count")?,
        unapproved_locked_count: get_usize(map, "unapproved_locked_count")?,
        diff_digest_blake3: get_str(map, "diff_digest_blake3")?,
    })
}

fn decode_batch(
    v: &ParsedValue,
) -> Result<ModI18nOverlayDeltaBatchSummaryView, ModI18nOverlayDeltaPatchCodecError> {
    let map = expect_map(
        v,
        &[
            "patch_id",
            "snapshot_seq",
            "logical_patch_version",
            "base_manifest_id",
            "target_manifest_id",
            "base_default_locale",
            "target_default_locale",
            "base_manifest_blake3_hex",
            "target_manifest_blake3_hex",
            "payload_blake3_hex",
            "content_blake3_hex",
            "base_digest_drifted",
            "rollback_plan_available",
            "rollback_digest_blake3",
            "applied_to_active",
            "total_entries",
            "blocked_entries",
            "warning_entries",
            "approved_entries",
            "rollback_eligible_entries",
            "tags",
            "batch_digest_blake3",
        ],
    )?;
    let mut tags = BTreeSet::new();
    for item in get_array(map, "tags")? {
        let ParsedValue::Str(s) = item else {
            return Err(ModI18nOverlayDeltaPatchCodecError::InvalidValue {
                field: "tags",
                detail: "expected string element".to_string(),
            });
        };
        tags.insert(s.clone());
    }
    Ok(ModI18nOverlayDeltaBatchSummaryView {
        patch_id: get_str(map, "patch_id")?,
        snapshot_seq: get_u64(map, "snapshot_seq")?,
        logical_patch_version: get_u64(map, "logical_patch_version")?,
        base_manifest_id: get_str(map, "base_manifest_id")?,
        target_manifest_id: get_str(map, "target_manifest_id")?,
        base_default_locale: get_str(map, "base_default_locale")?,
        target_default_locale: get_str(map, "target_default_locale")?,
        base_manifest_blake3_hex: get_str(map, "base_manifest_blake3_hex")?,
        target_manifest_blake3_hex: get_str(map, "target_manifest_blake3_hex")?,
        payload_blake3_hex: get_str(map, "payload_blake3_hex")?,
        content_blake3_hex: get_str(map, "content_blake3_hex")?,
        base_digest_drifted: get_bool(map, "base_digest_drifted")?,
        rollback_plan_available: get_bool(map, "rollback_plan_available")?,
        rollback_digest_blake3: get_opt_str(map, "rollback_digest_blake3")?,
        applied_to_active: get_bool(map, "applied_to_active")?,
        total_entries: get_usize(map, "total_entries")?,
        blocked_entries: get_usize(map, "blocked_entries")?,
        warning_entries: get_usize(map, "warning_entries")?,
        approved_entries: get_usize(map, "approved_entries")?,
        rollback_eligible_entries: get_usize(map, "rollback_eligible_entries")?,
        tags,
        batch_digest_blake3: get_str(map, "batch_digest_blake3")?,
    })
}

fn decode_diff_line(
    v: &ParsedValue,
) -> Result<ModI18nOverlayDiffLineView, ModI18nOverlayDeltaPatchCodecError> {
    let map = expect_map(v, &["field", "kind", "before", "after"])?;
    Ok(ModI18nOverlayDiffLineView {
        field: get_str(map, "field")?,
        kind: parse_enum(
            &get_str(map, "kind")?,
            "kind",
            ModI18nOverlayDiffLineKind::from_str_strict,
        )?,
        before: get_opt_str(map, "before")?,
        after: get_opt_str(map, "after")?,
    })
}

fn decode_item(
    v: &ParsedValue,
) -> Result<ModI18nOverlayDeltaPatchItemView, ModI18nOverlayDeltaPatchCodecError> {
    let map = expect_map(
        v,
        &[
            "entry_id",
            "patch_id",
            "patch_snapshot_seq",
            "anchor_key",
            "delta_kind",
            "op_kind",
            "mod_id",
            "locale",
            "message_key",
            "policy_target_kind",
            "effective_lock_policy",
            "lock_approval_satisfied",
            "placeholder_contract_status",
            "placeholder_diffs",
            "diff_lines",
            "rollback_preview",
            "applied_to_active",
            "review_status",
            "verdict",
            "highest_risk_severity",
            "risk_flags",
            "annotations",
            "item_digest_blake3",
        ],
    )?;

    let mut placeholder_diffs = Vec::new();
    for pd in get_array(map, "placeholder_diffs")? {
        let pd_map = expect_map(
            pd,
            &["name", "in_contract", "in_base", "in_target", "status"],
        )?;
        placeholder_diffs.push(ModI18nOverlayPlaceholderDiffView {
            name: get_str(pd_map, "name")?,
            in_contract: get_bool(pd_map, "in_contract")?,
            in_base: get_bool(pd_map, "in_base")?,
            in_target: get_bool(pd_map, "in_target")?,
            status: parse_enum(
                &get_str(pd_map, "status")?,
                "status",
                ModI18nOverlayPlaceholderDiffStatus::from_str_strict,
            )?,
        });
    }

    let mut diff_lines = Vec::new();
    for line in get_array(map, "diff_lines")? {
        diff_lines.push(decode_diff_line(line)?);
    }

    let rb_map = expect_map(
        get_req(map, "rollback_preview")?,
        &["eligible", "summary", "preview_lines"],
    )?;
    let mut rb_lines = Vec::new();
    for line in get_array(rb_map, "preview_lines")? {
        rb_lines.push(decode_diff_line(line)?);
    }
    let rollback_preview = ModI18nOverlayRollbackPreviewView {
        eligible: get_bool(rb_map, "eligible")?,
        summary: get_str(rb_map, "summary")?,
        preview_lines: rb_lines,
    };

    let mut risk_flags = Vec::new();
    for rf in get_array(map, "risk_flags")? {
        let rf_map = expect_map(rf, &["kind", "severity", "code", "message"])?;
        risk_flags.push(ModI18nOverlayDeltaRiskFlagView {
            kind: parse_enum(
                &get_str(rf_map, "kind")?,
                "kind",
                ModI18nOverlayDeltaRiskKind::from_str_strict,
            )?,
            severity: parse_enum(
                &get_str(rf_map, "severity")?,
                "severity",
                ModI18nOverlayDeltaRiskSeverity::from_str_strict,
            )?,
            code: get_str(rf_map, "code")?,
            message: get_str(rf_map, "message")?,
        });
    }

    let mut annotations = Vec::new();
    for ann in get_array(map, "annotations")? {
        let ann_map = expect_map(ann, &["annotation_id", "author", "body", "revision"])?;
        annotations.push(ModI18nOverlayDeltaAnnotationView {
            annotation_id: get_str(ann_map, "annotation_id")?,
            author: get_str(ann_map, "author")?,
            body: get_str(ann_map, "body")?,
            revision: get_u64(ann_map, "revision")?,
        });
    }

    Ok(ModI18nOverlayDeltaPatchItemView {
        entry_id: get_str(map, "entry_id")?,
        patch_id: get_str(map, "patch_id")?,
        patch_snapshot_seq: get_u64(map, "patch_snapshot_seq")?,
        anchor_key: get_str(map, "anchor_key")?,
        delta_kind: parse_enum(
            &get_str(map, "delta_kind")?,
            "delta_kind",
            ModI18nOverlayDeltaKind::from_str_strict,
        )?,
        op_kind: parse_enum(
            &get_str(map, "op_kind")?,
            "op_kind",
            ModI18nOverlayDeltaOpKind::from_str_strict,
        )?,
        mod_id: get_opt_str(map, "mod_id")?,
        locale: get_opt_str(map, "locale")?,
        message_key: get_opt_str(map, "message_key")?,
        policy_target_kind: parse_opt_enum(
            get_opt_str(map, "policy_target_kind")?,
            "policy_target_kind",
            ModI18nOverlayPolicyTargetKind::from_str_strict,
        )?,
        effective_lock_policy: parse_enum(
            &get_str(map, "effective_lock_policy")?,
            "effective_lock_policy",
            ModI18nOverlayLockPolicy::from_str_strict,
        )?,
        lock_approval_satisfied: get_bool(map, "lock_approval_satisfied")?,
        placeholder_contract_status: parse_enum(
            &get_str(map, "placeholder_contract_status")?,
            "placeholder_contract_status",
            ModI18nOverlayPlaceholderContractStatus::from_str_strict,
        )?,
        placeholder_diffs,
        diff_lines,
        rollback_preview,
        applied_to_active: get_bool(map, "applied_to_active")?,
        review_status: parse_enum(
            &get_str(map, "review_status")?,
            "review_status",
            ModI18nOverlayDeltaReviewStatus::from_str_strict,
        )?,
        verdict: parse_enum(
            &get_str(map, "verdict")?,
            "verdict",
            ModI18nOverlayDeltaReviewVerdict::from_str_strict,
        )?,
        highest_risk_severity: parse_opt_enum(
            get_opt_str(map, "highest_risk_severity")?,
            "highest_risk_severity",
            ModI18nOverlayDeltaRiskSeverity::from_str_strict,
        )?,
        risk_flags,
        annotations,
        item_digest_blake3: get_str(map, "item_digest_blake3")?,
    })
}

fn decode_decision_state(
    v: &ParsedValue,
) -> Result<ModI18nOverlayDeltaDecisionStateView, ModI18nOverlayDeltaPatchCodecError> {
    let map = expect_map(
        v,
        &[
            "phase",
            "target_entry_id",
            "target_decision",
            "expected_token",
            "initiated_revision",
            "reason",
        ],
    )?;
    Ok(ModI18nOverlayDeltaDecisionStateView {
        phase: parse_enum(
            &get_str(map, "phase")?,
            "phase",
            ModI18nOverlayDeltaReviewPhase::from_str_strict,
        )?,
        target_entry_id: get_opt_str(map, "target_entry_id")?,
        target_decision: parse_opt_enum(
            get_opt_str(map, "target_decision")?,
            "target_decision",
            ModI18nOverlayDeltaDecisionTarget::from_str_strict,
        )?,
        expected_token: get_opt_str(map, "expected_token")?,
        initiated_revision: get_opt_u64(map, "initiated_revision")?,
        reason: get_opt_str(map, "reason")?,
    })
}

fn decode_batch_decision_state(
    v: &ParsedValue,
) -> Result<ModI18nOverlayDeltaBatchDecisionStateView, ModI18nOverlayDeltaPatchCodecError> {
    let map = expect_map(
        v,
        &[
            "phase",
            "target_entry_ids",
            "target_decision",
            "expected_token",
            "initiated_revision",
            "reason",
        ],
    )?;
    let mut target_entry_ids = Vec::new();
    for item in get_array(map, "target_entry_ids")? {
        let ParsedValue::Str(s) = item else {
            return Err(ModI18nOverlayDeltaPatchCodecError::InvalidValue {
                field: "target_entry_ids",
                detail: "expected string element".to_string(),
            });
        };
        target_entry_ids.push(s.clone());
    }
    Ok(ModI18nOverlayDeltaBatchDecisionStateView {
        phase: parse_enum(
            &get_str(map, "phase")?,
            "phase",
            ModI18nOverlayDeltaReviewPhase::from_str_strict,
        )?,
        target_entry_ids,
        target_decision: parse_opt_enum(
            get_opt_str(map, "target_decision")?,
            "target_decision",
            ModI18nOverlayDeltaDecisionTarget::from_str_strict,
        )?,
        expected_token: get_opt_str(map, "expected_token")?,
        initiated_revision: get_opt_u64(map, "initiated_revision")?,
        reason: get_opt_str(map, "reason")?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_batch(patch_id: &str, seq: u64) -> ModI18nOverlayDeltaBatchInput {
        ModI18nOverlayDeltaBatchInput {
            patch_id: patch_id.to_string(),
            snapshot_seq: seq,
            logical_patch_version: 100 + seq,
            base_manifest_id: "manifest.base".to_string(),
            target_manifest_id: "manifest.target".to_string(),
            base_default_locale: "en-US".to_string(),
            target_default_locale: "en-US".to_string(),
            base_manifest_blake3_hex: "base_digest_hex".to_string(),
            expected_base_manifest_blake3_hex: Some("base_digest_hex".to_string()),
            target_manifest_blake3_hex: "target_digest_hex".to_string(),
            payload_blake3_hex: "payload_digest_hex".to_string(),
            content_blake3_hex: "content_digest_hex".to_string(),
            rollback_plan_available: true,
            rollback_digest_blake3: Some("rollback_digest_hex".to_string()),
            applied_to_active: false,
            allow_protected_override: false,
            allow_immutable_override: false,
            approved_protected_namespaces: BTreeSet::new(),
            approved_protected_keys: BTreeSet::new(),
            approved_mods: BTreeSet::new(),
            tags: BTreeSet::from(["spec297".to_string()]),
            metadata: BTreeMap::new(),
        }
    }

    fn sample_entry(
        entry_id: &str,
        patch_id: &str,
        key: &str,
        text: &str,
    ) -> ModI18nOverlayDeltaEntryInput {
        ModI18nOverlayDeltaEntryInput {
            entry_id: entry_id.to_string(),
            patch_id: patch_id.to_string(),
            delta_kind: ModI18nOverlayDeltaKind::Entry,
            op_kind: ModI18nOverlayDeltaOpKind::Modify,
            mod_id: Some("mod.story.pack".to_string()),
            locale: Some("zh-CN".to_string()),
            message_key: Some(key.to_string()),
            policy_target_kind: None,
            effective_lock_policy: ModI18nOverlayLockPolicy::Unlocked,
            base_priority: None,
            target_priority: None,
            base_notes: None,
            target_notes: None,
            base_text: Some("欢迎，{player}".to_string()),
            target_text: Some(text.to_string()),
            base_lock_policy: None,
            target_lock_policy: None,
            base_contract_placeholders: BTreeSet::new(),
            target_contract_placeholders: BTreeSet::new(),
            expected_contract_placeholders: Some(BTreeSet::from(["player".to_string()])),
            override_approved: false,
            precondition_matched: true,
            rollback_supported: true,
            applied_to_active: false,
            initial_review_status: ModI18nOverlayDeltaReviewStatus::Pending,
            extra_risks: Vec::new(),
            initial_annotations: Vec::new(),
        }
    }

    #[test]
    fn placeholder_extraction_handles_escapes_and_rejects_malformed() {
        let extracted = extract_mod_i18n_overlay_placeholders("{{escaped}} {hero_name} {count}")
            .expect("valid placeholders");
        assert_eq!(
            extracted,
            BTreeSet::from(["hero_name".to_string(), "count".to_string()])
        );
        assert!(extract_mod_i18n_overlay_placeholders("broken {unclosed").is_err());
        assert!(extract_mod_i18n_overlay_placeholders("broken {a{b}}").is_err());
        assert!(extract_mod_i18n_overlay_placeholders("broken unmatched}").is_err());
        assert!(extract_mod_i18n_overlay_placeholders("invalid {bad space}").is_err());
    }

    #[test]
    fn placeholder_mismatch_and_lock_policy_block_approval() {
        let batch = sample_batch("patch.01", 1);
        let mut missing_ph = sample_entry("e1", "patch.01", "hud.welcome", "欢迎回来！");
        missing_ph.effective_lock_policy = ModI18nOverlayLockPolicy::Protected;

        let mut vm = ModI18nOverlayDeltaPatchViewModel::new(vec![batch], vec![missing_ph]);
        let snap = vm.snapshot();
        assert_eq!(snap.items.len(), 1);
        let item = &snap.items[0];
        assert_eq!(
            item.placeholder_contract_status,
            ModI18nOverlayPlaceholderContractStatus::Broken
        );
        assert_eq!(item.verdict, ModI18nOverlayDeltaReviewVerdict::Blocked);
        assert!(
            item.risk_flags.iter().any(|r| {
                r.kind == ModI18nOverlayDeltaRiskKind::LockedOverlayMutationUnapproved
            })
        );
        assert!(
            item.risk_flags
                .iter()
                .any(|r| r.kind == ModI18nOverlayDeltaRiskKind::PlaceholderMissing)
        );

        let err = vm
            .dispatch(ModI18nOverlayDeltaPatchAction::BeginDecision {
                entry_id: "e1".to_string(),
                target: ModI18nOverlayDeltaDecisionTarget::Approve,
                reason: "尝试跳过风险批准".to_string(),
            })
            .expect_err("blocked entry must reject approval");
        assert!(matches!(
            err,
            ModI18nOverlayDeltaPatchError::BlockedByRiskFlags { .. }
        ));
    }

    #[test]
    fn json_and_ron_roundtrip_strict_and_reject_tamper_or_float() {
        let batch = sample_batch("patch.02", 2);
        let entry = sample_entry("e1", "patch.02", "hud.welcome", "你好，{player}！");
        let vm = ModI18nOverlayDeltaPatchViewModel::new(vec![batch], vec![entry]);
        let view = vm.snapshot();

        let json = format_mod_i18n_overlay_delta_patch_view_json(&view);
        assert!(!json.contains('\r'));
        let parsed_json =
            parse_mod_i18n_overlay_delta_patch_view_json_strict(&json).expect("valid json");
        assert_eq!(parsed_json, view);

        let ron = format_mod_i18n_overlay_delta_patch_view_ron(&view);
        assert!(!ron.contains('\r'));
        let parsed_ron =
            parse_mod_i18n_overlay_delta_patch_view_ron_strict(&ron).expect("valid ron");
        assert_eq!(parsed_ron, view);

        let tampered = json.replace(&view.view_digest_blake3, "0000deadbeef");
        assert!(matches!(
            parse_mod_i18n_overlay_delta_patch_view_json_strict(&tampered),
            Err(ModI18nOverlayDeltaPatchCodecError::ViewDigestMismatch { .. })
        ));

        let with_float = json.replace("\"view_revision\": 1,", "\"view_revision\": 1.5,");
        assert!(matches!(
            parse_mod_i18n_overlay_delta_patch_view_json_strict(&with_float),
            Err(ModI18nOverlayDeltaPatchCodecError::FloatNotAllowed(_))
        ));
    }
}
