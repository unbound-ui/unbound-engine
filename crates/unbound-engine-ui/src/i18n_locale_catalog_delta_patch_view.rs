//! 多语言文案目录增量补丁审阅与变更批准无头视图模型（Spec #297 UI 轨道）。
//!
//! 职责边界：
//! - 面向 `crates/unbound-engine-assets/src/i18n_locale_catalog_delta_patch.rs` 与
//!   `crates/unbound-engine-persist/src/i18n_locale_catalog_delta_patch_store.rs` 提供纯数据、无头、
//!   确定性的 UI 审阅视图模型与动作状态机；
//! - 零浮点、零墙钟（仅使用单调逻辑序号与版本号）、零非确定性集合迭代（全量 `BTreeMap`/`BTreeSet`）；
//! - 自动执行前置基底摘要漂移、缺失必选 `other` 复数分支、命名占位符缺失/多余/语法错误/类型漂移、
//!   字符宽度/行宽预算超限、锁定或受保护文案越权修改、空译文与非法双向文本控制符等风险检测，
//!   并输出修改前/后结构化文案、复数分支与占位符差异预览；
//! - 支持按语种、变更操作类型、风险等级、审阅状态、复数/占位符契约状态与关键词的多维筛选、
//!   稳定排序、边界安全分页、审阅批注 CRUD，以及单条目/批量两阶段 BLAKE3 令牌审批闸门；
//! - 提供规范 LF JSON / RON / 文本摘要缓冲复用导出（`*_into(&mut String)`）与严格反序列化校验
//!   （拒绝未知字段、重复字段、缺失字段、浮点数、版本不匹配与摘要篡改）。

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};

use unbound_engine_core::{Blake3Hasher, hash_to_hex};

/// 视图快照架构版本号。
pub const I18N_LOCALE_CATALOG_DELTA_VIEW_SCHEMA_VERSION: u32 = 1;
/// 默认每页条目数。
pub const I18N_LOCALE_CATALOG_DELTA_DEFAULT_PAGE_SIZE: usize = 20;
/// 允许的最大每页条目数。
pub const I18N_LOCALE_CATALOG_DELTA_MAX_PAGE_SIZE: usize = 200;

/// 视图模型状态摘要域分隔前缀。
pub const I18N_LOCALE_CATALOG_DELTA_STATE_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-ui/i18n-locale-catalog-delta-patch-state/v1";
/// 视图快照整体摘要域分隔前缀。
pub const I18N_LOCALE_CATALOG_DELTA_VIEW_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-ui/i18n-locale-catalog-delta-patch-view/v1";
/// 单条目摘要域分隔前缀。
pub const I18N_LOCALE_CATALOG_DELTA_ITEM_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-ui/i18n-locale-catalog-delta-patch-item/v1";
/// 批次聚合摘要域分隔前缀。
pub const I18N_LOCALE_CATALOG_DELTA_BATCH_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-ui/i18n-locale-catalog-delta-patch-batch/v1";
/// 差异聚合摘要域分隔前缀。
pub const I18N_LOCALE_CATALOG_DELTA_DIFF_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-ui/i18n-locale-catalog-delta-patch-diff/v1";
/// 单条目两阶段决策确认令牌域分隔前缀。
pub const I18N_LOCALE_CATALOG_DELTA_TOKEN_DOMAIN: &[u8] =
    b"unbound-engine-ui/i18n-locale-catalog-delta-patch-token/v1";
/// 批量两阶段决策确认令牌域分隔前缀。
pub const I18N_LOCALE_CATALOG_DELTA_BATCH_TOKEN_DOMAIN: &[u8] =
    b"unbound-engine-ui/i18n-locale-catalog-delta-patch-batch-token/v1";

/// 文案目录增量操作类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum I18nLocaleCatalogDeltaOpKind {
    Add,
    Modify,
    Remove,
}

impl I18nLocaleCatalogDeltaOpKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Add => "Add",
            Self::Modify => "Modify",
            Self::Remove => "Remove",
        }
    }

    fn from_str(raw: &str) -> Option<Self> {
        match raw {
            "Add" => Some(Self::Add),
            "Modify" => Some(Self::Modify),
            "Remove" => Some(Self::Remove),
            _ => None,
        }
    }
}

/// CLDR 复数规则分支类别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum I18nLocalePluralCategory {
    Zero,
    One,
    Two,
    Few,
    Many,
    Other,
}

impl I18nLocalePluralCategory {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Zero => "Zero",
            Self::One => "One",
            Self::Two => "Two",
            Self::Few => "Few",
            Self::Many => "Many",
            Self::Other => "Other",
        }
    }

    fn from_str(raw: &str) -> Option<Self> {
        match raw {
            "Zero" | "zero" => Some(Self::Zero),
            "One" | "one" => Some(Self::One),
            "Two" | "two" => Some(Self::Two),
            "Few" | "few" => Some(Self::Few),
            "Many" | "many" => Some(Self::Many),
            "Other" | "other" => Some(Self::Other),
            _ => None,
        }
    }
}

/// 命名占位符类型契约。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum I18nLocalePlaceholderType {
    String,
    Integer,
    FixedDecimal,
    Identifier,
}

impl I18nLocalePlaceholderType {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::String => "String",
            Self::Integer => "Integer",
            Self::FixedDecimal => "FixedDecimal",
            Self::Identifier => "Identifier",
        }
    }

    fn from_str(raw: &str) -> Option<Self> {
        match raw {
            "String" => Some(Self::String),
            "Integer" => Some(Self::Integer),
            "FixedDecimal" => Some(Self::FixedDecimal),
            "Identifier" => Some(Self::Identifier),
            _ => None,
        }
    }
}

/// 文案翻译状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum I18nLocaleMessageStatus {
    Draft,
    Reviewed,
    Locked,
    Deprecated,
}

impl I18nLocaleMessageStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Draft => "Draft",
            Self::Reviewed => "Reviewed",
            Self::Locked => "Locked",
            Self::Deprecated => "Deprecated",
        }
    }

    fn from_str(raw: &str) -> Option<Self> {
        match raw {
            "Draft" => Some(Self::Draft),
            "Reviewed" => Some(Self::Reviewed),
            "Locked" => Some(Self::Locked),
            "Deprecated" => Some(Self::Deprecated),
            _ => None,
        }
    }
}

/// 文案保护策略。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum I18nLocaleMessageProtectionPolicy {
    Standard,
    LockContent,
    LockContract,
    Immutable,
}

impl I18nLocaleMessageProtectionPolicy {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Standard => "Standard",
            Self::LockContent => "LockContent",
            Self::LockContract => "LockContract",
            Self::Immutable => "Immutable",
        }
    }

    fn from_str(raw: &str) -> Option<Self> {
        match raw {
            "Standard" => Some(Self::Standard),
            "LockContent" => Some(Self::LockContent),
            "LockContract" => Some(Self::LockContract),
            "Immutable" => Some(Self::Immutable),
            _ => None,
        }
    }
}

/// 复数与占位符契约健康状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum I18nLocaleContractStatus {
    Valid,
    Warning,
    Violated,
}

impl I18nLocaleContractStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Valid => "Valid",
            Self::Warning => "Warning",
            Self::Violated => "Violated",
        }
    }

    fn from_str(raw: &str) -> Option<Self> {
        match raw {
            "Valid" => Some(Self::Valid),
            "Warning" => Some(Self::Warning),
            "Violated" => Some(Self::Violated),
            _ => None,
        }
    }
}

/// 风险严重度等级。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum I18nLocaleCatalogDeltaRiskSeverity {
    Info,
    Warning,
    Blocking,
}

impl I18nLocaleCatalogDeltaRiskSeverity {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "Info",
            Self::Warning => "Warning",
            Self::Blocking => "Blocking",
        }
    }

    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::Info => 1,
            Self::Warning => 2,
            Self::Blocking => 3,
        }
    }

    fn from_str(raw: &str) -> Option<Self> {
        match raw {
            "Info" => Some(Self::Info),
            "Warning" => Some(Self::Warning),
            "Blocking" => Some(Self::Blocking),
            _ => None,
        }
    }
}

/// 自动/外部检测风险类别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum I18nLocaleCatalogDeltaRiskKind {
    BaseDigestMismatch,
    OrphanOrDuplicateAnchor,
    MissingPluralOtherBranch,
    PlaceholderMissing,
    PlaceholderUnexpected,
    PlaceholderTypeDrift,
    CharWidthBudgetExceeded,
    LockedMessageProtectionViolation,
    EmptyTranslationText,
    IllegalBidiControlChar,
    MissingRollbackPlan,
    LocaleOrFallbackChanged,
    Custom,
}

impl I18nLocaleCatalogDeltaRiskKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BaseDigestMismatch => "BaseDigestMismatch",
            Self::OrphanOrDuplicateAnchor => "OrphanOrDuplicateAnchor",
            Self::MissingPluralOtherBranch => "MissingPluralOtherBranch",
            Self::PlaceholderMissing => "PlaceholderMissing",
            Self::PlaceholderUnexpected => "PlaceholderUnexpected",
            Self::PlaceholderTypeDrift => "PlaceholderTypeDrift",
            Self::CharWidthBudgetExceeded => "CharWidthBudgetExceeded",
            Self::LockedMessageProtectionViolation => "LockedMessageProtectionViolation",
            Self::EmptyTranslationText => "EmptyTranslationText",
            Self::IllegalBidiControlChar => "IllegalBidiControlChar",
            Self::MissingRollbackPlan => "MissingRollbackPlan",
            Self::LocaleOrFallbackChanged => "LocaleOrFallbackChanged",
            Self::Custom => "Custom",
        }
    }

    fn from_str(raw: &str) -> Option<Self> {
        match raw {
            "BaseDigestMismatch" => Some(Self::BaseDigestMismatch),
            "OrphanOrDuplicateAnchor" => Some(Self::OrphanOrDuplicateAnchor),
            "MissingPluralOtherBranch" => Some(Self::MissingPluralOtherBranch),
            "PlaceholderMissing" => Some(Self::PlaceholderMissing),
            "PlaceholderUnexpected" => Some(Self::PlaceholderUnexpected),
            "PlaceholderTypeDrift" => Some(Self::PlaceholderTypeDrift),
            "CharWidthBudgetExceeded" => Some(Self::CharWidthBudgetExceeded),
            "LockedMessageProtectionViolation" => Some(Self::LockedMessageProtectionViolation),
            "EmptyTranslationText" => Some(Self::EmptyTranslationText),
            "IllegalBidiControlChar" => Some(Self::IllegalBidiControlChar),
            "MissingRollbackPlan" => Some(Self::MissingRollbackPlan),
            "LocaleOrFallbackChanged" => Some(Self::LocaleOrFallbackChanged),
            "Custom" => Some(Self::Custom),
            _ => None,
        }
    }

    #[must_use]
    const fn is_contract_kind(self) -> bool {
        matches!(
            self,
            Self::MissingPluralOtherBranch
                | Self::PlaceholderMissing
                | Self::PlaceholderUnexpected
                | Self::PlaceholderTypeDrift
        )
    }
}

/// 审阅条目当前状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum I18nLocaleCatalogDeltaReviewStatus {
    Pending,
    Approved,
    Rejected,
    Deferred,
    RolledBack,
}

impl I18nLocaleCatalogDeltaReviewStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "Pending",
            Self::Approved => "Approved",
            Self::Rejected => "Rejected",
            Self::Deferred => "Deferred",
            Self::RolledBack => "RolledBack",
        }
    }

    fn from_str(raw: &str) -> Option<Self> {
        match raw {
            "Pending" => Some(Self::Pending),
            "Approved" => Some(Self::Approved),
            "Rejected" => Some(Self::Rejected),
            "Deferred" => Some(Self::Deferred),
            "RolledBack" => Some(Self::RolledBack),
            _ => None,
        }
    }
}

/// 审阅就绪结论。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum I18nLocaleCatalogDeltaReviewVerdict {
    Ready,
    ReadyWithWarnings,
    Blocked,
}

impl I18nLocaleCatalogDeltaReviewVerdict {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ready => "Ready",
            Self::ReadyWithWarnings => "ReadyWithWarnings",
            Self::Blocked => "Blocked",
        }
    }

    fn from_str(raw: &str) -> Option<Self> {
        match raw {
            "Ready" => Some(Self::Ready),
            "ReadyWithWarnings" => Some(Self::ReadyWithWarnings),
            "Blocked" => Some(Self::Blocked),
            _ => None,
        }
    }
}

/// 两阶段决策目标动作。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum I18nLocaleCatalogDeltaDecisionTarget {
    Approve,
    Reject,
    Defer,
    Rollback,
}

impl I18nLocaleCatalogDeltaDecisionTarget {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Approve => "Approve",
            Self::Reject => "Reject",
            Self::Defer => "Defer",
            Self::Rollback => "Rollback",
        }
    }

    fn from_str(raw: &str) -> Option<Self> {
        match raw {
            "Approve" => Some(Self::Approve),
            "Reject" => Some(Self::Reject),
            "Defer" => Some(Self::Defer),
            "Rollback" => Some(Self::Rollback),
            _ => None,
        }
    }

    #[must_use]
    const fn to_review_status(self) -> I18nLocaleCatalogDeltaReviewStatus {
        match self {
            Self::Approve => I18nLocaleCatalogDeltaReviewStatus::Approved,
            Self::Reject => I18nLocaleCatalogDeltaReviewStatus::Rejected,
            Self::Defer => I18nLocaleCatalogDeltaReviewStatus::Deferred,
            Self::Rollback => I18nLocaleCatalogDeltaReviewStatus::RolledBack,
        }
    }

    #[must_use]
    const fn to_completed_phase(self) -> I18nLocaleCatalogDeltaReviewPhase {
        match self {
            Self::Approve => I18nLocaleCatalogDeltaReviewPhase::Approved,
            Self::Reject => I18nLocaleCatalogDeltaReviewPhase::Rejected,
            Self::Defer => I18nLocaleCatalogDeltaReviewPhase::Deferred,
            Self::Rollback => I18nLocaleCatalogDeltaReviewPhase::RolledBack,
        }
    }
}

/// 两阶段决策状态机阶段。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum I18nLocaleCatalogDeltaReviewPhase {
    Idle,
    Previewed,
    AwaitingConfirmation,
    Approved,
    Rejected,
    Deferred,
    RolledBack,
}

impl I18nLocaleCatalogDeltaReviewPhase {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "Idle",
            Self::Previewed => "Previewed",
            Self::AwaitingConfirmation => "AwaitingConfirmation",
            Self::Approved => "Approved",
            Self::Rejected => "Rejected",
            Self::Deferred => "Deferred",
            Self::RolledBack => "RolledBack",
        }
    }

    fn from_str(raw: &str) -> Option<Self> {
        match raw {
            "Idle" => Some(Self::Idle),
            "Previewed" => Some(Self::Previewed),
            "AwaitingConfirmation" => Some(Self::AwaitingConfirmation),
            "Approved" => Some(Self::Approved),
            "Rejected" => Some(Self::Rejected),
            "Deferred" => Some(Self::Deferred),
            "RolledBack" => Some(Self::RolledBack),
            _ => None,
        }
    }
}

/// 稳定排序策略。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum I18nLocaleCatalogDeltaSortOrder {
    #[default]
    RiskDescThenKeyAsc,
    IdAsc,
    LocaleAscThenKeyAsc,
    MessageKeyAscThenLocaleAsc,
    CharDeltaAbsDescThenIdAsc,
    BatchSeqAscThenIdAsc,
}

impl I18nLocaleCatalogDeltaSortOrder {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RiskDescThenKeyAsc => "RiskDescThenKeyAsc",
            Self::IdAsc => "IdAsc",
            Self::LocaleAscThenKeyAsc => "LocaleAscThenKeyAsc",
            Self::MessageKeyAscThenLocaleAsc => "MessageKeyAscThenLocaleAsc",
            Self::CharDeltaAbsDescThenIdAsc => "CharDeltaAbsDescThenIdAsc",
            Self::BatchSeqAscThenIdAsc => "BatchSeqAscThenIdAsc",
        }
    }

    fn from_str(raw: &str) -> Option<Self> {
        match raw {
            "RiskDescThenKeyAsc" => Some(Self::RiskDescThenKeyAsc),
            "IdAsc" => Some(Self::IdAsc),
            "LocaleAscThenKeyAsc" => Some(Self::LocaleAscThenKeyAsc),
            "MessageKeyAscThenLocaleAsc" => Some(Self::MessageKeyAscThenLocaleAsc),
            "CharDeltaAbsDescThenIdAsc" => Some(Self::CharDeltaAbsDescThenIdAsc),
            "BatchSeqAscThenIdAsc" => Some(Self::BatchSeqAscThenIdAsc),
            _ => None,
        }
    }
}

/// 补丁批次输入模型（与持久化存储层 `LocaleCatalogDeltaPatchSnapshot` 对齐）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nLocaleCatalogDeltaBatchInput {
    pub batch_id: String,
    pub catalog_id: String,
    pub base_locale: String,
    pub target_locale: String,
    pub base_fallback_locale: String,
    pub target_fallback_locale: String,
    pub logical_patch_version: u64,
    pub snapshot_seq: u64,
    pub base_manifest_digest_blake3: String,
    pub expected_base_manifest_digest_blake3: Option<String>,
    pub target_manifest_digest_blake3: String,
    pub patch_digest_blake3: String,
    pub rollback_plan_available: bool,
    pub rollback_digest_blake3: Option<String>,
    pub applied_to_active: bool,
    pub tags: BTreeSet<String>,
    pub notes: String,
}

/// 外部/自定义风险输入。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nLocaleCatalogDeltaRiskInput {
    pub risk_id: String,
    pub kind: I18nLocaleCatalogDeltaRiskKind,
    pub severity: I18nLocaleCatalogDeltaRiskSeverity,
    pub code: String,
    pub detail: String,
    pub resolved: bool,
}

/// 审阅批注输入。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nLocaleCatalogDeltaAnnotationInput {
    pub annotation_id: String,
    pub author: String,
    pub logical_tick: u64,
    pub body: String,
    pub linked_risk_code: Option<String>,
}

/// 单条多语言文案增量补丁条目输入。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nLocaleCatalogDeltaEntryInput {
    pub entry_id: String,
    pub batch_id: String,
    pub locale: String,
    pub message_key: String,
    pub op_kind: I18nLocaleCatalogDeltaOpKind,
    pub previous_default_text: Option<String>,
    pub next_default_text: Option<String>,
    pub previous_plural_forms: BTreeMap<I18nLocalePluralCategory, String>,
    pub next_plural_forms: BTreeMap<I18nLocalePluralCategory, String>,
    pub previous_placeholders: BTreeMap<String, I18nLocalePlaceholderType>,
    pub next_placeholders: BTreeMap<String, I18nLocalePlaceholderType>,
    pub max_char_width: Option<u32>,
    pub previous_status: Option<I18nLocaleMessageStatus>,
    pub next_status: Option<I18nLocaleMessageStatus>,
    pub previous_protection_policy: Option<I18nLocaleMessageProtectionPolicy>,
    pub next_protection_policy: Option<I18nLocaleMessageProtectionPolicy>,
    pub locked_mutation_approved: bool,
    pub placeholder_drift_approved: bool,
    pub precondition_matched: bool,
    pub rollback_supported: bool,
    pub applied_to_active: bool,
    pub initial_review_status: I18nLocaleCatalogDeltaReviewStatus,
    pub extra_risks: Vec<I18nLocaleCatalogDeltaRiskInput>,
    pub initial_annotations: Vec<I18nLocaleCatalogDeltaAnnotationInput>,
}

/// 多维筛选条件。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct I18nLocaleCatalogDeltaFilter {
    pub batch_id: Option<String>,
    pub locale: Option<String>,
    pub op_kind: Option<I18nLocaleCatalogDeltaOpKind>,
    pub protection_policy: Option<I18nLocaleMessageProtectionPolicy>,
    pub review_status: Option<I18nLocaleCatalogDeltaReviewStatus>,
    pub min_risk_severity: Option<I18nLocaleCatalogDeltaRiskSeverity>,
    pub contract_status: Option<I18nLocaleContractStatus>,
    pub issues_only: bool,
    pub rollback_capable_only: bool,
    pub keyword: String,
}

/// 确定性分页元信息。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct I18nLocaleCatalogDeltaPagination {
    pub page_index: usize,
    pub page_size: usize,
    pub total_matching_items: usize,
    pub total_pages: usize,
    pub has_prev_page: bool,
    pub has_next_page: bool,
}

/// 风险标记视图。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nLocaleCatalogDeltaRiskFlagView {
    pub risk_id: String,
    pub kind: I18nLocaleCatalogDeltaRiskKind,
    pub severity: I18nLocaleCatalogDeltaRiskSeverity,
    pub code: String,
    pub detail: String,
    pub resolved: bool,
    pub auto_detected: bool,
}

/// 审阅批注视图。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nLocaleCatalogDeltaAnnotationView {
    pub annotation_id: String,
    pub author: String,
    pub logical_tick: u64,
    pub body: String,
    pub linked_risk_code: Option<String>,
}

/// 复数分支差异预览条目。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nLocalePluralDiffView {
    pub category: I18nLocalePluralCategory,
    pub op_kind: I18nLocaleCatalogDeltaOpKind,
    pub previous_text: Option<String>,
    pub next_text: Option<String>,
}

/// 占位符契约差异预览条目。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nLocalePlaceholderDiffView {
    pub placeholder_name: String,
    pub op_kind: I18nLocaleCatalogDeltaOpKind,
    pub previous_type: Option<I18nLocalePlaceholderType>,
    pub next_type: Option<I18nLocalePlaceholderType>,
}

/// 单条多语言文案补丁条目视图。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nLocaleCatalogDeltaPatchItemView {
    pub entry_id: String,
    pub batch_id: String,
    pub batch_snapshot_seq: u64,
    pub locale: String,
    pub message_key: String,
    pub op_kind: I18nLocaleCatalogDeltaOpKind,
    pub previous_default_text: Option<String>,
    pub next_default_text: Option<String>,
    pub default_text_char_delta: i64,
    pub max_observed_char_width: u32,
    pub max_char_width: Option<u32>,
    pub previous_plural_count: usize,
    pub next_plural_count: usize,
    pub plural_diffs: Vec<I18nLocalePluralDiffView>,
    pub placeholder_diffs: Vec<I18nLocalePlaceholderDiffView>,
    pub diff_preview_summary: String,
    pub previous_status: Option<I18nLocaleMessageStatus>,
    pub next_status: Option<I18nLocaleMessageStatus>,
    pub previous_protection_policy: Option<I18nLocaleMessageProtectionPolicy>,
    pub next_protection_policy: Option<I18nLocaleMessageProtectionPolicy>,
    pub contract_status: I18nLocaleContractStatus,
    pub precondition_matched: bool,
    pub rollback_supported: bool,
    pub applied_to_active: bool,
    pub review_status: I18nLocaleCatalogDeltaReviewStatus,
    pub verdict: I18nLocaleCatalogDeltaReviewVerdict,
    pub approve_allowed: bool,
    pub rollback_allowed: bool,
    pub unresolved_blocking_count: usize,
    pub unresolved_warning_count: usize,
    pub unresolved_info_count: usize,
    pub risk_flags: Vec<I18nLocaleCatalogDeltaRiskFlagView>,
    pub annotations: Vec<I18nLocaleCatalogDeltaAnnotationView>,
    pub item_digest_blake3: String,
}

/// 批次聚合摘要视图。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nLocaleCatalogDeltaBatchSummaryView {
    pub batch_id: String,
    pub catalog_id: String,
    pub base_locale: String,
    pub target_locale: String,
    pub base_fallback_locale: String,
    pub target_fallback_locale: String,
    pub logical_patch_version: u64,
    pub snapshot_seq: u64,
    pub base_manifest_digest_blake3: String,
    pub expected_base_manifest_digest_blake3: Option<String>,
    pub base_digest_matched: bool,
    pub target_manifest_digest_blake3: String,
    pub patch_digest_blake3: String,
    pub rollback_plan_available: bool,
    pub rollback_digest_blake3: Option<String>,
    pub applied_to_active: bool,
    pub total_entries: usize,
    pub add_count: usize,
    pub modify_count: usize,
    pub remove_count: usize,
    pub pending_count: usize,
    pub approved_count: usize,
    pub rejected_count: usize,
    pub deferred_count: usize,
    pub rolled_back_count: usize,
    pub contract_violated_count: usize,
    pub unresolved_blocking_count: usize,
    pub unresolved_warning_count: usize,
    pub affected_locales: Vec<String>,
    pub tags: Vec<String>,
    pub notes: String,
    pub verdict: I18nLocaleCatalogDeltaReviewVerdict,
    pub batch_digest_blake3: String,
}

/// 差异聚合摘要视图。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nLocaleCatalogDeltaDiffSummaryView {
    pub add_count: usize,
    pub modify_count: usize,
    pub remove_count: usize,
    pub plural_branch_changes: usize,
    pub placeholder_contract_changes: usize,
    pub net_default_char_delta: i64,
    pub protected_entries_touched: usize,
    pub width_budget_exceeded_count: usize,
    pub bidi_violation_count: usize,
    pub rollback_ready_count: usize,
    pub diff_digest_blake3: String,
}

/// 单条目两阶段决策状态视图。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nLocaleCatalogDeltaDecisionStateView {
    pub phase: I18nLocaleCatalogDeltaReviewPhase,
    pub entry_id: Option<String>,
    pub target: Option<I18nLocaleCatalogDeltaDecisionTarget>,
    pub reason: Option<String>,
    pub confirmation_token: Option<String>,
    pub last_completed_entry_id: Option<String>,
    pub last_completed_target: Option<I18nLocaleCatalogDeltaDecisionTarget>,
}

/// 批量两阶段决策状态视图。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nLocaleCatalogDeltaBatchDecisionStateView {
    pub phase: I18nLocaleCatalogDeltaReviewPhase,
    pub entry_ids: Vec<String>,
    pub target: Option<I18nLocaleCatalogDeltaDecisionTarget>,
    pub reason: Option<String>,
    pub confirmation_token: Option<String>,
    pub last_completed_count: usize,
    pub last_completed_target: Option<I18nLocaleCatalogDeltaDecisionTarget>,
}

/// 顶层全局汇总统计。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nLocaleCatalogDeltaPatchSummary {
    pub total_batches: usize,
    pub total_entries: usize,
    pub matching_entries: usize,
    pub overall_verdict: I18nLocaleCatalogDeltaReviewVerdict,
    pub verdict_ready_count: usize,
    pub verdict_warning_count: usize,
    pub verdict_blocked_count: usize,
    pub pending_count: usize,
    pub approved_count: usize,
    pub rejected_count: usize,
    pub deferred_count: usize,
    pub rolled_back_count: usize,
    pub contract_valid_count: usize,
    pub contract_warning_count: usize,
    pub contract_violated_count: usize,
    pub unresolved_blocking_total: usize,
    pub unresolved_warning_total: usize,
    pub unresolved_info_total: usize,
    pub annotation_total: usize,
}

/// 完整不可变视图快照。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nLocaleCatalogDeltaPatchView {
    pub schema_version: u32,
    pub view_revision: u64,
    pub state_digest_blake3: String,
    pub filter: I18nLocaleCatalogDeltaFilter,
    pub sort_order: I18nLocaleCatalogDeltaSortOrder,
    pub pagination: I18nLocaleCatalogDeltaPagination,
    pub summary: I18nLocaleCatalogDeltaPatchSummary,
    pub diff_summary: I18nLocaleCatalogDeltaDiffSummaryView,
    pub batches: Vec<I18nLocaleCatalogDeltaBatchSummaryView>,
    pub items: Vec<I18nLocaleCatalogDeltaPatchItemView>,
    pub selected_entry_id: Option<String>,
    pub selected_detail: Option<I18nLocaleCatalogDeltaPatchItemView>,
    pub decision_state: I18nLocaleCatalogDeltaDecisionStateView,
    pub batch_decision_state: I18nLocaleCatalogDeltaBatchDecisionStateView,
    pub view_digest_blake3: String,
}

/// UI 派发动作。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum I18nLocaleCatalogDeltaPatchAction {
    SetFilter {
        filter: I18nLocaleCatalogDeltaFilter,
    },
    ResetFilter,
    SetSortOrder {
        sort_order: I18nLocaleCatalogDeltaSortOrder,
    },
    SetPagination {
        page_index: usize,
        page_size: usize,
    },
    SelectEntry {
        entry_id: Option<String>,
    },
    UpsertAnnotation {
        entry_id: String,
        annotation: I18nLocaleCatalogDeltaAnnotationInput,
    },
    RemoveAnnotation {
        entry_id: String,
        annotation_id: String,
    },
    SetRiskResolved {
        entry_id: String,
        risk_id: String,
        resolved: bool,
    },
    PreviewDecision {
        entry_id: String,
        target: I18nLocaleCatalogDeltaDecisionTarget,
        reason: Option<String>,
    },
    RequestConfirmation,
    ConfirmDecision {
        confirmation_token: String,
    },
    CancelDecision,
    PreviewBatchDecision {
        entry_ids: Vec<String>,
        target: I18nLocaleCatalogDeltaDecisionTarget,
        reason: Option<String>,
    },
    RequestBatchConfirmation,
    ConfirmBatchDecision {
        confirmation_token: String,
    },
    CancelBatchDecision,
}

/// 向宿主/持久化层发出的确定性副作用意图。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum I18nLocaleCatalogDeltaPatchIntent {
    CommitDecision {
        entry_id: String,
        batch_id: String,
        locale: String,
        message_key: String,
        decision: I18nLocaleCatalogDeltaDecisionTarget,
        reason: Option<String>,
        item_digest_blake3: String,
        confirmation_token: String,
        view_revision: u64,
    },
    CommitBatchDecision {
        entry_ids: Vec<String>,
        decision: I18nLocaleCatalogDeltaDecisionTarget,
        reason: Option<String>,
        confirmation_token: String,
        view_revision: u64,
    },
}

/// 动作执行回执。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nLocaleCatalogDeltaPatchActionOutcome {
    pub view_revision: u64,
    pub phase: I18nLocaleCatalogDeltaReviewPhase,
    pub batch_phase: I18nLocaleCatalogDeltaReviewPhase,
    pub confirmation_token: Option<String>,
    pub batch_confirmation_token: Option<String>,
    pub emitted_intent: Option<I18nLocaleCatalogDeltaPatchIntent>,
}

/// 视图模型错误类型。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum I18nLocaleCatalogDeltaPatchError {
    EntryNotFound {
        entry_id: String,
    },
    RiskNotFound {
        entry_id: String,
        risk_id: String,
    },
    AnnotationNotFound {
        entry_id: String,
        annotation_id: String,
    },
    InvalidAnnotation {
        reason: String,
    },
    InvalidPagination {
        page_size: usize,
    },
    EmptyBatchSelection,
    ApproveBlocked {
        entry_id: String,
        unresolved_blocking_count: usize,
    },
    RollbackNotAvailable {
        entry_id: String,
    },
    InvalidPhaseTransition {
        expected: &'static str,
        actual: I18nLocaleCatalogDeltaReviewPhase,
    },
    InvalidConfirmationToken {
        expected: String,
        provided: String,
    },
}

impl fmt::Display for I18nLocaleCatalogDeltaPatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EntryNotFound { entry_id } => write!(f, "entry not found: {entry_id}"),
            Self::RiskNotFound { entry_id, risk_id } => {
                write!(f, "risk not found: {risk_id} on entry {entry_id}")
            }
            Self::AnnotationNotFound {
                entry_id,
                annotation_id,
            } => write!(
                f,
                "annotation not found: {annotation_id} on entry {entry_id}"
            ),
            Self::InvalidAnnotation { reason } => write!(f, "invalid annotation: {reason}"),
            Self::InvalidPagination { page_size } => write!(
                f,
                "invalid pagination page_size={page_size} (expected 1..={I18N_LOCALE_CATALOG_DELTA_MAX_PAGE_SIZE})"
            ),
            Self::EmptyBatchSelection => write!(f, "batch decision requires at least one entry"),
            Self::ApproveBlocked {
                entry_id,
                unresolved_blocking_count,
            } => write!(
                f,
                "approve blocked for {entry_id}: {unresolved_blocking_count} unresolved blocking risk(s)"
            ),
            Self::RollbackNotAvailable { entry_id } => {
                write!(f, "rollback is not available for entry {entry_id}")
            }
            Self::InvalidPhaseTransition { expected, actual } => write!(
                f,
                "invalid phase transition: expected {expected}, actual {}",
                actual.as_str()
            ),
            Self::InvalidConfirmationToken { expected, provided } => write!(
                f,
                "confirmation token mismatch: expected {expected}, provided {provided}"
            ),
        }
    }
}

impl std::error::Error for I18nLocaleCatalogDeltaPatchError {}

/// 严格 JSON/RON 编解码与防篡改校验错误。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum I18nLocaleCatalogDeltaPatchCodecError {
    Syntax {
        offset: usize,
        message: String,
    },
    FloatForbidden {
        offset: usize,
    },
    UnknownField {
        struct_name: &'static str,
        field: String,
    },
    DuplicateField {
        struct_name: &'static str,
        field: String,
    },
    MissingField {
        struct_name: &'static str,
        field: &'static str,
    },
    InvalidValue {
        field: String,
        message: String,
    },
    UnsupportedSchemaVersion {
        found: u32,
        expected: u32,
    },
    DigestMismatch {
        expected: String,
        found: String,
    },
}

impl fmt::Display for I18nLocaleCatalogDeltaPatchCodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Syntax { offset, message } => {
                write!(f, "syntax error at byte {offset}: {message}")
            }
            Self::FloatForbidden { offset } => {
                write!(f, "floating-point literal forbidden at byte {offset}")
            }
            Self::UnknownField { struct_name, field } => {
                write!(f, "unknown field `{field}` in {struct_name}")
            }
            Self::DuplicateField { struct_name, field } => {
                write!(f, "duplicate field `{field}` in {struct_name}")
            }
            Self::MissingField { struct_name, field } => {
                write!(f, "missing required field `{field}` in {struct_name}")
            }
            Self::InvalidValue { field, message } => {
                write!(f, "invalid value for `{field}`: {message}")
            }
            Self::UnsupportedSchemaVersion { found, expected } => write!(
                f,
                "unsupported schema version {found} (expected {expected})"
            ),
            Self::DigestMismatch { expected, found } => {
                write!(
                    f,
                    "view digest mismatch: expected {expected}, found {found}"
                )
            }
        }
    }
}

impl std::error::Error for I18nLocaleCatalogDeltaPatchCodecError {}

#[derive(Debug, Clone)]
struct BatchRecord {
    batch_id: String,
    catalog_id: String,
    base_locale: String,
    target_locale: String,
    base_fallback_locale: String,
    target_fallback_locale: String,
    logical_patch_version: u64,
    snapshot_seq: u64,
    base_manifest_digest_blake3: String,
    expected_base_manifest_digest_blake3: Option<String>,
    target_manifest_digest_blake3: String,
    patch_digest_blake3: String,
    rollback_plan_available: bool,
    rollback_digest_blake3: Option<String>,
    applied_to_active: bool,
    tags: BTreeSet<String>,
    notes: String,
}

#[derive(Debug, Clone)]
struct EntryRecord {
    entry_id: String,
    batch_id: String,
    locale: String,
    message_key: String,
    op_kind: I18nLocaleCatalogDeltaOpKind,
    previous_default_text: Option<String>,
    next_default_text: Option<String>,
    previous_plural_forms: BTreeMap<I18nLocalePluralCategory, String>,
    next_plural_forms: BTreeMap<I18nLocalePluralCategory, String>,
    previous_placeholders: BTreeMap<String, I18nLocalePlaceholderType>,
    next_placeholders: BTreeMap<String, I18nLocalePlaceholderType>,
    max_char_width: Option<u32>,
    previous_status: Option<I18nLocaleMessageStatus>,
    next_status: Option<I18nLocaleMessageStatus>,
    previous_protection_policy: Option<I18nLocaleMessageProtectionPolicy>,
    next_protection_policy: Option<I18nLocaleMessageProtectionPolicy>,
    locked_mutation_approved: bool,
    placeholder_drift_approved: bool,
    precondition_matched: bool,
    rollback_supported: bool,
    applied_to_active: bool,
    review_status: I18nLocaleCatalogDeltaReviewStatus,
    risk_flags: BTreeMap<String, I18nLocaleCatalogDeltaRiskFlagView>,
    annotations: BTreeMap<String, I18nLocaleCatalogDeltaAnnotationView>,
}

/// 多语言文案目录增量补丁审阅与变更批准无头视图模型。
#[derive(Debug, Clone)]
pub struct I18nLocaleCatalogDeltaPatchViewModel {
    batches: BTreeMap<String, BatchRecord>,
    entries: BTreeMap<String, EntryRecord>,
    filter: I18nLocaleCatalogDeltaFilter,
    sort_order: I18nLocaleCatalogDeltaSortOrder,
    page_index: usize,
    page_size: usize,
    selected_entry_id: Option<String>,
    decision_state: I18nLocaleCatalogDeltaDecisionStateView,
    batch_decision_state: I18nLocaleCatalogDeltaBatchDecisionStateView,
    view_revision: u64,
    pending_intents: Vec<I18nLocaleCatalogDeltaPatchIntent>,
}

impl I18nLocaleCatalogDeltaPatchViewModel {
    /// 构造确定性无头视图模型并自动运行多语言文案目录风险与契约检测。
    #[must_use]
    pub fn new(
        batches: Vec<I18nLocaleCatalogDeltaBatchInput>,
        entries: Vec<I18nLocaleCatalogDeltaEntryInput>,
    ) -> Self {
        let mut batch_map = BTreeMap::new();
        for b in batches {
            let batch_id = b.batch_id.trim().to_owned();
            if batch_id.is_empty() {
                continue;
            }
            let normalized_tags: BTreeSet<String> = b
                .tags
                .into_iter()
                .map(|t| t.trim().to_owned())
                .filter(|t| !t.is_empty())
                .collect();
            batch_map.insert(
                batch_id.clone(),
                BatchRecord {
                    batch_id,
                    catalog_id: b.catalog_id.trim().to_owned(),
                    base_locale: canonical_locale_tag(&b.base_locale),
                    target_locale: canonical_locale_tag(&b.target_locale),
                    base_fallback_locale: canonical_locale_tag(&b.base_fallback_locale),
                    target_fallback_locale: canonical_locale_tag(&b.target_fallback_locale),
                    logical_patch_version: b.logical_patch_version,
                    snapshot_seq: b.snapshot_seq,
                    base_manifest_digest_blake3: b.base_manifest_digest_blake3.trim().to_owned(),
                    expected_base_manifest_digest_blake3: b
                        .expected_base_manifest_digest_blake3
                        .map(|s| s.trim().to_owned())
                        .filter(|s| !s.is_empty()),
                    target_manifest_digest_blake3: b
                        .target_manifest_digest_blake3
                        .trim()
                        .to_owned(),
                    patch_digest_blake3: b.patch_digest_blake3.trim().to_owned(),
                    rollback_plan_available: b.rollback_plan_available,
                    rollback_digest_blake3: b
                        .rollback_digest_blake3
                        .map(|s| s.trim().to_owned())
                        .filter(|s| !s.is_empty()),
                    applied_to_active: b.applied_to_active,
                    tags: normalized_tags,
                    notes: b.notes.trim().to_owned(),
                },
            );
        }

        let mut entry_map = BTreeMap::new();
        for e in entries {
            let entry_id = e.entry_id.trim().to_owned();
            if entry_id.is_empty() {
                continue;
            }
            let batch_id = e.batch_id.trim().to_owned();
            let locale = canonical_locale_tag(&e.locale);
            let message_key = e.message_key.trim().to_owned();

            let mut risk_flags = BTreeMap::new();
            for r in e.extra_risks {
                let risk_id = r.risk_id.trim().to_owned();
                if risk_id.is_empty() {
                    continue;
                }
                risk_flags.insert(
                    risk_id.clone(),
                    I18nLocaleCatalogDeltaRiskFlagView {
                        risk_id,
                        kind: r.kind,
                        severity: r.severity,
                        code: r.code.trim().to_owned(),
                        detail: r.detail.trim().to_owned(),
                        resolved: r.resolved,
                        auto_detected: false,
                    },
                );
            }

            let mut annotations = BTreeMap::new();
            for a in e.initial_annotations {
                let ann_id = a.annotation_id.trim().to_owned();
                let author = a.author.trim().to_owned();
                let body = a.body.trim().to_owned();
                if ann_id.is_empty() || author.is_empty() || body.is_empty() {
                    continue;
                }
                annotations.insert(
                    ann_id.clone(),
                    I18nLocaleCatalogDeltaAnnotationView {
                        annotation_id: ann_id,
                        author,
                        logical_tick: a.logical_tick,
                        body,
                        linked_risk_code: a
                            .linked_risk_code
                            .map(|c| c.trim().to_owned())
                            .filter(|c| !c.is_empty()),
                    },
                );
            }

            entry_map.insert(
                entry_id.clone(),
                EntryRecord {
                    entry_id,
                    batch_id,
                    locale,
                    message_key,
                    op_kind: e.op_kind,
                    previous_default_text: e.previous_default_text,
                    next_default_text: e.next_default_text,
                    previous_plural_forms: e.previous_plural_forms,
                    next_plural_forms: e.next_plural_forms,
                    previous_placeholders: e.previous_placeholders,
                    next_placeholders: e.next_placeholders,
                    max_char_width: e.max_char_width,
                    previous_status: e.previous_status,
                    next_status: e.next_status,
                    previous_protection_policy: e.previous_protection_policy,
                    next_protection_policy: e.next_protection_policy,
                    locked_mutation_approved: e.locked_mutation_approved,
                    placeholder_drift_approved: e.placeholder_drift_approved,
                    precondition_matched: e.precondition_matched,
                    rollback_supported: e.rollback_supported,
                    applied_to_active: e.applied_to_active,
                    review_status: e.initial_review_status,
                    risk_flags,
                    annotations,
                },
            );
        }

        detect_and_attach_auto_risks(&batch_map, &mut entry_map);

        let selected_entry_id = entry_map.keys().next().cloned();
        Self {
            batches: batch_map,
            entries: entry_map,
            filter: I18nLocaleCatalogDeltaFilter::default(),
            sort_order: I18nLocaleCatalogDeltaSortOrder::default(),
            page_index: 0,
            page_size: I18N_LOCALE_CATALOG_DELTA_DEFAULT_PAGE_SIZE,
            selected_entry_id,
            decision_state: I18nLocaleCatalogDeltaDecisionStateView {
                phase: I18nLocaleCatalogDeltaReviewPhase::Idle,
                entry_id: None,
                target: None,
                reason: None,
                confirmation_token: None,
                last_completed_entry_id: None,
                last_completed_target: None,
            },
            batch_decision_state: I18nLocaleCatalogDeltaBatchDecisionStateView {
                phase: I18nLocaleCatalogDeltaReviewPhase::Idle,
                entry_ids: Vec::new(),
                target: None,
                reason: None,
                confirmation_token: None,
                last_completed_count: 0,
                last_completed_target: None,
            },
            view_revision: 0,
            pending_intents: Vec::new(),
        }
    }

    /// 当前单调递增的逻辑视图修订号。
    #[must_use]
    pub const fn view_revision(&self) -> u64 {
        self.view_revision
    }

    /// 尚未消费的待提交意图列表。
    #[must_use]
    pub fn pending_intents(&self) -> &[I18nLocaleCatalogDeltaPatchIntent] {
        &self.pending_intents
    }

    /// 取出并清空待提交意图列表。
    pub fn drain_pending_intents(&mut self) -> Vec<I18nLocaleCatalogDeltaPatchIntent> {
        std::mem::take(&mut self.pending_intents)
    }

    /// 计算当前状态的确定性 BLAKE3 摘要（输入顺序无关）。
    #[must_use]
    pub fn state_digest_blake3(&self) -> String {
        let mut h = Blake3Hasher::new();
        h.write_bytes(I18N_LOCALE_CATALOG_DELTA_STATE_DIGEST_DOMAIN);
        h.write_u32(I18N_LOCALE_CATALOG_DELTA_VIEW_SCHEMA_VERSION);
        h.write_u64(self.view_revision);

        h.write_u64(self.batches.len() as u64);
        for b in self.batches.values() {
            hash_str(&mut h, &b.batch_id);
            hash_str(&mut h, &b.catalog_id);
            hash_str(&mut h, &b.base_locale);
            hash_str(&mut h, &b.target_locale);
            hash_str(&mut h, &b.base_fallback_locale);
            hash_str(&mut h, &b.target_fallback_locale);
            h.write_u64(b.logical_patch_version);
            h.write_u64(b.snapshot_seq);
            hash_str(&mut h, &b.base_manifest_digest_blake3);
            hash_opt_str(&mut h, b.expected_base_manifest_digest_blake3.as_deref());
            hash_str(&mut h, &b.target_manifest_digest_blake3);
            hash_str(&mut h, &b.patch_digest_blake3);
            h.write_bool(b.rollback_plan_available);
            hash_opt_str(&mut h, b.rollback_digest_blake3.as_deref());
            h.write_bool(b.applied_to_active);
            h.write_u64(b.tags.len() as u64);
            for t in &b.tags {
                hash_str(&mut h, t);
            }
            hash_str(&mut h, &b.notes);
        }

        h.write_u64(self.entries.len() as u64);
        for e in self.entries.values() {
            hash_str(&mut h, &e.entry_id);
            hash_str(&mut h, &e.batch_id);
            hash_str(&mut h, &e.locale);
            hash_str(&mut h, &e.message_key);
            hash_str(&mut h, e.op_kind.as_str());
            hash_opt_str(&mut h, e.previous_default_text.as_deref());
            hash_opt_str(&mut h, e.next_default_text.as_deref());
            h.write_u64(e.previous_plural_forms.len() as u64);
            for (cat, txt) in &e.previous_plural_forms {
                hash_str(&mut h, cat.as_str());
                hash_str(&mut h, txt);
            }
            h.write_u64(e.next_plural_forms.len() as u64);
            for (cat, txt) in &e.next_plural_forms {
                hash_str(&mut h, cat.as_str());
                hash_str(&mut h, txt);
            }
            h.write_u64(e.previous_placeholders.len() as u64);
            for (k, ty) in &e.previous_placeholders {
                hash_str(&mut h, k);
                hash_str(&mut h, ty.as_str());
            }
            h.write_u64(e.next_placeholders.len() as u64);
            for (k, ty) in &e.next_placeholders {
                hash_str(&mut h, k);
                hash_str(&mut h, ty.as_str());
            }
            hash_opt_u32(&mut h, e.max_char_width);
            hash_opt_str(
                &mut h,
                e.previous_status.map(I18nLocaleMessageStatus::as_str),
            );
            hash_opt_str(&mut h, e.next_status.map(I18nLocaleMessageStatus::as_str));
            hash_opt_str(
                &mut h,
                e.previous_protection_policy
                    .map(I18nLocaleMessageProtectionPolicy::as_str),
            );
            hash_opt_str(
                &mut h,
                e.next_protection_policy
                    .map(I18nLocaleMessageProtectionPolicy::as_str),
            );
            h.write_bool(e.locked_mutation_approved);
            h.write_bool(e.placeholder_drift_approved);
            h.write_bool(e.precondition_matched);
            h.write_bool(e.rollback_supported);
            h.write_bool(e.applied_to_active);
            hash_str(&mut h, e.review_status.as_str());

            h.write_u64(e.risk_flags.len() as u64);
            for r in e.risk_flags.values() {
                hash_str(&mut h, &r.risk_id);
                hash_str(&mut h, r.kind.as_str());
                hash_str(&mut h, r.severity.as_str());
                hash_str(&mut h, &r.code);
                hash_str(&mut h, &r.detail);
                h.write_bool(r.resolved);
                h.write_bool(r.auto_detected);
            }

            h.write_u64(e.annotations.len() as u64);
            for a in e.annotations.values() {
                hash_str(&mut h, &a.annotation_id);
                hash_str(&mut h, &a.author);
                h.write_u64(a.logical_tick);
                hash_str(&mut h, &a.body);
                hash_opt_str(&mut h, a.linked_risk_code.as_deref());
            }
        }

        hash_filter(&mut h, &self.filter);
        hash_str(&mut h, self.sort_order.as_str());
        h.write_u64(self.page_index as u64);
        h.write_u64(self.page_size as u64);
        hash_opt_str(&mut h, self.selected_entry_id.as_deref());
        hash_decision_state(&mut h, &self.decision_state);
        hash_batch_decision_state(&mut h, &self.batch_decision_state);

        hash_to_hex(&h.finalize())
    }

    /// 链式派发动作的便捷构造器。
    pub fn with_action(
        mut self,
        action: I18nLocaleCatalogDeltaPatchAction,
    ) -> Result<Self, I18nLocaleCatalogDeltaPatchError> {
        let _ = self.dispatch(action)?;
        Ok(self)
    }

    /// 派发 UI 审阅或审批动作并推进状态机。
    pub fn dispatch(
        &mut self,
        action: I18nLocaleCatalogDeltaPatchAction,
    ) -> Result<I18nLocaleCatalogDeltaPatchActionOutcome, I18nLocaleCatalogDeltaPatchError> {
        let mut emitted_intent = None;

        match action {
            I18nLocaleCatalogDeltaPatchAction::SetFilter { filter } => {
                self.filter = I18nLocaleCatalogDeltaFilter {
                    batch_id: filter
                        .batch_id
                        .map(|s| s.trim().to_owned())
                        .filter(|s| !s.is_empty()),
                    locale: filter
                        .locale
                        .map(|s| canonical_locale_tag(&s))
                        .filter(|s| !s.is_empty()),
                    op_kind: filter.op_kind,
                    protection_policy: filter.protection_policy,
                    review_status: filter.review_status,
                    min_risk_severity: filter.min_risk_severity,
                    contract_status: filter.contract_status,
                    issues_only: filter.issues_only,
                    rollback_capable_only: filter.rollback_capable_only,
                    keyword: filter.keyword.trim().to_owned(),
                };
                self.page_index = 0;
                self.view_revision = self.view_revision.saturating_add(1);
            }
            I18nLocaleCatalogDeltaPatchAction::ResetFilter => {
                self.filter = I18nLocaleCatalogDeltaFilter::default();
                self.page_index = 0;
                self.view_revision = self.view_revision.saturating_add(1);
            }
            I18nLocaleCatalogDeltaPatchAction::SetSortOrder { sort_order } => {
                self.sort_order = sort_order;
                self.page_index = 0;
                self.view_revision = self.view_revision.saturating_add(1);
            }
            I18nLocaleCatalogDeltaPatchAction::SetPagination {
                page_index,
                page_size,
            } => {
                if page_size == 0 || page_size > I18N_LOCALE_CATALOG_DELTA_MAX_PAGE_SIZE {
                    return Err(I18nLocaleCatalogDeltaPatchError::InvalidPagination { page_size });
                }
                self.page_index = page_index;
                self.page_size = page_size;
                self.view_revision = self.view_revision.saturating_add(1);
            }
            I18nLocaleCatalogDeltaPatchAction::SelectEntry { entry_id } => {
                if let Some(ref id) = entry_id
                    && !self.entries.contains_key(id)
                {
                    return Err(I18nLocaleCatalogDeltaPatchError::EntryNotFound {
                        entry_id: id.clone(),
                    });
                }
                self.selected_entry_id = entry_id;
                self.view_revision = self.view_revision.saturating_add(1);
            }
            I18nLocaleCatalogDeltaPatchAction::UpsertAnnotation {
                entry_id,
                annotation,
            } => {
                let ann_id = annotation.annotation_id.trim().to_owned();
                let author = annotation.author.trim().to_owned();
                let body = annotation.body.trim().to_owned();
                if ann_id.is_empty() || author.is_empty() || body.is_empty() {
                    return Err(I18nLocaleCatalogDeltaPatchError::InvalidAnnotation {
                        reason: "annotation_id, author and body must be non-empty".to_owned(),
                    });
                }
                let entry = self.entries.get_mut(&entry_id).ok_or_else(|| {
                    I18nLocaleCatalogDeltaPatchError::EntryNotFound {
                        entry_id: entry_id.clone(),
                    }
                })?;
                entry.annotations.insert(
                    ann_id.clone(),
                    I18nLocaleCatalogDeltaAnnotationView {
                        annotation_id: ann_id,
                        author,
                        logical_tick: annotation.logical_tick,
                        body,
                        linked_risk_code: annotation
                            .linked_risk_code
                            .map(|c| c.trim().to_owned())
                            .filter(|c| !c.is_empty()),
                    },
                );
                self.invalidate_pending_confirmations();
                self.view_revision = self.view_revision.saturating_add(1);
            }
            I18nLocaleCatalogDeltaPatchAction::RemoveAnnotation {
                entry_id,
                annotation_id,
            } => {
                let entry = self.entries.get_mut(&entry_id).ok_or_else(|| {
                    I18nLocaleCatalogDeltaPatchError::EntryNotFound {
                        entry_id: entry_id.clone(),
                    }
                })?;
                if entry.annotations.remove(&annotation_id).is_none() {
                    return Err(I18nLocaleCatalogDeltaPatchError::AnnotationNotFound {
                        entry_id,
                        annotation_id,
                    });
                }
                self.invalidate_pending_confirmations();
                self.view_revision = self.view_revision.saturating_add(1);
            }
            I18nLocaleCatalogDeltaPatchAction::SetRiskResolved {
                entry_id,
                risk_id,
                resolved,
            } => {
                let entry = self.entries.get_mut(&entry_id).ok_or_else(|| {
                    I18nLocaleCatalogDeltaPatchError::EntryNotFound {
                        entry_id: entry_id.clone(),
                    }
                })?;
                let flag = entry.risk_flags.get_mut(&risk_id).ok_or_else(|| {
                    I18nLocaleCatalogDeltaPatchError::RiskNotFound {
                        entry_id: entry_id.clone(),
                        risk_id: risk_id.clone(),
                    }
                })?;
                flag.resolved = resolved;
                self.invalidate_pending_confirmations();
                self.view_revision = self.view_revision.saturating_add(1);
            }
            I18nLocaleCatalogDeltaPatchAction::PreviewDecision {
                entry_id,
                target,
                reason,
            } => {
                let entry = self.entries.get(&entry_id).ok_or_else(|| {
                    I18nLocaleCatalogDeltaPatchError::EntryNotFound {
                        entry_id: entry_id.clone(),
                    }
                })?;
                self.validate_entry_decision(entry, target)?;

                self.selected_entry_id = Some(entry_id.clone());
                self.decision_state.phase = I18nLocaleCatalogDeltaReviewPhase::Previewed;
                self.decision_state.entry_id = Some(entry_id);
                self.decision_state.target = Some(target);
                self.decision_state.reason = reason
                    .map(|r| r.trim().to_owned())
                    .filter(|r| !r.is_empty());
                self.decision_state.confirmation_token = None;
                self.view_revision = self.view_revision.saturating_add(1);
            }
            I18nLocaleCatalogDeltaPatchAction::RequestConfirmation => {
                if self.decision_state.phase != I18nLocaleCatalogDeltaReviewPhase::Previewed {
                    return Err(I18nLocaleCatalogDeltaPatchError::InvalidPhaseTransition {
                        expected: "Previewed",
                        actual: self.decision_state.phase,
                    });
                }
                let entry_id = self.decision_state.entry_id.clone().ok_or(
                    I18nLocaleCatalogDeltaPatchError::InvalidPhaseTransition {
                        expected: "Previewed(with entry_id)",
                        actual: self.decision_state.phase,
                    },
                )?;
                let target = self.decision_state.target.ok_or(
                    I18nLocaleCatalogDeltaPatchError::InvalidPhaseTransition {
                        expected: "Previewed(with target)",
                        actual: self.decision_state.phase,
                    },
                )?;
                let entry = self.entries.get(&entry_id).ok_or_else(|| {
                    I18nLocaleCatalogDeltaPatchError::EntryNotFound {
                        entry_id: entry_id.clone(),
                    }
                })?;
                self.validate_entry_decision(entry, target)?;

                let item_view = self.build_item_view(entry);
                self.view_revision = self.view_revision.saturating_add(1);
                self.decision_state.phase = I18nLocaleCatalogDeltaReviewPhase::AwaitingConfirmation;
                self.decision_state.confirmation_token = None;

                let state_digest_without_tok = self.state_digest_blake3();
                let token = compute_i18n_locale_catalog_delta_decision_token(
                    &entry_id,
                    &item_view.item_digest_blake3,
                    target,
                    &state_digest_without_tok,
                );
                self.decision_state.confirmation_token = Some(token);
            }
            I18nLocaleCatalogDeltaPatchAction::ConfirmDecision { confirmation_token } => {
                if self.decision_state.phase
                    != I18nLocaleCatalogDeltaReviewPhase::AwaitingConfirmation
                {
                    return Err(I18nLocaleCatalogDeltaPatchError::InvalidPhaseTransition {
                        expected: "AwaitingConfirmation",
                        actual: self.decision_state.phase,
                    });
                }
                let expected = self.decision_state.confirmation_token.clone().ok_or(
                    I18nLocaleCatalogDeltaPatchError::InvalidPhaseTransition {
                        expected: "AwaitingConfirmation(with token)",
                        actual: self.decision_state.phase,
                    },
                )?;
                if confirmation_token != expected {
                    return Err(I18nLocaleCatalogDeltaPatchError::InvalidConfirmationToken {
                        expected,
                        provided: confirmation_token,
                    });
                }
                let entry_id = self.decision_state.entry_id.clone().ok_or(
                    I18nLocaleCatalogDeltaPatchError::InvalidPhaseTransition {
                        expected: "AwaitingConfirmation(with entry_id)",
                        actual: self.decision_state.phase,
                    },
                )?;
                let target = self.decision_state.target.ok_or(
                    I18nLocaleCatalogDeltaPatchError::InvalidPhaseTransition {
                        expected: "AwaitingConfirmation(with target)",
                        actual: self.decision_state.phase,
                    },
                )?;

                let (batch_id, locale, message_key, item_digest) = {
                    let entry = self.entries.get(&entry_id).ok_or_else(|| {
                        I18nLocaleCatalogDeltaPatchError::EntryNotFound {
                            entry_id: entry_id.clone(),
                        }
                    })?;
                    self.validate_entry_decision(entry, target)?;
                    let view = self.build_item_view(entry);
                    (
                        entry.batch_id.clone(),
                        entry.locale.clone(),
                        entry.message_key.clone(),
                        view.item_digest_blake3,
                    )
                };

                if let Some(entry) = self.entries.get_mut(&entry_id) {
                    entry.review_status = target.to_review_status();
                    if target == I18nLocaleCatalogDeltaDecisionTarget::Rollback {
                        entry.applied_to_active = false;
                    }
                }

                let reason = self.decision_state.reason.clone();
                self.view_revision = self.view_revision.saturating_add(1);
                self.decision_state.phase = target.to_completed_phase();
                self.decision_state.last_completed_entry_id = Some(entry_id.clone());
                self.decision_state.last_completed_target = Some(target);
                self.decision_state.entry_id = None;
                self.decision_state.target = None;
                self.decision_state.reason = None;
                self.decision_state.confirmation_token = None;

                let intent = I18nLocaleCatalogDeltaPatchIntent::CommitDecision {
                    entry_id,
                    batch_id,
                    locale,
                    message_key,
                    decision: target,
                    reason,
                    item_digest_blake3: item_digest,
                    confirmation_token: expected,
                    view_revision: self.view_revision,
                };
                self.pending_intents.push(intent.clone());
                emitted_intent = Some(intent);
            }
            I18nLocaleCatalogDeltaPatchAction::CancelDecision => {
                self.decision_state.phase = I18nLocaleCatalogDeltaReviewPhase::Idle;
                self.decision_state.entry_id = None;
                self.decision_state.target = None;
                self.decision_state.reason = None;
                self.decision_state.confirmation_token = None;
                self.view_revision = self.view_revision.saturating_add(1);
            }
            I18nLocaleCatalogDeltaPatchAction::PreviewBatchDecision {
                entry_ids,
                target,
                reason,
            } => {
                let unique_ids: BTreeSet<String> = entry_ids
                    .into_iter()
                    .map(|id| id.trim().to_owned())
                    .filter(|id| !id.is_empty())
                    .collect();
                if unique_ids.is_empty() {
                    return Err(I18nLocaleCatalogDeltaPatchError::EmptyBatchSelection);
                }
                for id in &unique_ids {
                    let entry = self.entries.get(id).ok_or_else(|| {
                        I18nLocaleCatalogDeltaPatchError::EntryNotFound {
                            entry_id: id.clone(),
                        }
                    })?;
                    self.validate_entry_decision(entry, target)?;
                }

                self.batch_decision_state.phase = I18nLocaleCatalogDeltaReviewPhase::Previewed;
                self.batch_decision_state.entry_ids = unique_ids.into_iter().collect();
                self.batch_decision_state.target = Some(target);
                self.batch_decision_state.reason = reason
                    .map(|r| r.trim().to_owned())
                    .filter(|r| !r.is_empty());
                self.batch_decision_state.confirmation_token = None;
                self.view_revision = self.view_revision.saturating_add(1);
            }
            I18nLocaleCatalogDeltaPatchAction::RequestBatchConfirmation => {
                if self.batch_decision_state.phase != I18nLocaleCatalogDeltaReviewPhase::Previewed {
                    return Err(I18nLocaleCatalogDeltaPatchError::InvalidPhaseTransition {
                        expected: "Previewed",
                        actual: self.batch_decision_state.phase,
                    });
                }
                let target = self.batch_decision_state.target.ok_or(
                    I18nLocaleCatalogDeltaPatchError::InvalidPhaseTransition {
                        expected: "Previewed(with target)",
                        actual: self.batch_decision_state.phase,
                    },
                )?;
                let ids = self.batch_decision_state.entry_ids.clone();
                if ids.is_empty() {
                    return Err(I18nLocaleCatalogDeltaPatchError::EmptyBatchSelection);
                }
                for id in &ids {
                    let entry = self.entries.get(id).ok_or_else(|| {
                        I18nLocaleCatalogDeltaPatchError::EntryNotFound {
                            entry_id: id.clone(),
                        }
                    })?;
                    self.validate_entry_decision(entry, target)?;
                }

                self.view_revision = self.view_revision.saturating_add(1);
                self.batch_decision_state.phase =
                    I18nLocaleCatalogDeltaReviewPhase::AwaitingConfirmation;
                self.batch_decision_state.confirmation_token = None;

                let state_digest_without_tok = self.state_digest_blake3();
                let token = compute_i18n_locale_catalog_delta_batch_token(
                    &ids,
                    target,
                    &state_digest_without_tok,
                );
                self.batch_decision_state.confirmation_token = Some(token);
            }
            I18nLocaleCatalogDeltaPatchAction::ConfirmBatchDecision { confirmation_token } => {
                if self.batch_decision_state.phase
                    != I18nLocaleCatalogDeltaReviewPhase::AwaitingConfirmation
                {
                    return Err(I18nLocaleCatalogDeltaPatchError::InvalidPhaseTransition {
                        expected: "AwaitingConfirmation",
                        actual: self.batch_decision_state.phase,
                    });
                }
                let expected = self.batch_decision_state.confirmation_token.clone().ok_or(
                    I18nLocaleCatalogDeltaPatchError::InvalidPhaseTransition {
                        expected: "AwaitingConfirmation(with token)",
                        actual: self.batch_decision_state.phase,
                    },
                )?;
                if confirmation_token != expected {
                    return Err(I18nLocaleCatalogDeltaPatchError::InvalidConfirmationToken {
                        expected,
                        provided: confirmation_token,
                    });
                }
                let target = self.batch_decision_state.target.ok_or(
                    I18nLocaleCatalogDeltaPatchError::InvalidPhaseTransition {
                        expected: "AwaitingConfirmation(with target)",
                        actual: self.batch_decision_state.phase,
                    },
                )?;
                let ids = self.batch_decision_state.entry_ids.clone();
                if ids.is_empty() {
                    return Err(I18nLocaleCatalogDeltaPatchError::EmptyBatchSelection);
                }
                for id in &ids {
                    let entry = self.entries.get(id).ok_or_else(|| {
                        I18nLocaleCatalogDeltaPatchError::EntryNotFound {
                            entry_id: id.clone(),
                        }
                    })?;
                    self.validate_entry_decision(entry, target)?;
                }

                for id in &ids {
                    if let Some(entry) = self.entries.get_mut(id) {
                        entry.review_status = target.to_review_status();
                        if target == I18nLocaleCatalogDeltaDecisionTarget::Rollback {
                            entry.applied_to_active = false;
                        }
                    }
                }

                let reason = self.batch_decision_state.reason.clone();
                self.view_revision = self.view_revision.saturating_add(1);
                self.batch_decision_state.phase = target.to_completed_phase();
                self.batch_decision_state.last_completed_count = ids.len();
                self.batch_decision_state.last_completed_target = Some(target);
                self.batch_decision_state.entry_ids.clear();
                self.batch_decision_state.target = None;
                self.batch_decision_state.reason = None;
                self.batch_decision_state.confirmation_token = None;

                let intent = I18nLocaleCatalogDeltaPatchIntent::CommitBatchDecision {
                    entry_ids: ids,
                    decision: target,
                    reason,
                    confirmation_token: expected,
                    view_revision: self.view_revision,
                };
                self.pending_intents.push(intent.clone());
                emitted_intent = Some(intent);
            }
            I18nLocaleCatalogDeltaPatchAction::CancelBatchDecision => {
                self.batch_decision_state.phase = I18nLocaleCatalogDeltaReviewPhase::Idle;
                self.batch_decision_state.entry_ids.clear();
                self.batch_decision_state.target = None;
                self.batch_decision_state.reason = None;
                self.batch_decision_state.confirmation_token = None;
                self.view_revision = self.view_revision.saturating_add(1);
            }
        }

        Ok(I18nLocaleCatalogDeltaPatchActionOutcome {
            view_revision: self.view_revision,
            phase: self.decision_state.phase,
            batch_phase: self.batch_decision_state.phase,
            confirmation_token: self.decision_state.confirmation_token.clone(),
            batch_confirmation_token: self.batch_decision_state.confirmation_token.clone(),
            emitted_intent,
        })
    }

    /// 生成完整的确定性不可变视图快照。
    #[must_use]
    pub fn snapshot(&self) -> I18nLocaleCatalogDeltaPatchView {
        let state_digest_blake3 = self.state_digest_blake3();

        let all_items: Vec<I18nLocaleCatalogDeltaPatchItemView> = self
            .entries
            .values()
            .map(|e| self.build_item_view(e))
            .collect();

        let mut batches_sorted: Vec<&BatchRecord> = self.batches.values().collect();
        batches_sorted.sort_by(|a, b| {
            a.snapshot_seq
                .cmp(&b.snapshot_seq)
                .then_with(|| a.batch_id.cmp(&b.batch_id))
        });

        let batches: Vec<I18nLocaleCatalogDeltaBatchSummaryView> = batches_sorted
            .into_iter()
            .map(|b| build_batch_summary_view(b, &all_items))
            .collect();

        let diff_summary = build_diff_summary_view(&all_items, &self.batches);

        let mut filtered: Vec<I18nLocaleCatalogDeltaPatchItemView> = all_items
            .iter()
            .filter(|item| matches_filter(item, &self.filter))
            .cloned()
            .collect();

        filtered.sort_by(|a, b| compare_items(a, b, self.sort_order));

        let total_matching_items = filtered.len();
        let total_pages = if total_matching_items == 0 {
            1
        } else {
            total_matching_items.div_ceil(self.page_size)
        };
        let clamped_page_index = self.page_index.min(total_pages.saturating_sub(1));
        let start = clamped_page_index.saturating_mul(self.page_size);
        let end = start
            .saturating_add(self.page_size)
            .min(total_matching_items);
        let page_items = if start < end {
            filtered[start..end].to_vec()
        } else {
            Vec::new()
        };

        let pagination = I18nLocaleCatalogDeltaPagination {
            page_index: clamped_page_index,
            page_size: self.page_size,
            total_matching_items,
            total_pages,
            has_prev_page: clamped_page_index > 0,
            has_next_page: clamped_page_index + 1 < total_pages,
        };

        let summary = build_global_summary(&self.batches, &all_items, total_matching_items);

        let selected_detail = self
            .selected_entry_id
            .as_ref()
            .and_then(|id| all_items.iter().find(|i| &i.entry_id == id).cloned());

        let mut view = I18nLocaleCatalogDeltaPatchView {
            schema_version: I18N_LOCALE_CATALOG_DELTA_VIEW_SCHEMA_VERSION,
            view_revision: self.view_revision,
            state_digest_blake3,
            filter: self.filter.clone(),
            sort_order: self.sort_order,
            pagination,
            summary,
            diff_summary,
            batches,
            items: page_items,
            selected_entry_id: self.selected_entry_id.clone(),
            selected_detail,
            decision_state: self.decision_state.clone(),
            batch_decision_state: self.batch_decision_state.clone(),
            view_digest_blake3: String::new(),
        };
        view.view_digest_blake3 = compute_view_digest(&view);
        view
    }

    fn invalidate_pending_confirmations(&mut self) {
        if self.decision_state.phase == I18nLocaleCatalogDeltaReviewPhase::AwaitingConfirmation {
            self.decision_state.phase = I18nLocaleCatalogDeltaReviewPhase::Previewed;
            self.decision_state.confirmation_token = None;
        }
        if self.batch_decision_state.phase
            == I18nLocaleCatalogDeltaReviewPhase::AwaitingConfirmation
        {
            self.batch_decision_state.phase = I18nLocaleCatalogDeltaReviewPhase::Previewed;
            self.batch_decision_state.confirmation_token = None;
        }
    }

    fn validate_entry_decision(
        &self,
        entry: &EntryRecord,
        target: I18nLocaleCatalogDeltaDecisionTarget,
    ) -> Result<(), I18nLocaleCatalogDeltaPatchError> {
        match target {
            I18nLocaleCatalogDeltaDecisionTarget::Approve => {
                let blocking = count_unresolved_by_severity(
                    entry.risk_flags.values(),
                    I18nLocaleCatalogDeltaRiskSeverity::Blocking,
                );
                if blocking > 0 {
                    return Err(I18nLocaleCatalogDeltaPatchError::ApproveBlocked {
                        entry_id: entry.entry_id.clone(),
                        unresolved_blocking_count: blocking,
                    });
                }
            }
            I18nLocaleCatalogDeltaDecisionTarget::Rollback => {
                if !self.is_rollback_allowed(entry) {
                    return Err(I18nLocaleCatalogDeltaPatchError::RollbackNotAvailable {
                        entry_id: entry.entry_id.clone(),
                    });
                }
            }
            I18nLocaleCatalogDeltaDecisionTarget::Reject
            | I18nLocaleCatalogDeltaDecisionTarget::Defer => {}
        }
        Ok(())
    }

    fn is_rollback_allowed(&self, entry: &EntryRecord) -> bool {
        let batch_ready = self
            .batches
            .get(&entry.batch_id)
            .is_some_and(|b| b.rollback_plan_available);
        entry.applied_to_active && entry.rollback_supported && batch_ready
    }

    fn build_item_view(&self, entry: &EntryRecord) -> I18nLocaleCatalogDeltaPatchItemView {
        let batch_snapshot_seq = self
            .batches
            .get(&entry.batch_id)
            .map_or(0, |b| b.snapshot_seq);

        let prev_chars = entry
            .previous_default_text
            .as_deref()
            .map_or(0usize, |s| s.chars().count());
        let next_chars = entry
            .next_default_text
            .as_deref()
            .map_or(0usize, |s| s.chars().count());
        let default_text_char_delta = i64::try_from(next_chars).unwrap_or(i64::MAX)
            - i64::try_from(prev_chars).unwrap_or(i64::MAX);

        let mut max_observed_char_width = u32::try_from(next_chars).unwrap_or(u32::MAX);
        for txt in entry.next_plural_forms.values() {
            let w = u32::try_from(txt.chars().count()).unwrap_or(u32::MAX);
            if w > max_observed_char_width {
                max_observed_char_width = w;
            }
        }

        let plural_diffs =
            build_plural_diffs(&entry.previous_plural_forms, &entry.next_plural_forms);
        let placeholder_diffs =
            build_placeholder_diffs(&entry.previous_placeholders, &entry.next_placeholders);
        let diff_preview_summary = format_diff_preview_summary(
            entry.op_kind,
            default_text_char_delta,
            plural_diffs.len(),
            placeholder_diffs.len(),
        );

        let mut risk_flags: Vec<I18nLocaleCatalogDeltaRiskFlagView> =
            entry.risk_flags.values().cloned().collect();
        risk_flags.sort_by(|a, b| {
            b.severity
                .rank()
                .cmp(&a.severity.rank())
                .then_with(|| a.resolved.cmp(&b.resolved))
                .then_with(|| a.risk_id.cmp(&b.risk_id))
        });

        let mut annotations: Vec<I18nLocaleCatalogDeltaAnnotationView> =
            entry.annotations.values().cloned().collect();
        annotations.sort_by(|a, b| {
            a.logical_tick
                .cmp(&b.logical_tick)
                .then_with(|| a.annotation_id.cmp(&b.annotation_id))
        });

        let unresolved_blocking_count = count_unresolved_by_severity(
            risk_flags.iter(),
            I18nLocaleCatalogDeltaRiskSeverity::Blocking,
        );
        let unresolved_warning_count = count_unresolved_by_severity(
            risk_flags.iter(),
            I18nLocaleCatalogDeltaRiskSeverity::Warning,
        );
        let unresolved_info_count = count_unresolved_by_severity(
            risk_flags.iter(),
            I18nLocaleCatalogDeltaRiskSeverity::Info,
        );

        let contract_status = compute_contract_status(&risk_flags);

        let verdict = if unresolved_blocking_count > 0 {
            I18nLocaleCatalogDeltaReviewVerdict::Blocked
        } else if unresolved_warning_count > 0 {
            I18nLocaleCatalogDeltaReviewVerdict::ReadyWithWarnings
        } else {
            I18nLocaleCatalogDeltaReviewVerdict::Ready
        };

        let approve_allowed = unresolved_blocking_count == 0;
        let rollback_allowed = self.is_rollback_allowed(entry);

        let mut item = I18nLocaleCatalogDeltaPatchItemView {
            entry_id: entry.entry_id.clone(),
            batch_id: entry.batch_id.clone(),
            batch_snapshot_seq,
            locale: entry.locale.clone(),
            message_key: entry.message_key.clone(),
            op_kind: entry.op_kind,
            previous_default_text: entry.previous_default_text.clone(),
            next_default_text: entry.next_default_text.clone(),
            default_text_char_delta,
            max_observed_char_width,
            max_char_width: entry.max_char_width,
            previous_plural_count: entry.previous_plural_forms.len(),
            next_plural_count: entry.next_plural_forms.len(),
            plural_diffs,
            placeholder_diffs,
            diff_preview_summary,
            previous_status: entry.previous_status,
            next_status: entry.next_status,
            previous_protection_policy: entry.previous_protection_policy,
            next_protection_policy: entry.next_protection_policy,
            contract_status,
            precondition_matched: entry.precondition_matched,
            rollback_supported: entry.rollback_supported,
            applied_to_active: entry.applied_to_active,
            review_status: entry.review_status,
            verdict,
            approve_allowed,
            rollback_allowed,
            unresolved_blocking_count,
            unresolved_warning_count,
            unresolved_info_count,
            risk_flags,
            annotations,
            item_digest_blake3: String::new(),
        };
        item.item_digest_blake3 = compute_item_digest(&item);
        item
    }
}

/// 计算单条目两阶段确认令牌（确定性 BLAKE3 64 字符十六进制）。
#[must_use]
pub fn compute_i18n_locale_catalog_delta_decision_token(
    entry_id: &str,
    item_digest_blake3: &str,
    target: I18nLocaleCatalogDeltaDecisionTarget,
    state_digest_blake3: &str,
) -> String {
    let mut h = Blake3Hasher::new();
    h.write_bytes(I18N_LOCALE_CATALOG_DELTA_TOKEN_DOMAIN);
    hash_str(&mut h, entry_id);
    hash_str(&mut h, item_digest_blake3);
    hash_str(&mut h, target.as_str());
    hash_str(&mut h, state_digest_blake3);
    hash_to_hex(&h.finalize())
}

/// 计算批量两阶段确认令牌（按条目 ID 去重升序规范化，输入顺序无关）。
#[must_use]
pub fn compute_i18n_locale_catalog_delta_batch_token(
    entry_ids: &[String],
    target: I18nLocaleCatalogDeltaDecisionTarget,
    state_digest_blake3: &str,
) -> String {
    let canonical_ids: BTreeSet<&str> = entry_ids
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect();
    let mut h = Blake3Hasher::new();
    h.write_bytes(I18N_LOCALE_CATALOG_DELTA_BATCH_TOKEN_DOMAIN);
    h.write_u64(canonical_ids.len() as u64);
    for id in canonical_ids {
        hash_str(&mut h, id);
    }
    hash_str(&mut h, target.as_str());
    hash_str(&mut h, state_digest_blake3);
    hash_to_hex(&h.finalize())
}

/// 导出人类可读规范 LF 文本摘要。
#[must_use]
pub fn format_i18n_locale_catalog_delta_patch_summary(
    view: &I18nLocaleCatalogDeltaPatchView,
) -> String {
    let mut out = String::new();
    format_i18n_locale_catalog_delta_patch_summary_into(view, &mut out);
    out
}

/// 复用缓冲区导出人类可读规范 LF 文本摘要。
pub fn format_i18n_locale_catalog_delta_patch_summary_into(
    view: &I18nLocaleCatalogDeltaPatchView,
    out: &mut String,
) {
    out.clear();
    let _ = writeln!(
        out,
        "I18nLocaleCatalogDeltaPatchView v{} rev={} verdict={} batches={} entries={}/{}",
        view.schema_version,
        view.view_revision,
        view.summary.overall_verdict.as_str(),
        view.summary.total_batches,
        view.summary.matching_entries,
        view.summary.total_entries
    );
    let _ = writeln!(
        out,
        "  status: pending={} approved={} rejected={} deferred={} rolled_back={}",
        view.summary.pending_count,
        view.summary.approved_count,
        view.summary.rejected_count,
        view.summary.deferred_count,
        view.summary.rolled_back_count
    );
    let _ = writeln!(
        out,
        "  contracts: valid={} warning={} violated={} risks: blocking={} warning={} info={} annotations={}",
        view.summary.contract_valid_count,
        view.summary.contract_warning_count,
        view.summary.contract_violated_count,
        view.summary.unresolved_blocking_total,
        view.summary.unresolved_warning_total,
        view.summary.unresolved_info_total,
        view.summary.annotation_total
    );
    let _ = writeln!(
        out,
        "  diff: add={} modify={} remove={} plural_changes={} placeholder_changes={} char_delta={} width_exceeded={} bidi_violations={}",
        view.diff_summary.add_count,
        view.diff_summary.modify_count,
        view.diff_summary.remove_count,
        view.diff_summary.plural_branch_changes,
        view.diff_summary.placeholder_contract_changes,
        view.diff_summary.net_default_char_delta,
        view.diff_summary.width_budget_exceeded_count,
        view.diff_summary.bidi_violation_count
    );
    let _ = writeln!(out, "  digest: {}", view.view_digest_blake3);
}

/// 导出规范 LF JSON 字符串。
#[must_use]
pub fn format_i18n_locale_catalog_delta_patch_view_json(
    view: &I18nLocaleCatalogDeltaPatchView,
) -> String {
    let mut out = String::new();
    format_i18n_locale_catalog_delta_patch_view_json_into(view, &mut out);
    out
}

/// 复用缓冲区导出规范 LF JSON 字符串。
pub fn format_i18n_locale_catalog_delta_patch_view_json_into(
    view: &I18nLocaleCatalogDeltaPatchView,
    out: &mut String,
) {
    out.clear();
    write_view_json(view, out);
    out.push('\n');
}

/// 导出规范 LF RON 字符串。
#[must_use]
pub fn format_i18n_locale_catalog_delta_patch_view_ron(
    view: &I18nLocaleCatalogDeltaPatchView,
) -> String {
    let mut out = String::new();
    format_i18n_locale_catalog_delta_patch_view_ron_into(view, &mut out);
    out
}

/// 复用缓冲区导出规范 LF RON 字符串。
pub fn format_i18n_locale_catalog_delta_patch_view_ron_into(
    view: &I18nLocaleCatalogDeltaPatchView,
    out: &mut String,
) {
    out.clear();
    write_view_ron(view, out);
    out.push('\n');
}

/// 严格反序列化 JSON 视图快照（拒绝未知字段、重复字段、缺失字段、浮点数、版本不匹配与摘要篡改）。
pub fn parse_i18n_locale_catalog_delta_patch_view_json_strict(
    input: &str,
) -> Result<I18nLocaleCatalogDeltaPatchView, I18nLocaleCatalogDeltaPatchCodecError> {
    let mut parser = StrictValueParser::new(input, ParseSyntax::Json);
    let val = parser.parse_value()?;
    parser.expect_eof()?;
    decode_view_strict(val)
}

/// 严格反序列化 RON 视图快照（拒绝未知字段、重复字段、缺失字段、浮点数、版本不匹配与摘要篡改）。
pub fn parse_i18n_locale_catalog_delta_patch_view_ron_strict(
    input: &str,
) -> Result<I18nLocaleCatalogDeltaPatchView, I18nLocaleCatalogDeltaPatchCodecError> {
    let mut parser = StrictValueParser::new(input, ParseSyntax::Ron);
    let val = parser.parse_value()?;
    parser.expect_eof()?;
    decode_view_strict(val)
}

// ---------------------------------------------------------------------------
// 自动风险检测与差异计算引擎
// ---------------------------------------------------------------------------

fn canonical_locale_tag(raw: &str) -> String {
    let trimmed = raw.trim().replace('_', "-");
    let mut parts = Vec::new();
    for (idx, seg) in trimmed.split('-').filter(|s| !s.is_empty()).enumerate() {
        if idx == 0 {
            parts.push(seg.to_ascii_lowercase());
        } else if seg.len() == 4 && seg.bytes().all(|b| b.is_ascii_alphabetic()) {
            let mut chars = seg.chars();
            let mut titled = String::with_capacity(4);
            if let Some(first) = chars.next() {
                titled.push(first.to_ascii_uppercase());
            }
            for ch in chars {
                titled.push(ch.to_ascii_lowercase());
            }
            parts.push(titled);
        } else if seg.len() == 2 && seg.bytes().all(|b| b.is_ascii_alphabetic()) {
            parts.push(seg.to_ascii_uppercase());
        } else {
            parts.push(seg.to_ascii_lowercase());
        }
    }
    parts.join("-")
}

fn is_valid_message_key(key: &str) -> bool {
    let bytes = key.as_bytes();
    if !(2..=128).contains(&bytes.len()) {
        return false;
    }
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(*b, b'.' | b'_' | b'-'))
}

fn extract_placeholders_strict(text: &str) -> Result<BTreeSet<String>, String> {
    let mut found = BTreeSet::new();
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'{' => {
                if bytes.get(i + 1) == Some(&b'{') {
                    i += 2;
                    continue;
                }
                let start = i + 1;
                let mut end = start;
                while end < bytes.len() && bytes[end] != b'}' {
                    if bytes[end] == b'{' {
                        return Err("nested `{` inside placeholder".to_owned());
                    }
                    end += 1;
                }
                if end >= bytes.len() {
                    return Err("unclosed `{` placeholder".to_owned());
                }
                let name = &text[start..end];
                if name.is_empty() || name.len() > 64 {
                    return Err(format!("invalid placeholder name `{name}`"));
                }
                let nb = name.as_bytes();
                if !(nb[0].is_ascii_alphabetic() || nb[0] == b'_')
                    || !nb[1..]
                        .iter()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(*b, b'_' | b'.' | b'-'))
                {
                    return Err(format!("malformed placeholder identifier `{name}`"));
                }
                found.insert(name.to_owned());
                i = end + 1;
            }
            b'}' => {
                if bytes.get(i + 1) == Some(&b'}') {
                    i += 2;
                    continue;
                }
                return Err("unmatched closing `}` in template".to_owned());
            }
            _ => {
                i += 1;
            }
        }
    }
    Ok(found)
}

fn contains_illegal_bidi_control(text: &str) -> bool {
    let mut isolate_depth: usize = 0;
    for ch in text.chars() {
        match ch {
            // 显式禁止双向覆盖/嵌入控制符（LRE/RLE/PDF/LRO/RLO，防止 Trojan Source 欺骗）
            '\u{202A}'..='\u{202E}' => return true,
            // 合法隔离符必须严格配对闭合（LRI/RLI/FSI ... PDI）
            '\u{2066}' | '\u{2067}' | '\u{2068}' => {
                isolate_depth = isolate_depth.saturating_add(1);
            }
            '\u{2069}' => {
                if isolate_depth == 0 {
                    return true;
                }
                isolate_depth -= 1;
            }
            _ => {}
        }
    }
    isolate_depth != 0
}

fn requires_protected_mutation_approval(entry: &EntryRecord) -> bool {
    if entry.op_kind == I18nLocaleCatalogDeltaOpKind::Add {
        return false;
    }
    let prev_locked = entry.previous_status == Some(I18nLocaleMessageStatus::Locked);
    let prev_policy = entry
        .previous_protection_policy
        .unwrap_or(I18nLocaleMessageProtectionPolicy::Standard);
    if !prev_locked && prev_policy == I18nLocaleMessageProtectionPolicy::Standard {
        return false;
    }
    if entry.op_kind == I18nLocaleCatalogDeltaOpKind::Remove {
        return true;
    }
    if prev_locked || prev_policy == I18nLocaleMessageProtectionPolicy::Immutable {
        return true;
    }
    let next_policy = entry
        .next_protection_policy
        .unwrap_or(I18nLocaleMessageProtectionPolicy::Standard);
    match prev_policy {
        I18nLocaleMessageProtectionPolicy::Standard => false,
        I18nLocaleMessageProtectionPolicy::LockContent => {
            entry.previous_default_text != entry.next_default_text
                || entry.previous_plural_forms != entry.next_plural_forms
                || !matches!(
                    next_policy,
                    I18nLocaleMessageProtectionPolicy::LockContent
                        | I18nLocaleMessageProtectionPolicy::Immutable
                )
        }
        I18nLocaleMessageProtectionPolicy::LockContract => {
            entry.previous_placeholders != entry.next_placeholders
                || !matches!(
                    next_policy,
                    I18nLocaleMessageProtectionPolicy::LockContract
                        | I18nLocaleMessageProtectionPolicy::Immutable
                )
        }
        I18nLocaleMessageProtectionPolicy::Immutable => true,
    }
}

fn detect_and_attach_auto_risks(
    batches: &BTreeMap<String, BatchRecord>,
    entries: &mut BTreeMap<String, EntryRecord>,
) {
    let mut by_batch: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (entry_id, entry) in entries.iter() {
        by_batch
            .entry(entry.batch_id.clone())
            .or_default()
            .push(entry_id.clone());
    }

    for entry in entries.values_mut() {
        let batch = batches.get(&entry.batch_id);

        // 1. 基底摘要漂移或前置条件不匹配
        let batch_base_mismatch = batch.is_some_and(|b| {
            b.expected_base_manifest_digest_blake3
                .as_ref()
                .is_some_and(|exp| exp != &b.base_manifest_digest_blake3)
        });
        if !entry.precondition_matched || batch_base_mismatch {
            insert_auto_risk(
                entry,
                "auto:base_digest_mismatch",
                I18nLocaleCatalogDeltaRiskKind::BaseDigestMismatch,
                I18nLocaleCatalogDeltaRiskSeverity::Blocking,
                "E_I18N_BASE_DIGEST_DRIFT",
                if batch_base_mismatch {
                    "批次前置基底清单摘要与期望基线不匹配，存在基底漂移"
                } else {
                    "条目前置条件摘要校验失败，当前文案目录已偏离补丁基线"
                },
            );
        }

        // 2. 孤立批次锚点或非法 message_key
        if batch.is_none() {
            insert_auto_risk(
                entry,
                "auto:orphan_batch_anchor",
                I18nLocaleCatalogDeltaRiskKind::OrphanOrDuplicateAnchor,
                I18nLocaleCatalogDeltaRiskSeverity::Blocking,
                "E_I18N_ORPHAN_BATCH",
                "条目引用的文案补丁批次不存在，属于孤立锚点",
            );
        }
        if !is_valid_message_key(&entry.message_key) {
            insert_auto_risk(
                entry,
                "auto:invalid_message_key",
                I18nLocaleCatalogDeltaRiskKind::OrphanOrDuplicateAnchor,
                I18nLocaleCatalogDeltaRiskSeverity::Blocking,
                "E_I18N_INVALID_KEY",
                "文案键格式非法（需 2..=128 位小写字母、数字或 ._-）",
            );
        }

        // 3. 批次语种或回退语种变更提示
        if let Some(b) = batch
            && (b.base_locale != b.target_locale
                || b.base_fallback_locale != b.target_fallback_locale)
        {
            insert_auto_risk(
                entry,
                "auto:locale_or_fallback_changed",
                I18nLocaleCatalogDeltaRiskKind::LocaleOrFallbackChanged,
                I18nLocaleCatalogDeltaRiskSeverity::Info,
                "I_I18N_LOCALE_META_CHANGED",
                "所属批次变更了目录主语种或回退语种配置，请确认回退链路预期",
            );
        }

        // 4. 锁定或受保护文案越权修改/删除检测
        if requires_protected_mutation_approval(entry) && !entry.locked_mutation_approved {
            insert_auto_risk(
                entry,
                "auto:locked_message_protection",
                I18nLocaleCatalogDeltaRiskKind::LockedMessageProtectionViolation,
                I18nLocaleCatalogDeltaRiskSeverity::Blocking,
                "E_I18N_LOCKED_MUTATION",
                "锁定或受保护文案在未获审批状态下被修改、降级或移除",
            );
        }

        // 5. Add / Modify 专属内容、复数、占位符、宽度与双向控制符校验
        if entry.op_kind != I18nLocaleCatalogDeltaOpKind::Remove {
            // 5a. 空译文检测
            let default_empty = entry
                .next_default_text
                .as_deref()
                .is_none_or(|t| t.trim().is_empty());
            let plural_empty = entry
                .next_plural_forms
                .values()
                .any(|t| t.trim().is_empty());
            if default_empty || plural_empty {
                insert_auto_risk(
                    entry,
                    "auto:empty_translation_text",
                    I18nLocaleCatalogDeltaRiskKind::EmptyTranslationText,
                    I18nLocaleCatalogDeltaRiskSeverity::Blocking,
                    "E_I18N_EMPTY_TEXT",
                    "目标默认译文或复数分支译文为空白字符串",
                );
            }

            // 5b. 复数分支缺失必选 other 分支
            if !entry.next_plural_forms.is_empty()
                && !entry
                    .next_plural_forms
                    .contains_key(&I18nLocalePluralCategory::Other)
            {
                insert_auto_risk(
                    entry,
                    "auto:missing_plural_other",
                    I18nLocaleCatalogDeltaRiskKind::MissingPluralOtherBranch,
                    I18nLocaleCatalogDeltaRiskSeverity::Blocking,
                    "E_I18N_MISSING_PLURAL_OTHER",
                    "非空 CLDR 复数分支映射缺少必选的 `Other` 兜底分支",
                );
            }

            // 5c. 命名占位符缺失 / 多余 / 语法错误
            let mut text_forms: Vec<(&str, &str)> = Vec::new();
            if let Some(ref txt) = entry.next_default_text {
                text_forms.push(("default", txt.as_str()));
            }
            for (cat, txt) in &entry.next_plural_forms {
                text_forms.push((cat.as_str(), txt.as_str()));
            }

            let mut missing_placeholders = BTreeSet::new();
            let mut unexpected_placeholders = BTreeSet::new();
            let mut malformed_reasons = Vec::new();
            let mut bidi_hit_forms = Vec::new();
            let mut exceeded_width: Option<(u32, u32)> = None;
            let mut tight_width: Option<(u32, u32)> = None;

            for (form_label, txt) in &text_forms {
                if contains_illegal_bidi_control(txt) {
                    bidi_hit_forms.push(*form_label);
                }
                if let Some(budget) = entry.max_char_width {
                    let width = u32::try_from(txt.chars().count()).unwrap_or(u32::MAX);
                    if width > budget {
                        exceeded_width = match exceeded_width {
                            Some((prev_w, _)) if prev_w >= width => exceeded_width,
                            _ => Some((width, budget)),
                        };
                    } else if budget >= 10 && width.saturating_mul(10) >= budget.saturating_mul(9) {
                        tight_width = match tight_width {
                            Some((prev_w, _)) if prev_w >= width => tight_width,
                            _ => Some((width, budget)),
                        };
                    }
                }
                match extract_placeholders_strict(txt) {
                    Ok(extracted) => {
                        for decl in entry.next_placeholders.keys() {
                            if !extracted.contains(decl) {
                                missing_placeholders.insert(decl.clone());
                            }
                        }
                        for found in &extracted {
                            if !entry.next_placeholders.contains_key(found) {
                                unexpected_placeholders.insert(found.clone());
                            }
                        }
                    }
                    Err(reason) => {
                        malformed_reasons.push(format!("{form_label}:{reason}"));
                    }
                }
            }

            if !missing_placeholders.is_empty() {
                let joined: Vec<String> = missing_placeholders.into_iter().collect();
                insert_auto_risk(
                    entry,
                    "auto:placeholder_missing",
                    I18nLocaleCatalogDeltaRiskKind::PlaceholderMissing,
                    I18nLocaleCatalogDeltaRiskSeverity::Blocking,
                    "E_I18N_PLACEHOLDER_MISSING",
                    &format!("译文缺少契约声明的命名占位符: {}", joined.join(", ")),
                );
            }

            if !unexpected_placeholders.is_empty() || !malformed_reasons.is_empty() {
                let mut parts = Vec::new();
                if !unexpected_placeholders.is_empty() {
                    let joined: Vec<String> = unexpected_placeholders.into_iter().collect();
                    parts.push(format!("未声明占位符: {}", joined.join(", ")));
                }
                if !malformed_reasons.is_empty() {
                    parts.push(format!("语法错误: {}", malformed_reasons.join("; ")));
                }
                insert_auto_risk(
                    entry,
                    "auto:placeholder_unexpected",
                    I18nLocaleCatalogDeltaRiskKind::PlaceholderUnexpected,
                    I18nLocaleCatalogDeltaRiskSeverity::Blocking,
                    "E_I18N_PLACEHOLDER_UNEXPECTED",
                    &parts.join(" | "),
                );
            }

            // 5d. Modify 时命名占位符类型漂移
            if entry.op_kind == I18nLocaleCatalogDeltaOpKind::Modify
                && !entry.placeholder_drift_approved
            {
                let mut drifts = Vec::new();
                for (name, &prev_ty) in &entry.previous_placeholders {
                    if let Some(&next_ty) = entry.next_placeholders.get(name)
                        && prev_ty != next_ty
                    {
                        drifts.push(format!(
                            "{{{name}}}:{}->{}",
                            prev_ty.as_str(),
                            next_ty.as_str()
                        ));
                    }
                }
                if !drifts.is_empty() {
                    insert_auto_risk(
                        entry,
                        "auto:placeholder_type_drift",
                        I18nLocaleCatalogDeltaRiskKind::PlaceholderTypeDrift,
                        I18nLocaleCatalogDeltaRiskSeverity::Blocking,
                        "E_I18N_PLACEHOLDER_TYPE_DRIFT",
                        &format!("命名占位符类型契约发生未审批漂移: {}", drifts.join(", ")),
                    );
                }
            }

            // 5e. 字符宽度/行宽预算超限或逼近上限
            if let Some((actual, budget)) = exceeded_width {
                insert_auto_risk(
                    entry,
                    "auto:char_width_budget_exceeded",
                    I18nLocaleCatalogDeltaRiskKind::CharWidthBudgetExceeded,
                    I18nLocaleCatalogDeltaRiskSeverity::Blocking,
                    "E_I18N_WIDTH_EXCEEDED",
                    &format!("译文字符宽度 {actual} 超出最大预算 {budget}"),
                );
            } else if let Some((actual, budget)) = tight_width {
                insert_auto_risk(
                    entry,
                    "auto:char_width_budget_tight",
                    I18nLocaleCatalogDeltaRiskKind::CharWidthBudgetExceeded,
                    I18nLocaleCatalogDeltaRiskSeverity::Warning,
                    "W_I18N_WIDTH_NEAR_BUDGET",
                    &format!("译文字符宽度 {actual} 接近最大预算 {budget}（>= 90%）"),
                );
            }

            // 5f. 非法双向文本控制符
            if !bidi_hit_forms.is_empty() {
                insert_auto_risk(
                    entry,
                    "auto:illegal_bidi_control",
                    I18nLocaleCatalogDeltaRiskKind::IllegalBidiControlChar,
                    I18nLocaleCatalogDeltaRiskSeverity::Blocking,
                    "E_I18N_ILLEGAL_BIDI_CONTROL",
                    &format!(
                        "译文包含禁用双向覆盖符或未闭合隔离控制符（分支: {}）",
                        bidi_hit_forms.join(", ")
                    ),
                );
            }
        }

        // 6. 缺失回滚计划告警
        let batch_has_rollback = batch.is_some_and(|b| b.rollback_plan_available);
        if !entry.rollback_supported || !batch_has_rollback {
            insert_auto_risk(
                entry,
                "auto:missing_rollback_plan",
                I18nLocaleCatalogDeltaRiskKind::MissingRollbackPlan,
                I18nLocaleCatalogDeltaRiskSeverity::Warning,
                "W_I18N_NO_ROLLBACK",
                "当前批次或条目未附带可用回滚计划，应用后将无法一键回滚",
            );
        }
    }

    // 7. 同批次内重复 (locale, message_key) 锚点检测
    for entry_ids in by_batch.values() {
        let mut key_to_entries: BTreeMap<(String, String), Vec<String>> = BTreeMap::new();
        for eid in entry_ids {
            if let Some(e) = entries.get(eid) {
                key_to_entries
                    .entry((e.locale.clone(), e.message_key.clone()))
                    .or_default()
                    .push(eid.clone());
            }
        }
        for ((locale, key), eids) in key_to_entries {
            if eids.len() > 1 {
                for eid in eids {
                    if let Some(entry) = entries.get_mut(&eid) {
                        insert_auto_risk(
                            entry,
                            "auto:duplicate_locale_key_anchor",
                            I18nLocaleCatalogDeltaRiskKind::OrphanOrDuplicateAnchor,
                            I18nLocaleCatalogDeltaRiskSeverity::Blocking,
                            "E_I18N_DUPLICATE_KEY",
                            &format!("同批次内存在重复的语种文案锚点: {locale}/{key}"),
                        );
                    }
                }
            }
        }
    }
}

fn insert_auto_risk(
    entry: &mut EntryRecord,
    risk_id: &str,
    kind: I18nLocaleCatalogDeltaRiskKind,
    severity: I18nLocaleCatalogDeltaRiskSeverity,
    code: &str,
    detail: &str,
) {
    entry
        .risk_flags
        .entry(risk_id.to_owned())
        .or_insert_with(|| I18nLocaleCatalogDeltaRiskFlagView {
            risk_id: risk_id.to_owned(),
            kind,
            severity,
            code: code.to_owned(),
            detail: detail.to_owned(),
            resolved: false,
            auto_detected: true,
        });
}

fn build_plural_diffs(
    prev: &BTreeMap<I18nLocalePluralCategory, String>,
    next: &BTreeMap<I18nLocalePluralCategory, String>,
) -> Vec<I18nLocalePluralDiffView> {
    let mut all_cats = BTreeSet::new();
    for &c in prev.keys() {
        all_cats.insert(c);
    }
    for &c in next.keys() {
        all_cats.insert(c);
    }
    let mut diffs = Vec::new();
    for category in all_cats {
        match (prev.get(&category), next.get(&category)) {
            (None, Some(n)) => diffs.push(I18nLocalePluralDiffView {
                category,
                op_kind: I18nLocaleCatalogDeltaOpKind::Add,
                previous_text: None,
                next_text: Some(n.clone()),
            }),
            (Some(p), None) => diffs.push(I18nLocalePluralDiffView {
                category,
                op_kind: I18nLocaleCatalogDeltaOpKind::Remove,
                previous_text: Some(p.clone()),
                next_text: None,
            }),
            (Some(p), Some(n)) if p != n => diffs.push(I18nLocalePluralDiffView {
                category,
                op_kind: I18nLocaleCatalogDeltaOpKind::Modify,
                previous_text: Some(p.clone()),
                next_text: Some(n.clone()),
            }),
            _ => {}
        }
    }
    diffs
}

fn build_placeholder_diffs(
    prev: &BTreeMap<String, I18nLocalePlaceholderType>,
    next: &BTreeMap<String, I18nLocalePlaceholderType>,
) -> Vec<I18nLocalePlaceholderDiffView> {
    let mut all_names = BTreeSet::new();
    for k in prev.keys() {
        all_names.insert(k.as_str());
    }
    for k in next.keys() {
        all_names.insert(k.as_str());
    }
    let mut diffs = Vec::new();
    for name in all_names {
        match (prev.get(name), next.get(name)) {
            (None, Some(&nt)) => diffs.push(I18nLocalePlaceholderDiffView {
                placeholder_name: name.to_owned(),
                op_kind: I18nLocaleCatalogDeltaOpKind::Add,
                previous_type: None,
                next_type: Some(nt),
            }),
            (Some(&pt), None) => diffs.push(I18nLocalePlaceholderDiffView {
                placeholder_name: name.to_owned(),
                op_kind: I18nLocaleCatalogDeltaOpKind::Remove,
                previous_type: Some(pt),
                next_type: None,
            }),
            (Some(&pt), Some(&nt)) if pt != nt => diffs.push(I18nLocalePlaceholderDiffView {
                placeholder_name: name.to_owned(),
                op_kind: I18nLocaleCatalogDeltaOpKind::Modify,
                previous_type: Some(pt),
                next_type: Some(nt),
            }),
            _ => {}
        }
    }
    diffs
}

fn format_diff_preview_summary(
    op_kind: I18nLocaleCatalogDeltaOpKind,
    char_delta: i64,
    plural_diff_count: usize,
    placeholder_diff_count: usize,
) -> String {
    let sign = if char_delta > 0 { "+" } else { "" };
    format!(
        "{}:chars({sign}{char_delta}),plurals({plural_diff_count}),placeholders({placeholder_diff_count})",
        op_kind.as_str()
    )
}

fn compute_contract_status(
    risk_flags: &[I18nLocaleCatalogDeltaRiskFlagView],
) -> I18nLocaleContractStatus {
    let mut has_warning = false;
    for flag in risk_flags {
        if flag.resolved || !flag.kind.is_contract_kind() {
            continue;
        }
        match flag.severity {
            I18nLocaleCatalogDeltaRiskSeverity::Blocking => {
                return I18nLocaleContractStatus::Violated;
            }
            I18nLocaleCatalogDeltaRiskSeverity::Warning => has_warning = true,
            I18nLocaleCatalogDeltaRiskSeverity::Info => {}
        }
    }
    if has_warning {
        I18nLocaleContractStatus::Warning
    } else {
        I18nLocaleContractStatus::Valid
    }
}

fn count_unresolved_by_severity<'a>(
    flags: impl Iterator<Item = &'a I18nLocaleCatalogDeltaRiskFlagView>,
    severity: I18nLocaleCatalogDeltaRiskSeverity,
) -> usize {
    flags
        .filter(|f| !f.resolved && f.severity == severity)
        .count()
}

// ---------------------------------------------------------------------------
// 聚合、筛选、排序与摘要哈希
// ---------------------------------------------------------------------------

fn build_batch_summary_view(
    batch: &BatchRecord,
    all_items: &[I18nLocaleCatalogDeltaPatchItemView],
) -> I18nLocaleCatalogDeltaBatchSummaryView {
    let mut total_entries = 0usize;
    let mut add_count = 0usize;
    let mut modify_count = 0usize;
    let mut remove_count = 0usize;
    let mut pending_count = 0usize;
    let mut approved_count = 0usize;
    let mut rejected_count = 0usize;
    let mut deferred_count = 0usize;
    let mut rolled_back_count = 0usize;
    let mut contract_violated_count = 0usize;
    let mut unresolved_blocking_count = 0usize;
    let mut unresolved_warning_count = 0usize;
    let mut affected_locales = BTreeSet::new();

    for item in all_items.iter().filter(|i| i.batch_id == batch.batch_id) {
        total_entries += 1;
        affected_locales.insert(item.locale.clone());
        match item.op_kind {
            I18nLocaleCatalogDeltaOpKind::Add => add_count += 1,
            I18nLocaleCatalogDeltaOpKind::Modify => modify_count += 1,
            I18nLocaleCatalogDeltaOpKind::Remove => remove_count += 1,
        }
        match item.review_status {
            I18nLocaleCatalogDeltaReviewStatus::Pending => pending_count += 1,
            I18nLocaleCatalogDeltaReviewStatus::Approved => approved_count += 1,
            I18nLocaleCatalogDeltaReviewStatus::Rejected => rejected_count += 1,
            I18nLocaleCatalogDeltaReviewStatus::Deferred => deferred_count += 1,
            I18nLocaleCatalogDeltaReviewStatus::RolledBack => rolled_back_count += 1,
        }
        if item.contract_status == I18nLocaleContractStatus::Violated {
            contract_violated_count += 1;
        }
        unresolved_blocking_count += item.unresolved_blocking_count;
        unresolved_warning_count += item.unresolved_warning_count;
    }

    let base_digest_matched = batch
        .expected_base_manifest_digest_blake3
        .as_ref()
        .is_none_or(|exp| exp == &batch.base_manifest_digest_blake3);

    let verdict = if unresolved_blocking_count > 0 || !base_digest_matched {
        I18nLocaleCatalogDeltaReviewVerdict::Blocked
    } else if unresolved_warning_count > 0 {
        I18nLocaleCatalogDeltaReviewVerdict::ReadyWithWarnings
    } else {
        I18nLocaleCatalogDeltaReviewVerdict::Ready
    };

    let mut view = I18nLocaleCatalogDeltaBatchSummaryView {
        batch_id: batch.batch_id.clone(),
        catalog_id: batch.catalog_id.clone(),
        base_locale: batch.base_locale.clone(),
        target_locale: batch.target_locale.clone(),
        base_fallback_locale: batch.base_fallback_locale.clone(),
        target_fallback_locale: batch.target_fallback_locale.clone(),
        logical_patch_version: batch.logical_patch_version,
        snapshot_seq: batch.snapshot_seq,
        base_manifest_digest_blake3: batch.base_manifest_digest_blake3.clone(),
        expected_base_manifest_digest_blake3: batch.expected_base_manifest_digest_blake3.clone(),
        base_digest_matched,
        target_manifest_digest_blake3: batch.target_manifest_digest_blake3.clone(),
        patch_digest_blake3: batch.patch_digest_blake3.clone(),
        rollback_plan_available: batch.rollback_plan_available,
        rollback_digest_blake3: batch.rollback_digest_blake3.clone(),
        applied_to_active: batch.applied_to_active,
        total_entries,
        add_count,
        modify_count,
        remove_count,
        pending_count,
        approved_count,
        rejected_count,
        deferred_count,
        rolled_back_count,
        contract_violated_count,
        unresolved_blocking_count,
        unresolved_warning_count,
        affected_locales: affected_locales.into_iter().collect(),
        tags: batch.tags.iter().cloned().collect(),
        notes: batch.notes.clone(),
        verdict,
        batch_digest_blake3: String::new(),
    };
    view.batch_digest_blake3 = compute_batch_digest(&view);
    view
}

fn build_diff_summary_view(
    all_items: &[I18nLocaleCatalogDeltaPatchItemView],
    batches: &BTreeMap<String, BatchRecord>,
) -> I18nLocaleCatalogDeltaDiffSummaryView {
    let mut add_count = 0usize;
    let mut modify_count = 0usize;
    let mut remove_count = 0usize;
    let mut plural_branch_changes = 0usize;
    let mut placeholder_contract_changes = 0usize;
    let mut net_default_char_delta = 0i64;
    let mut protected_entries_touched = 0usize;
    let mut width_budget_exceeded_count = 0usize;
    let mut bidi_violation_count = 0usize;
    let mut rollback_ready_count = 0usize;

    for item in all_items {
        match item.op_kind {
            I18nLocaleCatalogDeltaOpKind::Add => add_count += 1,
            I18nLocaleCatalogDeltaOpKind::Modify => modify_count += 1,
            I18nLocaleCatalogDeltaOpKind::Remove => remove_count += 1,
        }
        plural_branch_changes = plural_branch_changes.saturating_add(item.plural_diffs.len());
        placeholder_contract_changes =
            placeholder_contract_changes.saturating_add(item.placeholder_diffs.len());
        net_default_char_delta =
            net_default_char_delta.saturating_add(item.default_text_char_delta);

        let is_protected = item.previous_status == Some(I18nLocaleMessageStatus::Locked)
            || item
                .previous_protection_policy
                .is_some_and(|p| p != I18nLocaleMessageProtectionPolicy::Standard);
        if is_protected {
            protected_entries_touched += 1;
        }

        if item.risk_flags.iter().any(|r| {
            !r.resolved
                && r.kind == I18nLocaleCatalogDeltaRiskKind::CharWidthBudgetExceeded
                && r.severity == I18nLocaleCatalogDeltaRiskSeverity::Blocking
        }) {
            width_budget_exceeded_count += 1;
        }
        if item.risk_flags.iter().any(|r| {
            !r.resolved && r.kind == I18nLocaleCatalogDeltaRiskKind::IllegalBidiControlChar
        }) {
            bidi_violation_count += 1;
        }

        let batch_ready = batches
            .get(&item.batch_id)
            .is_some_and(|b| b.rollback_plan_available);
        if item.applied_to_active && item.rollback_supported && batch_ready {
            rollback_ready_count += 1;
        }
    }

    let mut diff = I18nLocaleCatalogDeltaDiffSummaryView {
        add_count,
        modify_count,
        remove_count,
        plural_branch_changes,
        placeholder_contract_changes,
        net_default_char_delta,
        protected_entries_touched,
        width_budget_exceeded_count,
        bidi_violation_count,
        rollback_ready_count,
        diff_digest_blake3: String::new(),
    };
    diff.diff_digest_blake3 = compute_diff_digest(&diff);
    diff
}

fn build_global_summary(
    batches: &BTreeMap<String, BatchRecord>,
    all_items: &[I18nLocaleCatalogDeltaPatchItemView],
    matching_entries: usize,
) -> I18nLocaleCatalogDeltaPatchSummary {
    let mut verdict_ready_count = 0usize;
    let mut verdict_warning_count = 0usize;
    let mut verdict_blocked_count = 0usize;
    let mut pending_count = 0usize;
    let mut approved_count = 0usize;
    let mut rejected_count = 0usize;
    let mut deferred_count = 0usize;
    let mut rolled_back_count = 0usize;
    let mut contract_valid_count = 0usize;
    let mut contract_warning_count = 0usize;
    let mut contract_violated_count = 0usize;
    let mut unresolved_blocking_total = 0usize;
    let mut unresolved_warning_total = 0usize;
    let mut unresolved_info_total = 0usize;
    let mut annotation_total = 0usize;

    for item in all_items {
        match item.verdict {
            I18nLocaleCatalogDeltaReviewVerdict::Ready => verdict_ready_count += 1,
            I18nLocaleCatalogDeltaReviewVerdict::ReadyWithWarnings => verdict_warning_count += 1,
            I18nLocaleCatalogDeltaReviewVerdict::Blocked => verdict_blocked_count += 1,
        }
        match item.review_status {
            I18nLocaleCatalogDeltaReviewStatus::Pending => pending_count += 1,
            I18nLocaleCatalogDeltaReviewStatus::Approved => approved_count += 1,
            I18nLocaleCatalogDeltaReviewStatus::Rejected => rejected_count += 1,
            I18nLocaleCatalogDeltaReviewStatus::Deferred => deferred_count += 1,
            I18nLocaleCatalogDeltaReviewStatus::RolledBack => rolled_back_count += 1,
        }
        match item.contract_status {
            I18nLocaleContractStatus::Valid => contract_valid_count += 1,
            I18nLocaleContractStatus::Warning => contract_warning_count += 1,
            I18nLocaleContractStatus::Violated => contract_violated_count += 1,
        }
        unresolved_blocking_total += item.unresolved_blocking_count;
        unresolved_warning_total += item.unresolved_warning_count;
        unresolved_info_total += item.unresolved_info_count;
        annotation_total += item.annotations.len();
    }

    let any_batch_base_mismatch = batches.values().any(|b| {
        b.expected_base_manifest_digest_blake3
            .as_ref()
            .is_some_and(|exp| exp != &b.base_manifest_digest_blake3)
    });

    let overall_verdict = if unresolved_blocking_total > 0 || any_batch_base_mismatch {
        I18nLocaleCatalogDeltaReviewVerdict::Blocked
    } else if unresolved_warning_total > 0 {
        I18nLocaleCatalogDeltaReviewVerdict::ReadyWithWarnings
    } else {
        I18nLocaleCatalogDeltaReviewVerdict::Ready
    };

    I18nLocaleCatalogDeltaPatchSummary {
        total_batches: batches.len(),
        total_entries: all_items.len(),
        matching_entries,
        overall_verdict,
        verdict_ready_count,
        verdict_warning_count,
        verdict_blocked_count,
        pending_count,
        approved_count,
        rejected_count,
        deferred_count,
        rolled_back_count,
        contract_valid_count,
        contract_warning_count,
        contract_violated_count,
        unresolved_blocking_total,
        unresolved_warning_total,
        unresolved_info_total,
        annotation_total,
    }
}

fn matches_filter(
    item: &I18nLocaleCatalogDeltaPatchItemView,
    filter: &I18nLocaleCatalogDeltaFilter,
) -> bool {
    if let Some(ref b) = filter.batch_id
        && &item.batch_id != b
    {
        return false;
    }
    if let Some(ref loc) = filter.locale
        && &item.locale != loc
    {
        return false;
    }
    if let Some(op) = filter.op_kind
        && item.op_kind != op
    {
        return false;
    }
    if let Some(policy) = filter.protection_policy {
        let effective = item
            .previous_protection_policy
            .or(item.next_protection_policy);
        if effective != Some(policy) {
            return false;
        }
    }
    if let Some(st) = filter.review_status
        && item.review_status != st
    {
        return false;
    }
    if let Some(min_sev) = filter.min_risk_severity {
        let max_unresolved = item
            .risk_flags
            .iter()
            .filter(|r| !r.resolved)
            .map(|r| r.severity.rank())
            .max()
            .unwrap_or(0);
        if max_unresolved < min_sev.rank() {
            return false;
        }
    }
    if let Some(cs) = filter.contract_status
        && item.contract_status != cs
    {
        return false;
    }
    if filter.issues_only
        && item.unresolved_blocking_count == 0
        && item.unresolved_warning_count == 0
    {
        return false;
    }
    if filter.rollback_capable_only && !item.rollback_allowed {
        return false;
    }
    if !filter.keyword.is_empty() {
        let needle = filter.keyword.to_ascii_lowercase();
        let in_basic = item.entry_id.to_ascii_lowercase().contains(&needle)
            || item.batch_id.to_ascii_lowercase().contains(&needle)
            || item.locale.to_ascii_lowercase().contains(&needle)
            || item.message_key.to_ascii_lowercase().contains(&needle)
            || item
                .diff_preview_summary
                .to_ascii_lowercase()
                .contains(&needle);
        let in_texts = item
            .previous_default_text
            .as_deref()
            .is_some_and(|s| s.to_ascii_lowercase().contains(&needle))
            || item
                .next_default_text
                .as_deref()
                .is_some_and(|s| s.to_ascii_lowercase().contains(&needle));
        let in_plurals = item.plural_diffs.iter().any(|p| {
            p.previous_text
                .as_deref()
                .is_some_and(|s| s.to_ascii_lowercase().contains(&needle))
                || p.next_text
                    .as_deref()
                    .is_some_and(|s| s.to_ascii_lowercase().contains(&needle))
        });
        let in_risks = item.risk_flags.iter().any(|r| {
            r.code.to_ascii_lowercase().contains(&needle)
                || r.detail.to_ascii_lowercase().contains(&needle)
        });
        let in_annotations = item.annotations.iter().any(|a| {
            a.author.to_ascii_lowercase().contains(&needle)
                || a.body.to_ascii_lowercase().contains(&needle)
        });
        if !(in_basic || in_texts || in_plurals || in_risks || in_annotations) {
            return false;
        }
    }
    true
}

fn compare_items(
    a: &I18nLocaleCatalogDeltaPatchItemView,
    b: &I18nLocaleCatalogDeltaPatchItemView,
    order: I18nLocaleCatalogDeltaSortOrder,
) -> Ordering {
    match order {
        I18nLocaleCatalogDeltaSortOrder::RiskDescThenKeyAsc => b
            .unresolved_blocking_count
            .cmp(&a.unresolved_blocking_count)
            .then_with(|| b.unresolved_warning_count.cmp(&a.unresolved_warning_count))
            .then_with(|| a.locale.cmp(&b.locale))
            .then_with(|| a.message_key.cmp(&b.message_key))
            .then_with(|| a.entry_id.cmp(&b.entry_id)),
        I18nLocaleCatalogDeltaSortOrder::IdAsc => a.entry_id.cmp(&b.entry_id),
        I18nLocaleCatalogDeltaSortOrder::LocaleAscThenKeyAsc => a
            .locale
            .cmp(&b.locale)
            .then_with(|| a.message_key.cmp(&b.message_key))
            .then_with(|| a.entry_id.cmp(&b.entry_id)),
        I18nLocaleCatalogDeltaSortOrder::MessageKeyAscThenLocaleAsc => a
            .message_key
            .cmp(&b.message_key)
            .then_with(|| a.locale.cmp(&b.locale))
            .then_with(|| a.entry_id.cmp(&b.entry_id)),
        I18nLocaleCatalogDeltaSortOrder::CharDeltaAbsDescThenIdAsc => b
            .default_text_char_delta
            .unsigned_abs()
            .cmp(&a.default_text_char_delta.unsigned_abs())
            .then_with(|| a.entry_id.cmp(&b.entry_id)),
        I18nLocaleCatalogDeltaSortOrder::BatchSeqAscThenIdAsc => a
            .batch_snapshot_seq
            .cmp(&b.batch_snapshot_seq)
            .then_with(|| a.batch_id.cmp(&b.batch_id))
            .then_with(|| a.entry_id.cmp(&b.entry_id)),
    }
}

fn compute_item_digest(item: &I18nLocaleCatalogDeltaPatchItemView) -> String {
    let mut h = Blake3Hasher::new();
    h.write_bytes(I18N_LOCALE_CATALOG_DELTA_ITEM_DIGEST_DOMAIN);
    hash_str(&mut h, &item.entry_id);
    hash_str(&mut h, &item.batch_id);
    h.write_u64(item.batch_snapshot_seq);
    hash_str(&mut h, &item.locale);
    hash_str(&mut h, &item.message_key);
    hash_str(&mut h, item.op_kind.as_str());
    hash_opt_str(&mut h, item.previous_default_text.as_deref());
    hash_opt_str(&mut h, item.next_default_text.as_deref());
    h.write_i64(item.default_text_char_delta);
    h.write_u32(item.max_observed_char_width);
    hash_opt_u32(&mut h, item.max_char_width);
    h.write_u64(item.previous_plural_count as u64);
    h.write_u64(item.next_plural_count as u64);
    h.write_u64(item.plural_diffs.len() as u64);
    for p in &item.plural_diffs {
        hash_str(&mut h, p.category.as_str());
        hash_str(&mut h, p.op_kind.as_str());
        hash_opt_str(&mut h, p.previous_text.as_deref());
        hash_opt_str(&mut h, p.next_text.as_deref());
    }
    h.write_u64(item.placeholder_diffs.len() as u64);
    for p in &item.placeholder_diffs {
        hash_str(&mut h, &p.placeholder_name);
        hash_str(&mut h, p.op_kind.as_str());
        hash_opt_str(
            &mut h,
            p.previous_type.map(I18nLocalePlaceholderType::as_str),
        );
        hash_opt_str(&mut h, p.next_type.map(I18nLocalePlaceholderType::as_str));
    }
    hash_str(&mut h, &item.diff_preview_summary);
    hash_opt_str(
        &mut h,
        item.previous_status.map(I18nLocaleMessageStatus::as_str),
    );
    hash_opt_str(
        &mut h,
        item.next_status.map(I18nLocaleMessageStatus::as_str),
    );
    hash_opt_str(
        &mut h,
        item.previous_protection_policy
            .map(I18nLocaleMessageProtectionPolicy::as_str),
    );
    hash_opt_str(
        &mut h,
        item.next_protection_policy
            .map(I18nLocaleMessageProtectionPolicy::as_str),
    );
    hash_str(&mut h, item.contract_status.as_str());
    h.write_bool(item.precondition_matched);
    h.write_bool(item.rollback_supported);
    h.write_bool(item.applied_to_active);
    hash_str(&mut h, item.review_status.as_str());
    hash_str(&mut h, item.verdict.as_str());
    h.write_bool(item.approve_allowed);
    h.write_bool(item.rollback_allowed);
    h.write_u64(item.unresolved_blocking_count as u64);
    h.write_u64(item.unresolved_warning_count as u64);
    h.write_u64(item.unresolved_info_count as u64);
    h.write_u64(item.risk_flags.len() as u64);
    for r in &item.risk_flags {
        hash_str(&mut h, &r.risk_id);
        hash_str(&mut h, r.kind.as_str());
        hash_str(&mut h, r.severity.as_str());
        hash_str(&mut h, &r.code);
        hash_str(&mut h, &r.detail);
        h.write_bool(r.resolved);
        h.write_bool(r.auto_detected);
    }
    h.write_u64(item.annotations.len() as u64);
    for a in &item.annotations {
        hash_str(&mut h, &a.annotation_id);
        hash_str(&mut h, &a.author);
        h.write_u64(a.logical_tick);
        hash_str(&mut h, &a.body);
        hash_opt_str(&mut h, a.linked_risk_code.as_deref());
    }
    hash_to_hex(&h.finalize())
}

fn compute_batch_digest(batch: &I18nLocaleCatalogDeltaBatchSummaryView) -> String {
    let mut h = Blake3Hasher::new();
    h.write_bytes(I18N_LOCALE_CATALOG_DELTA_BATCH_DIGEST_DOMAIN);
    hash_str(&mut h, &batch.batch_id);
    hash_str(&mut h, &batch.catalog_id);
    hash_str(&mut h, &batch.base_locale);
    hash_str(&mut h, &batch.target_locale);
    hash_str(&mut h, &batch.base_fallback_locale);
    hash_str(&mut h, &batch.target_fallback_locale);
    h.write_u64(batch.logical_patch_version);
    h.write_u64(batch.snapshot_seq);
    hash_str(&mut h, &batch.base_manifest_digest_blake3);
    hash_opt_str(
        &mut h,
        batch.expected_base_manifest_digest_blake3.as_deref(),
    );
    h.write_bool(batch.base_digest_matched);
    hash_str(&mut h, &batch.target_manifest_digest_blake3);
    hash_str(&mut h, &batch.patch_digest_blake3);
    h.write_bool(batch.rollback_plan_available);
    hash_opt_str(&mut h, batch.rollback_digest_blake3.as_deref());
    h.write_bool(batch.applied_to_active);
    h.write_u64(batch.total_entries as u64);
    h.write_u64(batch.add_count as u64);
    h.write_u64(batch.modify_count as u64);
    h.write_u64(batch.remove_count as u64);
    h.write_u64(batch.pending_count as u64);
    h.write_u64(batch.approved_count as u64);
    h.write_u64(batch.rejected_count as u64);
    h.write_u64(batch.deferred_count as u64);
    h.write_u64(batch.rolled_back_count as u64);
    h.write_u64(batch.contract_violated_count as u64);
    h.write_u64(batch.unresolved_blocking_count as u64);
    h.write_u64(batch.unresolved_warning_count as u64);
    hash_str_slice(&mut h, &batch.affected_locales);
    hash_str_slice(&mut h, &batch.tags);
    hash_str(&mut h, &batch.notes);
    hash_str(&mut h, batch.verdict.as_str());
    hash_to_hex(&h.finalize())
}

fn compute_diff_digest(diff: &I18nLocaleCatalogDeltaDiffSummaryView) -> String {
    let mut h = Blake3Hasher::new();
    h.write_bytes(I18N_LOCALE_CATALOG_DELTA_DIFF_DIGEST_DOMAIN);
    h.write_u64(diff.add_count as u64);
    h.write_u64(diff.modify_count as u64);
    h.write_u64(diff.remove_count as u64);
    h.write_u64(diff.plural_branch_changes as u64);
    h.write_u64(diff.placeholder_contract_changes as u64);
    h.write_i64(diff.net_default_char_delta);
    h.write_u64(diff.protected_entries_touched as u64);
    h.write_u64(diff.width_budget_exceeded_count as u64);
    h.write_u64(diff.bidi_violation_count as u64);
    h.write_u64(diff.rollback_ready_count as u64);
    hash_to_hex(&h.finalize())
}

fn compute_view_digest(view: &I18nLocaleCatalogDeltaPatchView) -> String {
    let mut h = Blake3Hasher::new();
    h.write_bytes(I18N_LOCALE_CATALOG_DELTA_VIEW_DIGEST_DOMAIN);
    h.write_u32(view.schema_version);
    h.write_u64(view.view_revision);
    hash_str(&mut h, &view.state_digest_blake3);
    hash_filter(&mut h, &view.filter);
    hash_str(&mut h, view.sort_order.as_str());
    h.write_u64(view.pagination.page_index as u64);
    h.write_u64(view.pagination.page_size as u64);
    h.write_u64(view.pagination.total_matching_items as u64);
    h.write_u64(view.pagination.total_pages as u64);
    h.write_bool(view.pagination.has_prev_page);
    h.write_bool(view.pagination.has_next_page);
    h.write_u64(view.summary.total_batches as u64);
    h.write_u64(view.summary.total_entries as u64);
    h.write_u64(view.summary.matching_entries as u64);
    hash_str(&mut h, view.summary.overall_verdict.as_str());
    h.write_u64(view.summary.verdict_ready_count as u64);
    h.write_u64(view.summary.verdict_warning_count as u64);
    h.write_u64(view.summary.verdict_blocked_count as u64);
    h.write_u64(view.summary.pending_count as u64);
    h.write_u64(view.summary.approved_count as u64);
    h.write_u64(view.summary.rejected_count as u64);
    h.write_u64(view.summary.deferred_count as u64);
    h.write_u64(view.summary.rolled_back_count as u64);
    h.write_u64(view.summary.contract_valid_count as u64);
    h.write_u64(view.summary.contract_warning_count as u64);
    h.write_u64(view.summary.contract_violated_count as u64);
    h.write_u64(view.summary.unresolved_blocking_total as u64);
    h.write_u64(view.summary.unresolved_warning_total as u64);
    h.write_u64(view.summary.unresolved_info_total as u64);
    h.write_u64(view.summary.annotation_total as u64);
    hash_str(&mut h, &view.diff_summary.diff_digest_blake3);
    h.write_u64(view.batches.len() as u64);
    for b in &view.batches {
        hash_str(&mut h, &b.batch_digest_blake3);
    }
    h.write_u64(view.items.len() as u64);
    for i in &view.items {
        hash_str(&mut h, &i.item_digest_blake3);
    }
    hash_opt_str(&mut h, view.selected_entry_id.as_deref());
    hash_opt_str(
        &mut h,
        view.selected_detail
            .as_ref()
            .map(|d| d.item_digest_blake3.as_str()),
    );
    hash_decision_state(&mut h, &view.decision_state);
    hash_batch_decision_state(&mut h, &view.batch_decision_state);
    hash_to_hex(&h.finalize())
}

fn hash_str(h: &mut Blake3Hasher, s: &str) {
    h.write_u64(s.len() as u64);
    h.write_bytes(s.as_bytes());
}

fn hash_opt_str(h: &mut Blake3Hasher, s: Option<&str>) {
    match s {
        Some(v) => {
            h.write_bool(true);
            hash_str(h, v);
        }
        None => h.write_bool(false),
    }
}

fn hash_opt_u32(h: &mut Blake3Hasher, v: Option<u32>) {
    match v {
        Some(n) => {
            h.write_bool(true);
            h.write_u32(n);
        }
        None => h.write_bool(false),
    }
}

fn hash_str_slice(h: &mut Blake3Hasher, list: &[String]) {
    h.write_u64(list.len() as u64);
    for s in list {
        hash_str(h, s);
    }
}

fn hash_filter(h: &mut Blake3Hasher, f: &I18nLocaleCatalogDeltaFilter) {
    hash_opt_str(h, f.batch_id.as_deref());
    hash_opt_str(h, f.locale.as_deref());
    hash_opt_str(h, f.op_kind.map(I18nLocaleCatalogDeltaOpKind::as_str));
    hash_opt_str(
        h,
        f.protection_policy
            .map(I18nLocaleMessageProtectionPolicy::as_str),
    );
    hash_opt_str(
        h,
        f.review_status
            .map(I18nLocaleCatalogDeltaReviewStatus::as_str),
    );
    hash_opt_str(
        h,
        f.min_risk_severity
            .map(I18nLocaleCatalogDeltaRiskSeverity::as_str),
    );
    hash_opt_str(h, f.contract_status.map(I18nLocaleContractStatus::as_str));
    h.write_bool(f.issues_only);
    h.write_bool(f.rollback_capable_only);
    hash_str(h, &f.keyword);
}

fn hash_decision_state(h: &mut Blake3Hasher, d: &I18nLocaleCatalogDeltaDecisionStateView) {
    hash_str(h, d.phase.as_str());
    hash_opt_str(h, d.entry_id.as_deref());
    hash_opt_str(
        h,
        d.target.map(I18nLocaleCatalogDeltaDecisionTarget::as_str),
    );
    hash_opt_str(h, d.reason.as_deref());
    hash_opt_str(h, d.confirmation_token.as_deref());
    hash_opt_str(h, d.last_completed_entry_id.as_deref());
    hash_opt_str(
        h,
        d.last_completed_target
            .map(I18nLocaleCatalogDeltaDecisionTarget::as_str),
    );
}

fn hash_batch_decision_state(
    h: &mut Blake3Hasher,
    d: &I18nLocaleCatalogDeltaBatchDecisionStateView,
) {
    hash_str(h, d.phase.as_str());
    hash_str_slice(h, &d.entry_ids);
    hash_opt_str(
        h,
        d.target.map(I18nLocaleCatalogDeltaDecisionTarget::as_str),
    );
    hash_opt_str(h, d.reason.as_deref());
    hash_opt_str(h, d.confirmation_token.as_deref());
    h.write_u64(d.last_completed_count as u64);
    hash_opt_str(
        h,
        d.last_completed_target
            .map(I18nLocaleCatalogDeltaDecisionTarget::as_str),
    );
}

// ---------------------------------------------------------------------------
// 规范 JSON 编码器
// ---------------------------------------------------------------------------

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

fn write_json_opt_str(v: Option<&str>, out: &mut String) {
    match v {
        Some(s) => write_json_str(s, out),
        None => out.push_str("null"),
    }
}

fn write_json_opt_u32(v: Option<u32>, out: &mut String) {
    match v {
        Some(n) => {
            let _ = write!(out, "{n}");
        }
        None => out.push_str("null"),
    }
}

fn write_json_str_slice(list: &[String], out: &mut String) {
    out.push('[');
    for (idx, s) in list.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_str(s, out);
    }
    out.push(']');
}

fn write_filter_json(f: &I18nLocaleCatalogDeltaFilter, out: &mut String) {
    out.push_str("{\"batch_id\":");
    write_json_opt_str(f.batch_id.as_deref(), out);
    out.push_str(",\"locale\":");
    write_json_opt_str(f.locale.as_deref(), out);
    out.push_str(",\"op_kind\":");
    write_json_opt_str(f.op_kind.map(I18nLocaleCatalogDeltaOpKind::as_str), out);
    out.push_str(",\"protection_policy\":");
    write_json_opt_str(
        f.protection_policy
            .map(I18nLocaleMessageProtectionPolicy::as_str),
        out,
    );
    out.push_str(",\"review_status\":");
    write_json_opt_str(
        f.review_status
            .map(I18nLocaleCatalogDeltaReviewStatus::as_str),
        out,
    );
    out.push_str(",\"min_risk_severity\":");
    write_json_opt_str(
        f.min_risk_severity
            .map(I18nLocaleCatalogDeltaRiskSeverity::as_str),
        out,
    );
    out.push_str(",\"contract_status\":");
    write_json_opt_str(f.contract_status.map(I18nLocaleContractStatus::as_str), out);
    let _ = write!(
        out,
        ",\"issues_only\":{},\"rollback_capable_only\":{},\"keyword\":",
        f.issues_only, f.rollback_capable_only
    );
    write_json_str(&f.keyword, out);
    out.push('}');
}

fn write_pagination_json(p: &I18nLocaleCatalogDeltaPagination, out: &mut String) {
    let _ = write!(
        out,
        "{{\"page_index\":{},\"page_size\":{},\"total_matching_items\":{},\"total_pages\":{},\"has_prev_page\":{},\"has_next_page\":{}}}",
        p.page_index,
        p.page_size,
        p.total_matching_items,
        p.total_pages,
        p.has_prev_page,
        p.has_next_page
    );
}

fn write_summary_json(s: &I18nLocaleCatalogDeltaPatchSummary, out: &mut String) {
    let _ = write!(
        out,
        "{{\"total_batches\":{},\"total_entries\":{},\"matching_entries\":{},\"overall_verdict\":",
        s.total_batches, s.total_entries, s.matching_entries
    );
    write_json_str(s.overall_verdict.as_str(), out);
    let _ = write!(
        out,
        ",\"verdict_ready_count\":{},\"verdict_warning_count\":{},\"verdict_blocked_count\":{},\"pending_count\":{},\"approved_count\":{},\"rejected_count\":{},\"deferred_count\":{},\"rolled_back_count\":{},\"contract_valid_count\":{},\"contract_warning_count\":{},\"contract_violated_count\":{},\"unresolved_blocking_total\":{},\"unresolved_warning_total\":{},\"unresolved_info_total\":{},\"annotation_total\":{}}}",
        s.verdict_ready_count,
        s.verdict_warning_count,
        s.verdict_blocked_count,
        s.pending_count,
        s.approved_count,
        s.rejected_count,
        s.deferred_count,
        s.rolled_back_count,
        s.contract_valid_count,
        s.contract_warning_count,
        s.contract_violated_count,
        s.unresolved_blocking_total,
        s.unresolved_warning_total,
        s.unresolved_info_total,
        s.annotation_total
    );
}

fn write_diff_summary_json(d: &I18nLocaleCatalogDeltaDiffSummaryView, out: &mut String) {
    let _ = write!(
        out,
        "{{\"add_count\":{},\"modify_count\":{},\"remove_count\":{},\"plural_branch_changes\":{},\"placeholder_contract_changes\":{},\"net_default_char_delta\":{},\"protected_entries_touched\":{},\"width_budget_exceeded_count\":{},\"bidi_violation_count\":{},\"rollback_ready_count\":{},\"diff_digest_blake3\":",
        d.add_count,
        d.modify_count,
        d.remove_count,
        d.plural_branch_changes,
        d.placeholder_contract_changes,
        d.net_default_char_delta,
        d.protected_entries_touched,
        d.width_budget_exceeded_count,
        d.bidi_violation_count,
        d.rollback_ready_count
    );
    write_json_str(&d.diff_digest_blake3, out);
    out.push('}');
}

fn write_batch_json(b: &I18nLocaleCatalogDeltaBatchSummaryView, out: &mut String) {
    out.push_str("{\"batch_id\":");
    write_json_str(&b.batch_id, out);
    out.push_str(",\"catalog_id\":");
    write_json_str(&b.catalog_id, out);
    out.push_str(",\"base_locale\":");
    write_json_str(&b.base_locale, out);
    out.push_str(",\"target_locale\":");
    write_json_str(&b.target_locale, out);
    out.push_str(",\"base_fallback_locale\":");
    write_json_str(&b.base_fallback_locale, out);
    out.push_str(",\"target_fallback_locale\":");
    write_json_str(&b.target_fallback_locale, out);
    let _ = write!(
        out,
        ",\"logical_patch_version\":{},\"snapshot_seq\":{},\"base_manifest_digest_blake3\":",
        b.logical_patch_version, b.snapshot_seq
    );
    write_json_str(&b.base_manifest_digest_blake3, out);
    out.push_str(",\"expected_base_manifest_digest_blake3\":");
    write_json_opt_str(b.expected_base_manifest_digest_blake3.as_deref(), out);
    let _ = write!(
        out,
        ",\"base_digest_matched\":{},\"target_manifest_digest_blake3\":",
        b.base_digest_matched
    );
    write_json_str(&b.target_manifest_digest_blake3, out);
    out.push_str(",\"patch_digest_blake3\":");
    write_json_str(&b.patch_digest_blake3, out);
    let _ = write!(
        out,
        ",\"rollback_plan_available\":{},\"rollback_digest_blake3\":",
        b.rollback_plan_available
    );
    write_json_opt_str(b.rollback_digest_blake3.as_deref(), out);
    let _ = write!(
        out,
        ",\"applied_to_active\":{},\"total_entries\":{},\"add_count\":{},\"modify_count\":{},\"remove_count\":{},\"pending_count\":{},\"approved_count\":{},\"rejected_count\":{},\"deferred_count\":{},\"rolled_back_count\":{},\"contract_violated_count\":{},\"unresolved_blocking_count\":{},\"unresolved_warning_count\":{},\"affected_locales\":",
        b.applied_to_active,
        b.total_entries,
        b.add_count,
        b.modify_count,
        b.remove_count,
        b.pending_count,
        b.approved_count,
        b.rejected_count,
        b.deferred_count,
        b.rolled_back_count,
        b.contract_violated_count,
        b.unresolved_blocking_count,
        b.unresolved_warning_count
    );
    write_json_str_slice(&b.affected_locales, out);
    out.push_str(",\"tags\":");
    write_json_str_slice(&b.tags, out);
    out.push_str(",\"notes\":");
    write_json_str(&b.notes, out);
    out.push_str(",\"verdict\":");
    write_json_str(b.verdict.as_str(), out);
    out.push_str(",\"batch_digest_blake3\":");
    write_json_str(&b.batch_digest_blake3, out);
    out.push('}');
}

fn write_plural_diff_json(p: &I18nLocalePluralDiffView, out: &mut String) {
    out.push_str("{\"category\":");
    write_json_str(p.category.as_str(), out);
    out.push_str(",\"op_kind\":");
    write_json_str(p.op_kind.as_str(), out);
    out.push_str(",\"previous_text\":");
    write_json_opt_str(p.previous_text.as_deref(), out);
    out.push_str(",\"next_text\":");
    write_json_opt_str(p.next_text.as_deref(), out);
    out.push('}');
}

fn write_placeholder_diff_json(p: &I18nLocalePlaceholderDiffView, out: &mut String) {
    out.push_str("{\"placeholder_name\":");
    write_json_str(&p.placeholder_name, out);
    out.push_str(",\"op_kind\":");
    write_json_str(p.op_kind.as_str(), out);
    out.push_str(",\"previous_type\":");
    write_json_opt_str(p.previous_type.map(I18nLocalePlaceholderType::as_str), out);
    out.push_str(",\"next_type\":");
    write_json_opt_str(p.next_type.map(I18nLocalePlaceholderType::as_str), out);
    out.push('}');
}

fn write_risk_flag_json(r: &I18nLocaleCatalogDeltaRiskFlagView, out: &mut String) {
    out.push_str("{\"risk_id\":");
    write_json_str(&r.risk_id, out);
    out.push_str(",\"kind\":");
    write_json_str(r.kind.as_str(), out);
    out.push_str(",\"severity\":");
    write_json_str(r.severity.as_str(), out);
    out.push_str(",\"code\":");
    write_json_str(&r.code, out);
    out.push_str(",\"detail\":");
    write_json_str(&r.detail, out);
    let _ = write!(
        out,
        ",\"resolved\":{},\"auto_detected\":{}}}",
        r.resolved, r.auto_detected
    );
}

fn write_annotation_json(a: &I18nLocaleCatalogDeltaAnnotationView, out: &mut String) {
    out.push_str("{\"annotation_id\":");
    write_json_str(&a.annotation_id, out);
    out.push_str(",\"author\":");
    write_json_str(&a.author, out);
    let _ = write!(out, ",\"logical_tick\":{},\"body\":", a.logical_tick);
    write_json_str(&a.body, out);
    out.push_str(",\"linked_risk_code\":");
    write_json_opt_str(a.linked_risk_code.as_deref(), out);
    out.push('}');
}

fn write_item_json(item: &I18nLocaleCatalogDeltaPatchItemView, out: &mut String) {
    out.push_str("{\"entry_id\":");
    write_json_str(&item.entry_id, out);
    out.push_str(",\"batch_id\":");
    write_json_str(&item.batch_id, out);
    let _ = write!(
        out,
        ",\"batch_snapshot_seq\":{},\"locale\":",
        item.batch_snapshot_seq
    );
    write_json_str(&item.locale, out);
    out.push_str(",\"message_key\":");
    write_json_str(&item.message_key, out);
    out.push_str(",\"op_kind\":");
    write_json_str(item.op_kind.as_str(), out);
    out.push_str(",\"previous_default_text\":");
    write_json_opt_str(item.previous_default_text.as_deref(), out);
    out.push_str(",\"next_default_text\":");
    write_json_opt_str(item.next_default_text.as_deref(), out);
    let _ = write!(
        out,
        ",\"default_text_char_delta\":{},\"max_observed_char_width\":{},\"max_char_width\":",
        item.default_text_char_delta, item.max_observed_char_width
    );
    write_json_opt_u32(item.max_char_width, out);
    let _ = write!(
        out,
        ",\"previous_plural_count\":{},\"next_plural_count\":{},\"plural_diffs\":[",
        item.previous_plural_count, item.next_plural_count
    );
    for (idx, p) in item.plural_diffs.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_plural_diff_json(p, out);
    }
    out.push_str("],\"placeholder_diffs\":[");
    for (idx, p) in item.placeholder_diffs.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_placeholder_diff_json(p, out);
    }
    out.push_str("],\"diff_preview_summary\":");
    write_json_str(&item.diff_preview_summary, out);
    out.push_str(",\"previous_status\":");
    write_json_opt_str(
        item.previous_status.map(I18nLocaleMessageStatus::as_str),
        out,
    );
    out.push_str(",\"next_status\":");
    write_json_opt_str(item.next_status.map(I18nLocaleMessageStatus::as_str), out);
    out.push_str(",\"previous_protection_policy\":");
    write_json_opt_str(
        item.previous_protection_policy
            .map(I18nLocaleMessageProtectionPolicy::as_str),
        out,
    );
    out.push_str(",\"next_protection_policy\":");
    write_json_opt_str(
        item.next_protection_policy
            .map(I18nLocaleMessageProtectionPolicy::as_str),
        out,
    );
    out.push_str(",\"contract_status\":");
    write_json_str(item.contract_status.as_str(), out);
    let _ = write!(
        out,
        ",\"precondition_matched\":{},\"rollback_supported\":{},\"applied_to_active\":{},\"review_status\":",
        item.precondition_matched, item.rollback_supported, item.applied_to_active
    );
    write_json_str(item.review_status.as_str(), out);
    out.push_str(",\"verdict\":");
    write_json_str(item.verdict.as_str(), out);
    let _ = write!(
        out,
        ",\"approve_allowed\":{},\"rollback_allowed\":{},\"unresolved_blocking_count\":{},\"unresolved_warning_count\":{},\"unresolved_info_count\":{},\"risk_flags\":[",
        item.approve_allowed,
        item.rollback_allowed,
        item.unresolved_blocking_count,
        item.unresolved_warning_count,
        item.unresolved_info_count
    );
    for (idx, r) in item.risk_flags.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_risk_flag_json(r, out);
    }
    out.push_str("],\"annotations\":[");
    for (idx, a) in item.annotations.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_annotation_json(a, out);
    }
    out.push_str("],\"item_digest_blake3\":");
    write_json_str(&item.item_digest_blake3, out);
    out.push('}');
}

fn write_decision_state_json(d: &I18nLocaleCatalogDeltaDecisionStateView, out: &mut String) {
    out.push_str("{\"phase\":");
    write_json_str(d.phase.as_str(), out);
    out.push_str(",\"entry_id\":");
    write_json_opt_str(d.entry_id.as_deref(), out);
    out.push_str(",\"target\":");
    write_json_opt_str(
        d.target.map(I18nLocaleCatalogDeltaDecisionTarget::as_str),
        out,
    );
    out.push_str(",\"reason\":");
    write_json_opt_str(d.reason.as_deref(), out);
    out.push_str(",\"confirmation_token\":");
    write_json_opt_str(d.confirmation_token.as_deref(), out);
    out.push_str(",\"last_completed_entry_id\":");
    write_json_opt_str(d.last_completed_entry_id.as_deref(), out);
    out.push_str(",\"last_completed_target\":");
    write_json_opt_str(
        d.last_completed_target
            .map(I18nLocaleCatalogDeltaDecisionTarget::as_str),
        out,
    );
    out.push('}');
}

fn write_batch_decision_state_json(
    d: &I18nLocaleCatalogDeltaBatchDecisionStateView,
    out: &mut String,
) {
    out.push_str("{\"phase\":");
    write_json_str(d.phase.as_str(), out);
    out.push_str(",\"entry_ids\":");
    write_json_str_slice(&d.entry_ids, out);
    out.push_str(",\"target\":");
    write_json_opt_str(
        d.target.map(I18nLocaleCatalogDeltaDecisionTarget::as_str),
        out,
    );
    out.push_str(",\"reason\":");
    write_json_opt_str(d.reason.as_deref(), out);
    out.push_str(",\"confirmation_token\":");
    write_json_opt_str(d.confirmation_token.as_deref(), out);
    let _ = write!(
        out,
        ",\"last_completed_count\":{},\"last_completed_target\":",
        d.last_completed_count
    );
    write_json_opt_str(
        d.last_completed_target
            .map(I18nLocaleCatalogDeltaDecisionTarget::as_str),
        out,
    );
    out.push('}');
}

fn write_view_json(view: &I18nLocaleCatalogDeltaPatchView, out: &mut String) {
    let _ = write!(
        out,
        "{{\"schema_version\":{},\"view_revision\":{},\"state_digest_blake3\":",
        view.schema_version, view.view_revision
    );
    write_json_str(&view.state_digest_blake3, out);
    out.push_str(",\"filter\":");
    write_filter_json(&view.filter, out);
    out.push_str(",\"sort_order\":");
    write_json_str(view.sort_order.as_str(), out);
    out.push_str(",\"pagination\":");
    write_pagination_json(&view.pagination, out);
    out.push_str(",\"summary\":");
    write_summary_json(&view.summary, out);
    out.push_str(",\"diff_summary\":");
    write_diff_summary_json(&view.diff_summary, out);
    out.push_str(",\"batches\":[");
    for (idx, b) in view.batches.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_batch_json(b, out);
    }
    out.push_str("],\"items\":[");
    for (idx, item) in view.items.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_item_json(item, out);
    }
    out.push_str("],\"selected_entry_id\":");
    write_json_opt_str(view.selected_entry_id.as_deref(), out);
    out.push_str(",\"selected_detail\":");
    match &view.selected_detail {
        Some(detail) => write_item_json(detail, out),
        None => out.push_str("null"),
    }
    out.push_str(",\"decision_state\":");
    write_decision_state_json(&view.decision_state, out);
    out.push_str(",\"batch_decision_state\":");
    write_batch_decision_state_json(&view.batch_decision_state, out);
    out.push_str(",\"view_digest_blake3\":");
    write_json_str(&view.view_digest_blake3, out);
    out.push('}');
}

// ---------------------------------------------------------------------------
// 规范 RON 编码器
// ---------------------------------------------------------------------------

fn write_ron_opt_str(v: Option<&str>, out: &mut String) {
    match v {
        Some(s) => {
            out.push_str("Some(");
            write_json_str(s, out);
            out.push(')');
        }
        None => out.push_str("None"),
    }
}

fn write_ron_opt_u32(v: Option<u32>, out: &mut String) {
    match v {
        Some(n) => {
            let _ = write!(out, "Some({n})");
        }
        None => out.push_str("None"),
    }
}

fn write_filter_ron(f: &I18nLocaleCatalogDeltaFilter, out: &mut String) {
    out.push_str("(batch_id:");
    write_ron_opt_str(f.batch_id.as_deref(), out);
    out.push_str(",locale:");
    write_ron_opt_str(f.locale.as_deref(), out);
    out.push_str(",op_kind:");
    write_ron_opt_str(f.op_kind.map(I18nLocaleCatalogDeltaOpKind::as_str), out);
    out.push_str(",protection_policy:");
    write_ron_opt_str(
        f.protection_policy
            .map(I18nLocaleMessageProtectionPolicy::as_str),
        out,
    );
    out.push_str(",review_status:");
    write_ron_opt_str(
        f.review_status
            .map(I18nLocaleCatalogDeltaReviewStatus::as_str),
        out,
    );
    out.push_str(",min_risk_severity:");
    write_ron_opt_str(
        f.min_risk_severity
            .map(I18nLocaleCatalogDeltaRiskSeverity::as_str),
        out,
    );
    out.push_str(",contract_status:");
    write_ron_opt_str(f.contract_status.map(I18nLocaleContractStatus::as_str), out);
    let _ = write!(
        out,
        ",issues_only:{},rollback_capable_only:{},keyword:",
        f.issues_only, f.rollback_capable_only
    );
    write_json_str(&f.keyword, out);
    out.push(')');
}

fn write_pagination_ron(p: &I18nLocaleCatalogDeltaPagination, out: &mut String) {
    let _ = write!(
        out,
        "(page_index:{},page_size:{},total_matching_items:{},total_pages:{},has_prev_page:{},has_next_page:{})",
        p.page_index,
        p.page_size,
        p.total_matching_items,
        p.total_pages,
        p.has_prev_page,
        p.has_next_page
    );
}

fn write_summary_ron(s: &I18nLocaleCatalogDeltaPatchSummary, out: &mut String) {
    let _ = write!(
        out,
        "(total_batches:{},total_entries:{},matching_entries:{},overall_verdict:",
        s.total_batches, s.total_entries, s.matching_entries
    );
    write_json_str(s.overall_verdict.as_str(), out);
    let _ = write!(
        out,
        ",verdict_ready_count:{},verdict_warning_count:{},verdict_blocked_count:{},pending_count:{},approved_count:{},rejected_count:{},deferred_count:{},rolled_back_count:{},contract_valid_count:{},contract_warning_count:{},contract_violated_count:{},unresolved_blocking_total:{},unresolved_warning_total:{},unresolved_info_total:{},annotation_total:{})",
        s.verdict_ready_count,
        s.verdict_warning_count,
        s.verdict_blocked_count,
        s.pending_count,
        s.approved_count,
        s.rejected_count,
        s.deferred_count,
        s.rolled_back_count,
        s.contract_valid_count,
        s.contract_warning_count,
        s.contract_violated_count,
        s.unresolved_blocking_total,
        s.unresolved_warning_total,
        s.unresolved_info_total,
        s.annotation_total
    );
}

fn write_diff_summary_ron(d: &I18nLocaleCatalogDeltaDiffSummaryView, out: &mut String) {
    let _ = write!(
        out,
        "(add_count:{},modify_count:{},remove_count:{},plural_branch_changes:{},placeholder_contract_changes:{},net_default_char_delta:{},protected_entries_touched:{},width_budget_exceeded_count:{},bidi_violation_count:{},rollback_ready_count:{},diff_digest_blake3:",
        d.add_count,
        d.modify_count,
        d.remove_count,
        d.plural_branch_changes,
        d.placeholder_contract_changes,
        d.net_default_char_delta,
        d.protected_entries_touched,
        d.width_budget_exceeded_count,
        d.bidi_violation_count,
        d.rollback_ready_count
    );
    write_json_str(&d.diff_digest_blake3, out);
    out.push(')');
}

fn write_batch_ron(b: &I18nLocaleCatalogDeltaBatchSummaryView, out: &mut String) {
    out.push_str("(batch_id:");
    write_json_str(&b.batch_id, out);
    out.push_str(",catalog_id:");
    write_json_str(&b.catalog_id, out);
    out.push_str(",base_locale:");
    write_json_str(&b.base_locale, out);
    out.push_str(",target_locale:");
    write_json_str(&b.target_locale, out);
    out.push_str(",base_fallback_locale:");
    write_json_str(&b.base_fallback_locale, out);
    out.push_str(",target_fallback_locale:");
    write_json_str(&b.target_fallback_locale, out);
    let _ = write!(
        out,
        ",logical_patch_version:{},snapshot_seq:{},base_manifest_digest_blake3:",
        b.logical_patch_version, b.snapshot_seq
    );
    write_json_str(&b.base_manifest_digest_blake3, out);
    out.push_str(",expected_base_manifest_digest_blake3:");
    write_ron_opt_str(b.expected_base_manifest_digest_blake3.as_deref(), out);
    let _ = write!(
        out,
        ",base_digest_matched:{},target_manifest_digest_blake3:",
        b.base_digest_matched
    );
    write_json_str(&b.target_manifest_digest_blake3, out);
    out.push_str(",patch_digest_blake3:");
    write_json_str(&b.patch_digest_blake3, out);
    let _ = write!(
        out,
        ",rollback_plan_available:{},rollback_digest_blake3:",
        b.rollback_plan_available
    );
    write_ron_opt_str(b.rollback_digest_blake3.as_deref(), out);
    let _ = write!(
        out,
        ",applied_to_active:{},total_entries:{},add_count:{},modify_count:{},remove_count:{},pending_count:{},approved_count:{},rejected_count:{},deferred_count:{},rolled_back_count:{},contract_violated_count:{},unresolved_blocking_count:{},unresolved_warning_count:{},affected_locales:",
        b.applied_to_active,
        b.total_entries,
        b.add_count,
        b.modify_count,
        b.remove_count,
        b.pending_count,
        b.approved_count,
        b.rejected_count,
        b.deferred_count,
        b.rolled_back_count,
        b.contract_violated_count,
        b.unresolved_blocking_count,
        b.unresolved_warning_count
    );
    write_json_str_slice(&b.affected_locales, out);
    out.push_str(",tags:");
    write_json_str_slice(&b.tags, out);
    out.push_str(",notes:");
    write_json_str(&b.notes, out);
    out.push_str(",verdict:");
    write_json_str(b.verdict.as_str(), out);
    out.push_str(",batch_digest_blake3:");
    write_json_str(&b.batch_digest_blake3, out);
    out.push(')');
}

fn write_plural_diff_ron(p: &I18nLocalePluralDiffView, out: &mut String) {
    out.push_str("(category:");
    write_json_str(p.category.as_str(), out);
    out.push_str(",op_kind:");
    write_json_str(p.op_kind.as_str(), out);
    out.push_str(",previous_text:");
    write_ron_opt_str(p.previous_text.as_deref(), out);
    out.push_str(",next_text:");
    write_ron_opt_str(p.next_text.as_deref(), out);
    out.push(')');
}

fn write_placeholder_diff_ron(p: &I18nLocalePlaceholderDiffView, out: &mut String) {
    out.push_str("(placeholder_name:");
    write_json_str(&p.placeholder_name, out);
    out.push_str(",op_kind:");
    write_json_str(p.op_kind.as_str(), out);
    out.push_str(",previous_type:");
    write_ron_opt_str(p.previous_type.map(I18nLocalePlaceholderType::as_str), out);
    out.push_str(",next_type:");
    write_ron_opt_str(p.next_type.map(I18nLocalePlaceholderType::as_str), out);
    out.push(')');
}

fn write_risk_flag_ron(r: &I18nLocaleCatalogDeltaRiskFlagView, out: &mut String) {
    out.push_str("(risk_id:");
    write_json_str(&r.risk_id, out);
    out.push_str(",kind:");
    write_json_str(r.kind.as_str(), out);
    out.push_str(",severity:");
    write_json_str(r.severity.as_str(), out);
    out.push_str(",code:");
    write_json_str(&r.code, out);
    out.push_str(",detail:");
    write_json_str(&r.detail, out);
    let _ = write!(
        out,
        ",resolved:{},auto_detected:{})",
        r.resolved, r.auto_detected
    );
}

fn write_annotation_ron(a: &I18nLocaleCatalogDeltaAnnotationView, out: &mut String) {
    out.push_str("(annotation_id:");
    write_json_str(&a.annotation_id, out);
    out.push_str(",author:");
    write_json_str(&a.author, out);
    let _ = write!(out, ",logical_tick:{},body:", a.logical_tick);
    write_json_str(&a.body, out);
    out.push_str(",linked_risk_code:");
    write_ron_opt_str(a.linked_risk_code.as_deref(), out);
    out.push(')');
}

fn write_item_ron(item: &I18nLocaleCatalogDeltaPatchItemView, out: &mut String) {
    out.push_str("(entry_id:");
    write_json_str(&item.entry_id, out);
    out.push_str(",batch_id:");
    write_json_str(&item.batch_id, out);
    let _ = write!(
        out,
        ",batch_snapshot_seq:{},locale:",
        item.batch_snapshot_seq
    );
    write_json_str(&item.locale, out);
    out.push_str(",message_key:");
    write_json_str(&item.message_key, out);
    out.push_str(",op_kind:");
    write_json_str(item.op_kind.as_str(), out);
    out.push_str(",previous_default_text:");
    write_ron_opt_str(item.previous_default_text.as_deref(), out);
    out.push_str(",next_default_text:");
    write_ron_opt_str(item.next_default_text.as_deref(), out);
    let _ = write!(
        out,
        ",default_text_char_delta:{},max_observed_char_width:{},max_char_width:",
        item.default_text_char_delta, item.max_observed_char_width
    );
    write_ron_opt_u32(item.max_char_width, out);
    let _ = write!(
        out,
        ",previous_plural_count:{},next_plural_count:{},plural_diffs:[",
        item.previous_plural_count, item.next_plural_count
    );
    for (idx, p) in item.plural_diffs.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_plural_diff_ron(p, out);
    }
    out.push_str("],placeholder_diffs:[");
    for (idx, p) in item.placeholder_diffs.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_placeholder_diff_ron(p, out);
    }
    out.push_str("],diff_preview_summary:");
    write_json_str(&item.diff_preview_summary, out);
    out.push_str(",previous_status:");
    write_ron_opt_str(
        item.previous_status.map(I18nLocaleMessageStatus::as_str),
        out,
    );
    out.push_str(",next_status:");
    write_ron_opt_str(item.next_status.map(I18nLocaleMessageStatus::as_str), out);
    out.push_str(",previous_protection_policy:");
    write_ron_opt_str(
        item.previous_protection_policy
            .map(I18nLocaleMessageProtectionPolicy::as_str),
        out,
    );
    out.push_str(",next_protection_policy:");
    write_ron_opt_str(
        item.next_protection_policy
            .map(I18nLocaleMessageProtectionPolicy::as_str),
        out,
    );
    out.push_str(",contract_status:");
    write_json_str(item.contract_status.as_str(), out);
    let _ = write!(
        out,
        ",precondition_matched:{},rollback_supported:{},applied_to_active:{},review_status:",
        item.precondition_matched, item.rollback_supported, item.applied_to_active
    );
    write_json_str(item.review_status.as_str(), out);
    out.push_str(",verdict:");
    write_json_str(item.verdict.as_str(), out);
    let _ = write!(
        out,
        ",approve_allowed:{},rollback_allowed:{},unresolved_blocking_count:{},unresolved_warning_count:{},unresolved_info_count:{},risk_flags:[",
        item.approve_allowed,
        item.rollback_allowed,
        item.unresolved_blocking_count,
        item.unresolved_warning_count,
        item.unresolved_info_count
    );
    for (idx, r) in item.risk_flags.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_risk_flag_ron(r, out);
    }
    out.push_str("],annotations:[");
    for (idx, a) in item.annotations.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_annotation_ron(a, out);
    }
    out.push_str("],item_digest_blake3:");
    write_json_str(&item.item_digest_blake3, out);
    out.push(')');
}

fn write_decision_state_ron(d: &I18nLocaleCatalogDeltaDecisionStateView, out: &mut String) {
    out.push_str("(phase:");
    write_json_str(d.phase.as_str(), out);
    out.push_str(",entry_id:");
    write_ron_opt_str(d.entry_id.as_deref(), out);
    out.push_str(",target:");
    write_ron_opt_str(
        d.target.map(I18nLocaleCatalogDeltaDecisionTarget::as_str),
        out,
    );
    out.push_str(",reason:");
    write_ron_opt_str(d.reason.as_deref(), out);
    out.push_str(",confirmation_token:");
    write_ron_opt_str(d.confirmation_token.as_deref(), out);
    out.push_str(",last_completed_entry_id:");
    write_ron_opt_str(d.last_completed_entry_id.as_deref(), out);
    out.push_str(",last_completed_target:");
    write_ron_opt_str(
        d.last_completed_target
            .map(I18nLocaleCatalogDeltaDecisionTarget::as_str),
        out,
    );
    out.push(')');
}

fn write_batch_decision_state_ron(
    d: &I18nLocaleCatalogDeltaBatchDecisionStateView,
    out: &mut String,
) {
    out.push_str("(phase:");
    write_json_str(d.phase.as_str(), out);
    out.push_str(",entry_ids:");
    write_json_str_slice(&d.entry_ids, out);
    out.push_str(",target:");
    write_ron_opt_str(
        d.target.map(I18nLocaleCatalogDeltaDecisionTarget::as_str),
        out,
    );
    out.push_str(",reason:");
    write_ron_opt_str(d.reason.as_deref(), out);
    out.push_str(",confirmation_token:");
    write_ron_opt_str(d.confirmation_token.as_deref(), out);
    let _ = write!(
        out,
        ",last_completed_count:{},last_completed_target:",
        d.last_completed_count
    );
    write_ron_opt_str(
        d.last_completed_target
            .map(I18nLocaleCatalogDeltaDecisionTarget::as_str),
        out,
    );
    out.push(')');
}

fn write_view_ron(view: &I18nLocaleCatalogDeltaPatchView, out: &mut String) {
    let _ = write!(
        out,
        "(schema_version:{},view_revision:{},state_digest_blake3:",
        view.schema_version, view.view_revision
    );
    write_json_str(&view.state_digest_blake3, out);
    out.push_str(",filter:");
    write_filter_ron(&view.filter, out);
    out.push_str(",sort_order:");
    write_json_str(view.sort_order.as_str(), out);
    out.push_str(",pagination:");
    write_pagination_ron(&view.pagination, out);
    out.push_str(",summary:");
    write_summary_ron(&view.summary, out);
    out.push_str(",diff_summary:");
    write_diff_summary_ron(&view.diff_summary, out);
    out.push_str(",batches:[");
    for (idx, b) in view.batches.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_batch_ron(b, out);
    }
    out.push_str("],items:[");
    for (idx, item) in view.items.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_item_ron(item, out);
    }
    out.push_str("],selected_entry_id:");
    write_ron_opt_str(view.selected_entry_id.as_deref(), out);
    out.push_str(",selected_detail:");
    match &view.selected_detail {
        Some(detail) => {
            out.push_str("Some(");
            write_item_ron(detail, out);
            out.push(')');
        }
        None => out.push_str("None"),
    }
    out.push_str(",decision_state:");
    write_decision_state_ron(&view.decision_state, out);
    out.push_str(",batch_decision_state:");
    write_batch_decision_state_ron(&view.batch_decision_state, out);
    out.push_str(",view_digest_blake3:");
    write_json_str(&view.view_digest_blake3, out);
    out.push(')');
}

// ---------------------------------------------------------------------------
// 严格 JSON / RON 统一 AST 解析器与防篡改反序列化器
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParseSyntax {
    Json,
    Ron,
}

#[derive(Debug, Clone)]
enum StrictValue {
    Null,
    Bool(bool),
    Int(i128),
    Str(String),
    Array(Vec<StrictValue>),
    Map(Vec<(String, StrictValue)>),
}

struct StrictValueParser<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
    syntax: ParseSyntax,
}

impl<'a> StrictValueParser<'a> {
    fn new(src: &'a str, syntax: ParseSyntax) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
            syntax,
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

    fn expect_eof(&mut self) -> Result<(), I18nLocaleCatalogDeltaPatchCodecError> {
        self.skip_ws();
        if self.pos < self.bytes.len() {
            return Err(I18nLocaleCatalogDeltaPatchCodecError::Syntax {
                offset: self.pos,
                message: "trailing characters after root value".to_owned(),
            });
        }
        Ok(())
    }

    fn parse_value(&mut self) -> Result<StrictValue, I18nLocaleCatalogDeltaPatchCodecError> {
        self.skip_ws();
        let Some(b) = self.peek() else {
            return Err(I18nLocaleCatalogDeltaPatchCodecError::Syntax {
                offset: self.pos,
                message: "unexpected end of input".to_owned(),
            });
        };
        match b {
            b'"' => self.parse_string().map(StrictValue::Str),
            b'[' => self.parse_array(),
            b'{' if self.syntax == ParseSyntax::Json => self.parse_object(b'{', b'}'),
            b'(' if self.syntax == ParseSyntax::Ron => self.parse_object(b'(', b')'),
            b'-' | b'0'..=b'9' => self.parse_int(),
            _ => self.parse_keyword_or_option(),
        }
    }

    fn parse_keyword_or_option(
        &mut self,
    ) -> Result<StrictValue, I18nLocaleCatalogDeltaPatchCodecError> {
        let start = self.pos;
        if self.src[self.pos..].starts_with("true") && self.is_boundary(self.pos + 4) {
            self.pos += 4;
            return Ok(StrictValue::Bool(true));
        }
        if self.src[self.pos..].starts_with("false") && self.is_boundary(self.pos + 5) {
            self.pos += 5;
            return Ok(StrictValue::Bool(false));
        }
        if self.syntax == ParseSyntax::Json
            && self.src[self.pos..].starts_with("null")
            && self.is_boundary(self.pos + 4)
        {
            self.pos += 4;
            return Ok(StrictValue::Null);
        }
        if self.syntax == ParseSyntax::Ron {
            if self.src[self.pos..].starts_with("None") && self.is_boundary(self.pos + 4) {
                self.pos += 4;
                return Ok(StrictValue::Null);
            }
            if self.src[self.pos..].starts_with("Some(") {
                self.pos += 5;
                let inner = self.parse_value()?;
                self.skip_ws();
                if self.peek() != Some(b')') {
                    return Err(I18nLocaleCatalogDeltaPatchCodecError::Syntax {
                        offset: self.pos,
                        message: "expected `)` to close Some(...)".to_owned(),
                    });
                }
                self.pos += 1;
                return Ok(inner);
            }
        }
        Err(I18nLocaleCatalogDeltaPatchCodecError::Syntax {
            offset: start,
            message: "unexpected token".to_owned(),
        })
    }

    fn is_boundary(&self, idx: usize) -> bool {
        match self.bytes.get(idx) {
            None => true,
            Some(b) => !(b.is_ascii_alphanumeric() || *b == b'_'),
        }
    }

    fn parse_string(&mut self) -> Result<String, I18nLocaleCatalogDeltaPatchCodecError> {
        let start = self.pos;
        if self.peek() != Some(b'"') {
            return Err(I18nLocaleCatalogDeltaPatchCodecError::Syntax {
                offset: start,
                message: "expected opening quote".to_owned(),
            });
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                self.pos += 1;
                let Some(&esc) = self.bytes.get(self.pos) else {
                    return Err(I18nLocaleCatalogDeltaPatchCodecError::Syntax {
                        offset: self.pos,
                        message: "unterminated escape sequence".to_owned(),
                    });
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
                            return Err(I18nLocaleCatalogDeltaPatchCodecError::Syntax {
                                offset: self.pos,
                                message: "truncated unicode escape".to_owned(),
                            });
                        }
                        let hex = &self.src[self.pos..self.pos + 4];
                        let code = u32::from_str_radix(hex, 16).map_err(|_| {
                            I18nLocaleCatalogDeltaPatchCodecError::Syntax {
                                offset: self.pos,
                                message: "invalid unicode escape".to_owned(),
                            }
                        })?;
                        let ch = char::from_u32(code).ok_or_else(|| {
                            I18nLocaleCatalogDeltaPatchCodecError::Syntax {
                                offset: self.pos,
                                message: "invalid unicode scalar".to_owned(),
                            }
                        })?;
                        out.push(ch);
                        self.pos += 4;
                    }
                    _ => {
                        return Err(I18nLocaleCatalogDeltaPatchCodecError::Syntax {
                            offset: self.pos - 1,
                            message: "unsupported escape sequence".to_owned(),
                        });
                    }
                }
            } else {
                let ch = self.src[self.pos..].chars().next().ok_or_else(|| {
                    I18nLocaleCatalogDeltaPatchCodecError::Syntax {
                        offset: self.pos,
                        message: "invalid utf-8".to_owned(),
                    }
                })?;
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err(I18nLocaleCatalogDeltaPatchCodecError::Syntax {
            offset: start,
            message: "unterminated string literal".to_owned(),
        })
    }

    fn parse_int(&mut self) -> Result<StrictValue, I18nLocaleCatalogDeltaPatchCodecError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        let digit_start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == digit_start {
            return Err(I18nLocaleCatalogDeltaPatchCodecError::Syntax {
                offset: start,
                message: "expected integer digits".to_owned(),
            });
        }
        if matches!(self.peek(), Some(b'.' | b'e' | b'E')) {
            return Err(I18nLocaleCatalogDeltaPatchCodecError::FloatForbidden { offset: start });
        }
        let slice = &self.src[start..self.pos];
        let parsed =
            slice
                .parse::<i128>()
                .map_err(|_| I18nLocaleCatalogDeltaPatchCodecError::Syntax {
                    offset: start,
                    message: "integer literal out of range".to_owned(),
                })?;
        Ok(StrictValue::Int(parsed))
    }

    fn parse_array(&mut self) -> Result<StrictValue, I18nLocaleCatalogDeltaPatchCodecError> {
        self.pos += 1;
        let mut items = Vec::new();
        loop {
            self.skip_ws();
            if self.peek() == Some(b']') {
                self.pos += 1;
                return Ok(StrictValue::Array(items));
            }
            items.push(self.parse_value()?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                    self.skip_ws();
                    if self.syntax == ParseSyntax::Ron && self.peek() == Some(b']') {
                        self.pos += 1;
                        return Ok(StrictValue::Array(items));
                    }
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(StrictValue::Array(items));
                }
                _ => {
                    return Err(I18nLocaleCatalogDeltaPatchCodecError::Syntax {
                        offset: self.pos,
                        message: "expected `,` or `]` in array".to_owned(),
                    });
                }
            }
        }
    }

    fn parse_object(
        &mut self,
        open: u8,
        close: u8,
    ) -> Result<StrictValue, I18nLocaleCatalogDeltaPatchCodecError> {
        if self.peek() != Some(open) {
            return Err(I18nLocaleCatalogDeltaPatchCodecError::Syntax {
                offset: self.pos,
                message: "expected object opener".to_owned(),
            });
        }
        self.pos += 1;
        let mut entries = Vec::new();
        loop {
            self.skip_ws();
            if self.peek() == Some(close) {
                self.pos += 1;
                return Ok(StrictValue::Map(entries));
            }
            let key = match self.syntax {
                ParseSyntax::Json => self.parse_string()?,
                ParseSyntax::Ron => self.parse_ron_ident()?,
            };
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(I18nLocaleCatalogDeltaPatchCodecError::Syntax {
                    offset: self.pos,
                    message: "expected `:` after field key".to_owned(),
                });
            }
            self.pos += 1;
            let val = self.parse_value()?;
            entries.push((key, val));
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                    self.skip_ws();
                    if self.syntax == ParseSyntax::Ron && self.peek() == Some(close) {
                        self.pos += 1;
                        return Ok(StrictValue::Map(entries));
                    }
                }
                Some(b) if b == close => {
                    self.pos += 1;
                    return Ok(StrictValue::Map(entries));
                }
                _ => {
                    return Err(I18nLocaleCatalogDeltaPatchCodecError::Syntax {
                        offset: self.pos,
                        message: "expected `,` or closing delimiter in struct".to_owned(),
                    });
                }
            }
        }
    }

    fn parse_ron_ident(&mut self) -> Result<String, I18nLocaleCatalogDeltaPatchCodecError> {
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_alphanumeric() || b == b'_' {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(I18nLocaleCatalogDeltaPatchCodecError::Syntax {
                offset: start,
                message: "expected RON field identifier".to_owned(),
            });
        }
        Ok(self.src[start..self.pos].to_owned())
    }
}

struct StrictObject {
    struct_name: &'static str,
    fields: BTreeMap<String, StrictValue>,
}

impl StrictObject {
    fn from_value(
        struct_name: &'static str,
        value: StrictValue,
    ) -> Result<Self, I18nLocaleCatalogDeltaPatchCodecError> {
        let StrictValue::Map(entries) = value else {
            return Err(I18nLocaleCatalogDeltaPatchCodecError::InvalidValue {
                field: struct_name.to_owned(),
                message: "expected object/struct".to_owned(),
            });
        };
        let mut fields = BTreeMap::new();
        for (k, v) in entries {
            if fields.contains_key(&k) {
                return Err(I18nLocaleCatalogDeltaPatchCodecError::DuplicateField {
                    struct_name,
                    field: k,
                });
            }
            fields.insert(k, v);
        }
        Ok(Self {
            struct_name,
            fields,
        })
    }

    fn take(
        &mut self,
        field: &'static str,
    ) -> Result<StrictValue, I18nLocaleCatalogDeltaPatchCodecError> {
        self.fields
            .remove(field)
            .ok_or(I18nLocaleCatalogDeltaPatchCodecError::MissingField {
                struct_name: self.struct_name,
                field,
            })
    }

    fn finish(self) -> Result<(), I18nLocaleCatalogDeltaPatchCodecError> {
        if let Some((unknown, _)) = self.fields.into_iter().next() {
            return Err(I18nLocaleCatalogDeltaPatchCodecError::UnknownField {
                struct_name: self.struct_name,
                field: unknown,
            });
        }
        Ok(())
    }
}

fn as_bool(field: &str, v: StrictValue) -> Result<bool, I18nLocaleCatalogDeltaPatchCodecError> {
    match v {
        StrictValue::Bool(b) => Ok(b),
        _ => Err(I18nLocaleCatalogDeltaPatchCodecError::InvalidValue {
            field: field.to_owned(),
            message: "expected bool".to_owned(),
        }),
    }
}

fn as_u32(field: &str, v: StrictValue) -> Result<u32, I18nLocaleCatalogDeltaPatchCodecError> {
    match v {
        StrictValue::Int(n) => {
            u32::try_from(n).map_err(|_| I18nLocaleCatalogDeltaPatchCodecError::InvalidValue {
                field: field.to_owned(),
                message: "expected u32".to_owned(),
            })
        }
        _ => Err(I18nLocaleCatalogDeltaPatchCodecError::InvalidValue {
            field: field.to_owned(),
            message: "expected u32".to_owned(),
        }),
    }
}

fn as_opt_u32(
    field: &str,
    v: StrictValue,
) -> Result<Option<u32>, I18nLocaleCatalogDeltaPatchCodecError> {
    match v {
        StrictValue::Null => Ok(None),
        other => as_u32(field, other).map(Some),
    }
}

fn as_u64(field: &str, v: StrictValue) -> Result<u64, I18nLocaleCatalogDeltaPatchCodecError> {
    match v {
        StrictValue::Int(n) => {
            u64::try_from(n).map_err(|_| I18nLocaleCatalogDeltaPatchCodecError::InvalidValue {
                field: field.to_owned(),
                message: "expected u64".to_owned(),
            })
        }
        _ => Err(I18nLocaleCatalogDeltaPatchCodecError::InvalidValue {
            field: field.to_owned(),
            message: "expected u64".to_owned(),
        }),
    }
}

fn as_i64(field: &str, v: StrictValue) -> Result<i64, I18nLocaleCatalogDeltaPatchCodecError> {
    match v {
        StrictValue::Int(n) => {
            i64::try_from(n).map_err(|_| I18nLocaleCatalogDeltaPatchCodecError::InvalidValue {
                field: field.to_owned(),
                message: "expected i64".to_owned(),
            })
        }
        _ => Err(I18nLocaleCatalogDeltaPatchCodecError::InvalidValue {
            field: field.to_owned(),
            message: "expected i64".to_owned(),
        }),
    }
}

fn as_usize(field: &str, v: StrictValue) -> Result<usize, I18nLocaleCatalogDeltaPatchCodecError> {
    match v {
        StrictValue::Int(n) => {
            usize::try_from(n).map_err(|_| I18nLocaleCatalogDeltaPatchCodecError::InvalidValue {
                field: field.to_owned(),
                message: "expected usize".to_owned(),
            })
        }
        _ => Err(I18nLocaleCatalogDeltaPatchCodecError::InvalidValue {
            field: field.to_owned(),
            message: "expected usize".to_owned(),
        }),
    }
}

fn as_str(field: &str, v: StrictValue) -> Result<String, I18nLocaleCatalogDeltaPatchCodecError> {
    match v {
        StrictValue::Str(s) => Ok(s),
        _ => Err(I18nLocaleCatalogDeltaPatchCodecError::InvalidValue {
            field: field.to_owned(),
            message: "expected string".to_owned(),
        }),
    }
}

fn as_opt_str(
    field: &str,
    v: StrictValue,
) -> Result<Option<String>, I18nLocaleCatalogDeltaPatchCodecError> {
    match v {
        StrictValue::Null => Ok(None),
        StrictValue::Str(s) => Ok(Some(s)),
        _ => Err(I18nLocaleCatalogDeltaPatchCodecError::InvalidValue {
            field: field.to_owned(),
            message: "expected optional string".to_owned(),
        }),
    }
}

fn as_str_vec(
    field: &str,
    v: StrictValue,
) -> Result<Vec<String>, I18nLocaleCatalogDeltaPatchCodecError> {
    let StrictValue::Array(arr) = v else {
        return Err(I18nLocaleCatalogDeltaPatchCodecError::InvalidValue {
            field: field.to_owned(),
            message: "expected array of strings".to_owned(),
        });
    };
    arr.into_iter().map(|el| as_str(field, el)).collect()
}

fn parse_enum<T>(
    field: &str,
    v: StrictValue,
    parse_fn: fn(&str) -> Option<T>,
) -> Result<T, I18nLocaleCatalogDeltaPatchCodecError> {
    let raw = as_str(field, v)?;
    parse_fn(&raw).ok_or_else(|| I18nLocaleCatalogDeltaPatchCodecError::InvalidValue {
        field: field.to_owned(),
        message: format!("unknown enum variant `{raw}`"),
    })
}

fn parse_opt_enum<T>(
    field: &str,
    v: StrictValue,
    parse_fn: fn(&str) -> Option<T>,
) -> Result<Option<T>, I18nLocaleCatalogDeltaPatchCodecError> {
    match v {
        StrictValue::Null => Ok(None),
        other => parse_enum(field, other, parse_fn).map(Some),
    }
}

fn decode_filter(
    v: StrictValue,
) -> Result<I18nLocaleCatalogDeltaFilter, I18nLocaleCatalogDeltaPatchCodecError> {
    let mut obj = StrictObject::from_value("I18nLocaleCatalogDeltaFilter", v)?;
    let filter = I18nLocaleCatalogDeltaFilter {
        batch_id: as_opt_str("batch_id", obj.take("batch_id")?)?,
        locale: as_opt_str("locale", obj.take("locale")?)?,
        op_kind: parse_opt_enum(
            "op_kind",
            obj.take("op_kind")?,
            I18nLocaleCatalogDeltaOpKind::from_str,
        )?,
        protection_policy: parse_opt_enum(
            "protection_policy",
            obj.take("protection_policy")?,
            I18nLocaleMessageProtectionPolicy::from_str,
        )?,
        review_status: parse_opt_enum(
            "review_status",
            obj.take("review_status")?,
            I18nLocaleCatalogDeltaReviewStatus::from_str,
        )?,
        min_risk_severity: parse_opt_enum(
            "min_risk_severity",
            obj.take("min_risk_severity")?,
            I18nLocaleCatalogDeltaRiskSeverity::from_str,
        )?,
        contract_status: parse_opt_enum(
            "contract_status",
            obj.take("contract_status")?,
            I18nLocaleContractStatus::from_str,
        )?,
        issues_only: as_bool("issues_only", obj.take("issues_only")?)?,
        rollback_capable_only: as_bool(
            "rollback_capable_only",
            obj.take("rollback_capable_only")?,
        )?,
        keyword: as_str("keyword", obj.take("keyword")?)?,
    };
    obj.finish()?;
    Ok(filter)
}

fn decode_pagination(
    v: StrictValue,
) -> Result<I18nLocaleCatalogDeltaPagination, I18nLocaleCatalogDeltaPatchCodecError> {
    let mut obj = StrictObject::from_value("I18nLocaleCatalogDeltaPagination", v)?;
    let p = I18nLocaleCatalogDeltaPagination {
        page_index: as_usize("page_index", obj.take("page_index")?)?,
        page_size: as_usize("page_size", obj.take("page_size")?)?,
        total_matching_items: as_usize("total_matching_items", obj.take("total_matching_items")?)?,
        total_pages: as_usize("total_pages", obj.take("total_pages")?)?,
        has_prev_page: as_bool("has_prev_page", obj.take("has_prev_page")?)?,
        has_next_page: as_bool("has_next_page", obj.take("has_next_page")?)?,
    };
    obj.finish()?;
    Ok(p)
}

fn decode_summary(
    v: StrictValue,
) -> Result<I18nLocaleCatalogDeltaPatchSummary, I18nLocaleCatalogDeltaPatchCodecError> {
    let mut obj = StrictObject::from_value("I18nLocaleCatalogDeltaPatchSummary", v)?;
    let s = I18nLocaleCatalogDeltaPatchSummary {
        total_batches: as_usize("total_batches", obj.take("total_batches")?)?,
        total_entries: as_usize("total_entries", obj.take("total_entries")?)?,
        matching_entries: as_usize("matching_entries", obj.take("matching_entries")?)?,
        overall_verdict: parse_enum(
            "overall_verdict",
            obj.take("overall_verdict")?,
            I18nLocaleCatalogDeltaReviewVerdict::from_str,
        )?,
        verdict_ready_count: as_usize("verdict_ready_count", obj.take("verdict_ready_count")?)?,
        verdict_warning_count: as_usize(
            "verdict_warning_count",
            obj.take("verdict_warning_count")?,
        )?,
        verdict_blocked_count: as_usize(
            "verdict_blocked_count",
            obj.take("verdict_blocked_count")?,
        )?,
        pending_count: as_usize("pending_count", obj.take("pending_count")?)?,
        approved_count: as_usize("approved_count", obj.take("approved_count")?)?,
        rejected_count: as_usize("rejected_count", obj.take("rejected_count")?)?,
        deferred_count: as_usize("deferred_count", obj.take("deferred_count")?)?,
        rolled_back_count: as_usize("rolled_back_count", obj.take("rolled_back_count")?)?,
        contract_valid_count: as_usize("contract_valid_count", obj.take("contract_valid_count")?)?,
        contract_warning_count: as_usize(
            "contract_warning_count",
            obj.take("contract_warning_count")?,
        )?,
        contract_violated_count: as_usize(
            "contract_violated_count",
            obj.take("contract_violated_count")?,
        )?,
        unresolved_blocking_total: as_usize(
            "unresolved_blocking_total",
            obj.take("unresolved_blocking_total")?,
        )?,
        unresolved_warning_total: as_usize(
            "unresolved_warning_total",
            obj.take("unresolved_warning_total")?,
        )?,
        unresolved_info_total: as_usize(
            "unresolved_info_total",
            obj.take("unresolved_info_total")?,
        )?,
        annotation_total: as_usize("annotation_total", obj.take("annotation_total")?)?,
    };
    obj.finish()?;
    Ok(s)
}

fn decode_diff_summary(
    v: StrictValue,
) -> Result<I18nLocaleCatalogDeltaDiffSummaryView, I18nLocaleCatalogDeltaPatchCodecError> {
    let mut obj = StrictObject::from_value("I18nLocaleCatalogDeltaDiffSummaryView", v)?;
    let d = I18nLocaleCatalogDeltaDiffSummaryView {
        add_count: as_usize("add_count", obj.take("add_count")?)?,
        modify_count: as_usize("modify_count", obj.take("modify_count")?)?,
        remove_count: as_usize("remove_count", obj.take("remove_count")?)?,
        plural_branch_changes: as_usize(
            "plural_branch_changes",
            obj.take("plural_branch_changes")?,
        )?,
        placeholder_contract_changes: as_usize(
            "placeholder_contract_changes",
            obj.take("placeholder_contract_changes")?,
        )?,
        net_default_char_delta: as_i64(
            "net_default_char_delta",
            obj.take("net_default_char_delta")?,
        )?,
        protected_entries_touched: as_usize(
            "protected_entries_touched",
            obj.take("protected_entries_touched")?,
        )?,
        width_budget_exceeded_count: as_usize(
            "width_budget_exceeded_count",
            obj.take("width_budget_exceeded_count")?,
        )?,
        bidi_violation_count: as_usize("bidi_violation_count", obj.take("bidi_violation_count")?)?,
        rollback_ready_count: as_usize("rollback_ready_count", obj.take("rollback_ready_count")?)?,
        diff_digest_blake3: as_str("diff_digest_blake3", obj.take("diff_digest_blake3")?)?,
    };
    obj.finish()?;
    let expected = compute_diff_digest(&d);
    if d.diff_digest_blake3 != expected {
        return Err(I18nLocaleCatalogDeltaPatchCodecError::DigestMismatch {
            expected,
            found: d.diff_digest_blake3,
        });
    }
    Ok(d)
}

fn decode_batch(
    v: StrictValue,
) -> Result<I18nLocaleCatalogDeltaBatchSummaryView, I18nLocaleCatalogDeltaPatchCodecError> {
    let mut obj = StrictObject::from_value("I18nLocaleCatalogDeltaBatchSummaryView", v)?;
    let b = I18nLocaleCatalogDeltaBatchSummaryView {
        batch_id: as_str("batch_id", obj.take("batch_id")?)?,
        catalog_id: as_str("catalog_id", obj.take("catalog_id")?)?,
        base_locale: as_str("base_locale", obj.take("base_locale")?)?,
        target_locale: as_str("target_locale", obj.take("target_locale")?)?,
        base_fallback_locale: as_str("base_fallback_locale", obj.take("base_fallback_locale")?)?,
        target_fallback_locale: as_str(
            "target_fallback_locale",
            obj.take("target_fallback_locale")?,
        )?,
        logical_patch_version: as_u64("logical_patch_version", obj.take("logical_patch_version")?)?,
        snapshot_seq: as_u64("snapshot_seq", obj.take("snapshot_seq")?)?,
        base_manifest_digest_blake3: as_str(
            "base_manifest_digest_blake3",
            obj.take("base_manifest_digest_blake3")?,
        )?,
        expected_base_manifest_digest_blake3: as_opt_str(
            "expected_base_manifest_digest_blake3",
            obj.take("expected_base_manifest_digest_blake3")?,
        )?,
        base_digest_matched: as_bool("base_digest_matched", obj.take("base_digest_matched")?)?,
        target_manifest_digest_blake3: as_str(
            "target_manifest_digest_blake3",
            obj.take("target_manifest_digest_blake3")?,
        )?,
        patch_digest_blake3: as_str("patch_digest_blake3", obj.take("patch_digest_blake3")?)?,
        rollback_plan_available: as_bool(
            "rollback_plan_available",
            obj.take("rollback_plan_available")?,
        )?,
        rollback_digest_blake3: as_opt_str(
            "rollback_digest_blake3",
            obj.take("rollback_digest_blake3")?,
        )?,
        applied_to_active: as_bool("applied_to_active", obj.take("applied_to_active")?)?,
        total_entries: as_usize("total_entries", obj.take("total_entries")?)?,
        add_count: as_usize("add_count", obj.take("add_count")?)?,
        modify_count: as_usize("modify_count", obj.take("modify_count")?)?,
        remove_count: as_usize("remove_count", obj.take("remove_count")?)?,
        pending_count: as_usize("pending_count", obj.take("pending_count")?)?,
        approved_count: as_usize("approved_count", obj.take("approved_count")?)?,
        rejected_count: as_usize("rejected_count", obj.take("rejected_count")?)?,
        deferred_count: as_usize("deferred_count", obj.take("deferred_count")?)?,
        rolled_back_count: as_usize("rolled_back_count", obj.take("rolled_back_count")?)?,
        contract_violated_count: as_usize(
            "contract_violated_count",
            obj.take("contract_violated_count")?,
        )?,
        unresolved_blocking_count: as_usize(
            "unresolved_blocking_count",
            obj.take("unresolved_blocking_count")?,
        )?,
        unresolved_warning_count: as_usize(
            "unresolved_warning_count",
            obj.take("unresolved_warning_count")?,
        )?,
        affected_locales: as_str_vec("affected_locales", obj.take("affected_locales")?)?,
        tags: as_str_vec("tags", obj.take("tags")?)?,
        notes: as_str("notes", obj.take("notes")?)?,
        verdict: parse_enum(
            "verdict",
            obj.take("verdict")?,
            I18nLocaleCatalogDeltaReviewVerdict::from_str,
        )?,
        batch_digest_blake3: as_str("batch_digest_blake3", obj.take("batch_digest_blake3")?)?,
    };
    obj.finish()?;
    let expected = compute_batch_digest(&b);
    if b.batch_digest_blake3 != expected {
        return Err(I18nLocaleCatalogDeltaPatchCodecError::DigestMismatch {
            expected,
            found: b.batch_digest_blake3,
        });
    }
    Ok(b)
}

fn decode_plural_diff(
    v: StrictValue,
) -> Result<I18nLocalePluralDiffView, I18nLocaleCatalogDeltaPatchCodecError> {
    let mut obj = StrictObject::from_value("I18nLocalePluralDiffView", v)?;
    let p = I18nLocalePluralDiffView {
        category: parse_enum(
            "category",
            obj.take("category")?,
            I18nLocalePluralCategory::from_str,
        )?,
        op_kind: parse_enum(
            "op_kind",
            obj.take("op_kind")?,
            I18nLocaleCatalogDeltaOpKind::from_str,
        )?,
        previous_text: as_opt_str("previous_text", obj.take("previous_text")?)?,
        next_text: as_opt_str("next_text", obj.take("next_text")?)?,
    };
    obj.finish()?;
    Ok(p)
}

fn decode_placeholder_diff(
    v: StrictValue,
) -> Result<I18nLocalePlaceholderDiffView, I18nLocaleCatalogDeltaPatchCodecError> {
    let mut obj = StrictObject::from_value("I18nLocalePlaceholderDiffView", v)?;
    let p = I18nLocalePlaceholderDiffView {
        placeholder_name: as_str("placeholder_name", obj.take("placeholder_name")?)?,
        op_kind: parse_enum(
            "op_kind",
            obj.take("op_kind")?,
            I18nLocaleCatalogDeltaOpKind::from_str,
        )?,
        previous_type: parse_opt_enum(
            "previous_type",
            obj.take("previous_type")?,
            I18nLocalePlaceholderType::from_str,
        )?,
        next_type: parse_opt_enum(
            "next_type",
            obj.take("next_type")?,
            I18nLocalePlaceholderType::from_str,
        )?,
    };
    obj.finish()?;
    Ok(p)
}

fn decode_risk_flag(
    v: StrictValue,
) -> Result<I18nLocaleCatalogDeltaRiskFlagView, I18nLocaleCatalogDeltaPatchCodecError> {
    let mut obj = StrictObject::from_value("I18nLocaleCatalogDeltaRiskFlagView", v)?;
    let r = I18nLocaleCatalogDeltaRiskFlagView {
        risk_id: as_str("risk_id", obj.take("risk_id")?)?,
        kind: parse_enum(
            "kind",
            obj.take("kind")?,
            I18nLocaleCatalogDeltaRiskKind::from_str,
        )?,
        severity: parse_enum(
            "severity",
            obj.take("severity")?,
            I18nLocaleCatalogDeltaRiskSeverity::from_str,
        )?,
        code: as_str("code", obj.take("code")?)?,
        detail: as_str("detail", obj.take("detail")?)?,
        resolved: as_bool("resolved", obj.take("resolved")?)?,
        auto_detected: as_bool("auto_detected", obj.take("auto_detected")?)?,
    };
    obj.finish()?;
    Ok(r)
}

fn decode_annotation(
    v: StrictValue,
) -> Result<I18nLocaleCatalogDeltaAnnotationView, I18nLocaleCatalogDeltaPatchCodecError> {
    let mut obj = StrictObject::from_value("I18nLocaleCatalogDeltaAnnotationView", v)?;
    let a = I18nLocaleCatalogDeltaAnnotationView {
        annotation_id: as_str("annotation_id", obj.take("annotation_id")?)?,
        author: as_str("author", obj.take("author")?)?,
        logical_tick: as_u64("logical_tick", obj.take("logical_tick")?)?,
        body: as_str("body", obj.take("body")?)?,
        linked_risk_code: as_opt_str("linked_risk_code", obj.take("linked_risk_code")?)?,
    };
    obj.finish()?;
    Ok(a)
}

fn decode_item(
    v: StrictValue,
) -> Result<I18nLocaleCatalogDeltaPatchItemView, I18nLocaleCatalogDeltaPatchCodecError> {
    let mut obj = StrictObject::from_value("I18nLocaleCatalogDeltaPatchItemView", v)?;

    let StrictValue::Array(plural_arr) = obj.take("plural_diffs")? else {
        return Err(I18nLocaleCatalogDeltaPatchCodecError::InvalidValue {
            field: "plural_diffs".to_owned(),
            message: "expected array".to_owned(),
        });
    };
    let plural_diffs: Vec<_> = plural_arr
        .into_iter()
        .map(decode_plural_diff)
        .collect::<Result<_, _>>()?;

    let StrictValue::Array(ph_arr) = obj.take("placeholder_diffs")? else {
        return Err(I18nLocaleCatalogDeltaPatchCodecError::InvalidValue {
            field: "placeholder_diffs".to_owned(),
            message: "expected array".to_owned(),
        });
    };
    let placeholder_diffs: Vec<_> = ph_arr
        .into_iter()
        .map(decode_placeholder_diff)
        .collect::<Result<_, _>>()?;

    let StrictValue::Array(risk_arr) = obj.take("risk_flags")? else {
        return Err(I18nLocaleCatalogDeltaPatchCodecError::InvalidValue {
            field: "risk_flags".to_owned(),
            message: "expected array".to_owned(),
        });
    };
    let risk_flags: Vec<_> = risk_arr
        .into_iter()
        .map(decode_risk_flag)
        .collect::<Result<_, _>>()?;

    let StrictValue::Array(ann_arr) = obj.take("annotations")? else {
        return Err(I18nLocaleCatalogDeltaPatchCodecError::InvalidValue {
            field: "annotations".to_owned(),
            message: "expected array".to_owned(),
        });
    };
    let annotations: Vec<_> = ann_arr
        .into_iter()
        .map(decode_annotation)
        .collect::<Result<_, _>>()?;

    let item = I18nLocaleCatalogDeltaPatchItemView {
        entry_id: as_str("entry_id", obj.take("entry_id")?)?,
        batch_id: as_str("batch_id", obj.take("batch_id")?)?,
        batch_snapshot_seq: as_u64("batch_snapshot_seq", obj.take("batch_snapshot_seq")?)?,
        locale: as_str("locale", obj.take("locale")?)?,
        message_key: as_str("message_key", obj.take("message_key")?)?,
        op_kind: parse_enum(
            "op_kind",
            obj.take("op_kind")?,
            I18nLocaleCatalogDeltaOpKind::from_str,
        )?,
        previous_default_text: as_opt_str(
            "previous_default_text",
            obj.take("previous_default_text")?,
        )?,
        next_default_text: as_opt_str("next_default_text", obj.take("next_default_text")?)?,
        default_text_char_delta: as_i64(
            "default_text_char_delta",
            obj.take("default_text_char_delta")?,
        )?,
        max_observed_char_width: as_u32(
            "max_observed_char_width",
            obj.take("max_observed_char_width")?,
        )?,
        max_char_width: as_opt_u32("max_char_width", obj.take("max_char_width")?)?,
        previous_plural_count: as_usize(
            "previous_plural_count",
            obj.take("previous_plural_count")?,
        )?,
        next_plural_count: as_usize("next_plural_count", obj.take("next_plural_count")?)?,
        plural_diffs,
        placeholder_diffs,
        diff_preview_summary: as_str("diff_preview_summary", obj.take("diff_preview_summary")?)?,
        previous_status: parse_opt_enum(
            "previous_status",
            obj.take("previous_status")?,
            I18nLocaleMessageStatus::from_str,
        )?,
        next_status: parse_opt_enum(
            "next_status",
            obj.take("next_status")?,
            I18nLocaleMessageStatus::from_str,
        )?,
        previous_protection_policy: parse_opt_enum(
            "previous_protection_policy",
            obj.take("previous_protection_policy")?,
            I18nLocaleMessageProtectionPolicy::from_str,
        )?,
        next_protection_policy: parse_opt_enum(
            "next_protection_policy",
            obj.take("next_protection_policy")?,
            I18nLocaleMessageProtectionPolicy::from_str,
        )?,
        contract_status: parse_enum(
            "contract_status",
            obj.take("contract_status")?,
            I18nLocaleContractStatus::from_str,
        )?,
        precondition_matched: as_bool("precondition_matched", obj.take("precondition_matched")?)?,
        rollback_supported: as_bool("rollback_supported", obj.take("rollback_supported")?)?,
        applied_to_active: as_bool("applied_to_active", obj.take("applied_to_active")?)?,
        review_status: parse_enum(
            "review_status",
            obj.take("review_status")?,
            I18nLocaleCatalogDeltaReviewStatus::from_str,
        )?,
        verdict: parse_enum(
            "verdict",
            obj.take("verdict")?,
            I18nLocaleCatalogDeltaReviewVerdict::from_str,
        )?,
        approve_allowed: as_bool("approve_allowed", obj.take("approve_allowed")?)?,
        rollback_allowed: as_bool("rollback_allowed", obj.take("rollback_allowed")?)?,
        unresolved_blocking_count: as_usize(
            "unresolved_blocking_count",
            obj.take("unresolved_blocking_count")?,
        )?,
        unresolved_warning_count: as_usize(
            "unresolved_warning_count",
            obj.take("unresolved_warning_count")?,
        )?,
        unresolved_info_count: as_usize(
            "unresolved_info_count",
            obj.take("unresolved_info_count")?,
        )?,
        risk_flags,
        annotations,
        item_digest_blake3: as_str("item_digest_blake3", obj.take("item_digest_blake3")?)?,
    };
    obj.finish()?;
    let expected = compute_item_digest(&item);
    if item.item_digest_blake3 != expected {
        return Err(I18nLocaleCatalogDeltaPatchCodecError::DigestMismatch {
            expected,
            found: item.item_digest_blake3,
        });
    }
    Ok(item)
}

fn decode_decision_state(
    v: StrictValue,
) -> Result<I18nLocaleCatalogDeltaDecisionStateView, I18nLocaleCatalogDeltaPatchCodecError> {
    let mut obj = StrictObject::from_value("I18nLocaleCatalogDeltaDecisionStateView", v)?;
    let d = I18nLocaleCatalogDeltaDecisionStateView {
        phase: parse_enum(
            "phase",
            obj.take("phase")?,
            I18nLocaleCatalogDeltaReviewPhase::from_str,
        )?,
        entry_id: as_opt_str("entry_id", obj.take("entry_id")?)?,
        target: parse_opt_enum(
            "target",
            obj.take("target")?,
            I18nLocaleCatalogDeltaDecisionTarget::from_str,
        )?,
        reason: as_opt_str("reason", obj.take("reason")?)?,
        confirmation_token: as_opt_str("confirmation_token", obj.take("confirmation_token")?)?,
        last_completed_entry_id: as_opt_str(
            "last_completed_entry_id",
            obj.take("last_completed_entry_id")?,
        )?,
        last_completed_target: parse_opt_enum(
            "last_completed_target",
            obj.take("last_completed_target")?,
            I18nLocaleCatalogDeltaDecisionTarget::from_str,
        )?,
    };
    obj.finish()?;
    Ok(d)
}

fn decode_batch_decision_state(
    v: StrictValue,
) -> Result<I18nLocaleCatalogDeltaBatchDecisionStateView, I18nLocaleCatalogDeltaPatchCodecError> {
    let mut obj = StrictObject::from_value("I18nLocaleCatalogDeltaBatchDecisionStateView", v)?;
    let d = I18nLocaleCatalogDeltaBatchDecisionStateView {
        phase: parse_enum(
            "phase",
            obj.take("phase")?,
            I18nLocaleCatalogDeltaReviewPhase::from_str,
        )?,
        entry_ids: as_str_vec("entry_ids", obj.take("entry_ids")?)?,
        target: parse_opt_enum(
            "target",
            obj.take("target")?,
            I18nLocaleCatalogDeltaDecisionTarget::from_str,
        )?,
        reason: as_opt_str("reason", obj.take("reason")?)?,
        confirmation_token: as_opt_str("confirmation_token", obj.take("confirmation_token")?)?,
        last_completed_count: as_usize("last_completed_count", obj.take("last_completed_count")?)?,
        last_completed_target: parse_opt_enum(
            "last_completed_target",
            obj.take("last_completed_target")?,
            I18nLocaleCatalogDeltaDecisionTarget::from_str,
        )?,
    };
    obj.finish()?;
    Ok(d)
}

fn decode_view_strict(
    v: StrictValue,
) -> Result<I18nLocaleCatalogDeltaPatchView, I18nLocaleCatalogDeltaPatchCodecError> {
    let mut obj = StrictObject::from_value("I18nLocaleCatalogDeltaPatchView", v)?;
    let schema_version = as_u32("schema_version", obj.take("schema_version")?)?;
    if schema_version != I18N_LOCALE_CATALOG_DELTA_VIEW_SCHEMA_VERSION {
        return Err(
            I18nLocaleCatalogDeltaPatchCodecError::UnsupportedSchemaVersion {
                found: schema_version,
                expected: I18N_LOCALE_CATALOG_DELTA_VIEW_SCHEMA_VERSION,
            },
        );
    }

    let StrictValue::Array(batches_arr) = obj.take("batches")? else {
        return Err(I18nLocaleCatalogDeltaPatchCodecError::InvalidValue {
            field: "batches".to_owned(),
            message: "expected array".to_owned(),
        });
    };
    let batches: Vec<_> = batches_arr
        .into_iter()
        .map(decode_batch)
        .collect::<Result<_, _>>()?;

    let StrictValue::Array(items_arr) = obj.take("items")? else {
        return Err(I18nLocaleCatalogDeltaPatchCodecError::InvalidValue {
            field: "items".to_owned(),
            message: "expected array".to_owned(),
        });
    };
    let items: Vec<_> = items_arr
        .into_iter()
        .map(decode_item)
        .collect::<Result<_, _>>()?;

    let selected_detail = match obj.take("selected_detail")? {
        StrictValue::Null => None,
        other => Some(decode_item(other)?),
    };

    let view = I18nLocaleCatalogDeltaPatchView {
        schema_version,
        view_revision: as_u64("view_revision", obj.take("view_revision")?)?,
        state_digest_blake3: as_str("state_digest_blake3", obj.take("state_digest_blake3")?)?,
        filter: decode_filter(obj.take("filter")?)?,
        sort_order: parse_enum(
            "sort_order",
            obj.take("sort_order")?,
            I18nLocaleCatalogDeltaSortOrder::from_str,
        )?,
        pagination: decode_pagination(obj.take("pagination")?)?,
        summary: decode_summary(obj.take("summary")?)?,
        diff_summary: decode_diff_summary(obj.take("diff_summary")?)?,
        batches,
        items,
        selected_entry_id: as_opt_str("selected_entry_id", obj.take("selected_entry_id")?)?,
        selected_detail,
        decision_state: decode_decision_state(obj.take("decision_state")?)?,
        batch_decision_state: decode_batch_decision_state(obj.take("batch_decision_state")?)?,
        view_digest_blake3: as_str("view_digest_blake3", obj.take("view_digest_blake3")?)?,
    };
    obj.finish()?;

    let expected = compute_view_digest(&view);
    if view.view_digest_blake3 != expected {
        return Err(I18nLocaleCatalogDeltaPatchCodecError::DigestMismatch {
            expected,
            found: view.view_digest_blake3,
        });
    }
    Ok(view)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_digest(seed: &[u8]) -> String {
        let mut h = Blake3Hasher::new();
        h.write_bytes(seed);
        hash_to_hex(&h.finalize())
    }

    fn sample_batches() -> Vec<I18nLocaleCatalogDeltaBatchInput> {
        vec![
            I18nLocaleCatalogDeltaBatchInput {
                batch_id: "i18n-batch-1".to_owned(),
                catalog_id: "ui-core-v1".to_owned(),
                base_locale: "en_us".to_owned(),
                target_locale: "en-US".to_owned(),
                base_fallback_locale: "en".to_owned(),
                target_fallback_locale: "en".to_owned(),
                logical_patch_version: 10,
                snapshot_seq: 1,
                base_manifest_digest_blake3: hex_digest(b"i18n-base-1"),
                expected_base_manifest_digest_blake3: Some(hex_digest(b"i18n-base-1")),
                target_manifest_digest_blake3: hex_digest(b"i18n-target-1"),
                patch_digest_blake3: hex_digest(b"i18n-patch-1"),
                rollback_plan_available: true,
                rollback_digest_blake3: Some(hex_digest(b"i18n-rb-1")),
                applied_to_active: true,
                tags: BTreeSet::from(["season-1".to_owned()]),
                notes: "英文核心 UI 文案同步".to_owned(),
            },
            I18nLocaleCatalogDeltaBatchInput {
                batch_id: "i18n-batch-2".to_owned(),
                catalog_id: "ui-core-ar".to_owned(),
                base_locale: "ar-SA".to_owned(),
                target_locale: "ar-SA".to_owned(),
                base_fallback_locale: "en".to_owned(),
                target_fallback_locale: "en".to_owned(),
                logical_patch_version: 11,
                snapshot_seq: 2,
                base_manifest_digest_blake3: hex_digest(b"i18n-base-2-actual"),
                expected_base_manifest_digest_blake3: Some(hex_digest(b"i18n-base-2-expected")),
                target_manifest_digest_blake3: hex_digest(b"i18n-target-2"),
                patch_digest_blake3: hex_digest(b"i18n-patch-2"),
                rollback_plan_available: false,
                rollback_digest_blake3: None,
                applied_to_active: false,
                tags: BTreeSet::from(["hotfix".to_owned()]),
                notes: "包含基线漂移、复数缺失与非法双向控制符风险".to_owned(),
            },
        ]
    }

    fn sample_entries() -> Vec<I18nLocaleCatalogDeltaEntryInput> {
        vec![
            I18nLocaleCatalogDeltaEntryInput {
                entry_id: "e.mod.hud_kills".to_owned(),
                batch_id: "i18n-batch-1".to_owned(),
                locale: "en-US".to_owned(),
                message_key: "hud.kills".to_owned(),
                op_kind: I18nLocaleCatalogDeltaOpKind::Modify,
                previous_default_text: Some("{count} kills".to_owned()),
                next_default_text: Some("{count} eliminations".to_owned()),
                previous_plural_forms: BTreeMap::from([
                    (I18nLocalePluralCategory::One, "{count} kill".to_owned()),
                    (I18nLocalePluralCategory::Other, "{count} kills".to_owned()),
                ]),
                next_plural_forms: BTreeMap::from([
                    (
                        I18nLocalePluralCategory::One,
                        "{count} elimination".to_owned(),
                    ),
                    (
                        I18nLocalePluralCategory::Other,
                        "{count} eliminations".to_owned(),
                    ),
                ]),
                previous_placeholders: BTreeMap::from([(
                    "count".to_owned(),
                    I18nLocalePlaceholderType::Integer,
                )]),
                next_placeholders: BTreeMap::from([(
                    "count".to_owned(),
                    I18nLocalePlaceholderType::Integer,
                )]),
                max_char_width: Some(32),
                previous_status: Some(I18nLocaleMessageStatus::Reviewed),
                next_status: Some(I18nLocaleMessageStatus::Reviewed),
                previous_protection_policy: Some(I18nLocaleMessageProtectionPolicy::Standard),
                next_protection_policy: Some(I18nLocaleMessageProtectionPolicy::Standard),
                locked_mutation_approved: false,
                placeholder_drift_approved: false,
                precondition_matched: true,
                rollback_supported: true,
                applied_to_active: true,
                initial_review_status: I18nLocaleCatalogDeltaReviewStatus::Pending,
                extra_risks: Vec::new(),
                initial_annotations: Vec::new(),
            },
            I18nLocaleCatalogDeltaEntryInput {
                entry_id: "e.add.btn_play".to_owned(),
                batch_id: "i18n-batch-1".to_owned(),
                locale: "zh_hans_cn".to_owned(),
                message_key: "ui.btn_play".to_owned(),
                op_kind: I18nLocaleCatalogDeltaOpKind::Add,
                previous_default_text: None,
                next_default_text: Some("开始冒险".to_owned()),
                previous_plural_forms: BTreeMap::new(),
                next_plural_forms: BTreeMap::new(),
                previous_placeholders: BTreeMap::new(),
                next_placeholders: BTreeMap::new(),
                max_char_width: Some(12),
                previous_status: None,
                next_status: Some(I18nLocaleMessageStatus::Draft),
                previous_protection_policy: None,
                next_protection_policy: Some(I18nLocaleMessageProtectionPolicy::Standard),
                locked_mutation_approved: false,
                placeholder_drift_approved: false,
                precondition_matched: true,
                rollback_supported: true,
                applied_to_active: false,
                initial_review_status: I18nLocaleCatalogDeltaReviewStatus::Pending,
                extra_risks: Vec::new(),
                initial_annotations: Vec::new(),
            },
            I18nLocaleCatalogDeltaEntryInput {
                entry_id: "e.risk.ar_bidi_plural".to_owned(),
                batch_id: "i18n-batch-2".to_owned(),
                locale: "ar-SA".to_owned(),
                message_key: "hud.reward_coins".to_owned(),
                op_kind: I18nLocaleCatalogDeltaOpKind::Modify,
                previous_default_text: Some("Coins: {amount}".to_owned()),
                next_default_text: Some("Coins: \u{202E}{extra}".to_owned()),
                previous_plural_forms: BTreeMap::from([(
                    I18nLocalePluralCategory::Other,
                    "{amount} coins".to_owned(),
                )]),
                next_plural_forms: BTreeMap::from([(
                    I18nLocalePluralCategory::One,
                    "{amount} coin".to_owned(),
                )]),
                previous_placeholders: BTreeMap::from([(
                    "amount".to_owned(),
                    I18nLocalePlaceholderType::Integer,
                )]),
                next_placeholders: BTreeMap::from([(
                    "amount".to_owned(),
                    I18nLocalePlaceholderType::String,
                )]),
                max_char_width: Some(10),
                previous_status: Some(I18nLocaleMessageStatus::Locked),
                next_status: Some(I18nLocaleMessageStatus::Draft),
                previous_protection_policy: Some(I18nLocaleMessageProtectionPolicy::LockContent),
                next_protection_policy: Some(I18nLocaleMessageProtectionPolicy::Standard),
                locked_mutation_approved: false,
                placeholder_drift_approved: false,
                precondition_matched: false,
                rollback_supported: false,
                applied_to_active: false,
                initial_review_status: I18nLocaleCatalogDeltaReviewStatus::Pending,
                extra_risks: Vec::new(),
                initial_annotations: Vec::new(),
            },
        ]
    }

    #[test]
    fn unit_auto_detects_contract_width_bidi_locked_and_base_drift_risks() {
        let vm = I18nLocaleCatalogDeltaPatchViewModel::new(sample_batches(), sample_entries());
        let snap = vm.snapshot();

        assert_eq!(snap.summary.total_batches, 2);
        assert_eq!(snap.summary.total_entries, 3);
        assert_eq!(
            snap.summary.overall_verdict,
            I18nLocaleCatalogDeltaReviewVerdict::Blocked
        );

        let by_id: BTreeMap<&str, _> = snap
            .items
            .iter()
            .map(|i| (i.entry_id.as_str(), i))
            .collect();

        let kills = by_id["e.mod.hud_kills"];
        assert_eq!(kills.verdict, I18nLocaleCatalogDeltaReviewVerdict::Ready);
        assert_eq!(kills.contract_status, I18nLocaleContractStatus::Valid);
        assert_eq!(kills.plural_diffs.len(), 2);
        assert!(kills.approve_allowed);
        assert!(kills.rollback_allowed);

        let risky = by_id["e.risk.ar_bidi_plural"];
        assert_eq!(risky.verdict, I18nLocaleCatalogDeltaReviewVerdict::Blocked);
        assert_eq!(risky.contract_status, I18nLocaleContractStatus::Violated);
        assert!(!risky.approve_allowed);
        for kind in [
            I18nLocaleCatalogDeltaRiskKind::BaseDigestMismatch,
            I18nLocaleCatalogDeltaRiskKind::MissingPluralOtherBranch,
            I18nLocaleCatalogDeltaRiskKind::PlaceholderMissing,
            I18nLocaleCatalogDeltaRiskKind::PlaceholderUnexpected,
            I18nLocaleCatalogDeltaRiskKind::PlaceholderTypeDrift,
            I18nLocaleCatalogDeltaRiskKind::CharWidthBudgetExceeded,
            I18nLocaleCatalogDeltaRiskKind::LockedMessageProtectionViolation,
            I18nLocaleCatalogDeltaRiskKind::IllegalBidiControlChar,
        ] {
            assert!(
                risky.risk_flags.iter().any(|r| r.kind == kind),
                "expected auto-detected risk kind {kind:?}"
            );
        }
    }

    #[test]
    fn unit_order_invariance_filtering_sorting_and_pagination() {
        let mut batches_rev = sample_batches();
        batches_rev.reverse();
        let mut entries_rev = sample_entries();
        entries_rev.reverse();

        let vm_a = I18nLocaleCatalogDeltaPatchViewModel::new(sample_batches(), sample_entries());
        let vm_b = I18nLocaleCatalogDeltaPatchViewModel::new(batches_rev, entries_rev);
        assert_eq!(vm_a.state_digest_blake3(), vm_b.state_digest_blake3());
        assert_eq!(
            vm_a.snapshot().view_digest_blake3,
            vm_b.snapshot().view_digest_blake3
        );

        let mut vm = vm_a;
        vm.dispatch(I18nLocaleCatalogDeltaPatchAction::SetFilter {
            filter: I18nLocaleCatalogDeltaFilter {
                locale: Some("zh-hans-cn".to_owned()),
                op_kind: Some(I18nLocaleCatalogDeltaOpKind::Add),
                keyword: "冒险".to_owned(),
                ..I18nLocaleCatalogDeltaFilter::default()
            },
        })
        .expect("filter");
        let filtered = vm.snapshot();
        assert_eq!(filtered.items.len(), 1);
        assert_eq!(filtered.items[0].entry_id, "e.add.btn_play");
        assert_eq!(filtered.items[0].locale, "zh-Hans-CN");

        vm.dispatch(I18nLocaleCatalogDeltaPatchAction::ResetFilter)
            .expect("reset");
        vm.dispatch(I18nLocaleCatalogDeltaPatchAction::SetSortOrder {
            sort_order: I18nLocaleCatalogDeltaSortOrder::IdAsc,
        })
        .expect("sort");
        vm.dispatch(I18nLocaleCatalogDeltaPatchAction::SetPagination {
            page_index: 1,
            page_size: 2,
        })
        .expect("page");
        let page1 = vm.snapshot();
        assert_eq!(page1.pagination.total_pages, 2);
        assert_eq!(page1.items.len(), 1);
        assert_eq!(page1.items[0].entry_id, "e.risk.ar_bidi_plural");
    }

    #[test]
    fn unit_blocking_risk_blocks_approve_and_two_phase_tokens_work() {
        let mut vm = I18nLocaleCatalogDeltaPatchViewModel::new(sample_batches(), sample_entries());

        assert!(matches!(
            vm.dispatch(I18nLocaleCatalogDeltaPatchAction::PreviewDecision {
                entry_id: "e.risk.ar_bidi_plural".to_owned(),
                target: I18nLocaleCatalogDeltaDecisionTarget::Approve,
                reason: None,
            }),
            Err(I18nLocaleCatalogDeltaPatchError::ApproveBlocked { .. })
        ));

        vm.dispatch(I18nLocaleCatalogDeltaPatchAction::PreviewDecision {
            entry_id: "e.mod.hud_kills".to_owned(),
            target: I18nLocaleCatalogDeltaDecisionTarget::Approve,
            reason: Some("译文与复数分支核验无误".to_owned()),
        })
        .expect("preview approve");
        let req = vm
            .dispatch(I18nLocaleCatalogDeltaPatchAction::RequestConfirmation)
            .expect("request token");
        let tok = req.confirmation_token.expect("token");

        assert!(matches!(
            vm.dispatch(I18nLocaleCatalogDeltaPatchAction::ConfirmDecision {
                confirmation_token: "f".repeat(64),
            }),
            Err(I18nLocaleCatalogDeltaPatchError::InvalidConfirmationToken { .. })
        ));

        let conf = vm
            .dispatch(I18nLocaleCatalogDeltaPatchAction::ConfirmDecision {
                confirmation_token: tok,
            })
            .expect("confirm approve");
        assert_eq!(conf.phase, I18nLocaleCatalogDeltaReviewPhase::Approved);
        assert_eq!(vm.drain_pending_intents().len(), 1);
    }

    #[test]
    fn unit_annotations_crud_and_token_invalidation() {
        let mut vm = I18nLocaleCatalogDeltaPatchViewModel::new(sample_batches(), sample_entries());
        vm.dispatch(I18nLocaleCatalogDeltaPatchAction::PreviewDecision {
            entry_id: "e.mod.hud_kills".to_owned(),
            target: I18nLocaleCatalogDeltaDecisionTarget::Rollback,
            reason: None,
        })
        .expect("preview rollback");
        let _ = vm
            .dispatch(I18nLocaleCatalogDeltaPatchAction::RequestConfirmation)
            .expect("request");

        let outcome = vm
            .dispatch(I18nLocaleCatalogDeltaPatchAction::UpsertAnnotation {
                entry_id: "e.mod.hud_kills".to_owned(),
                annotation: I18nLocaleCatalogDeltaAnnotationInput {
                    annotation_id: "ann-1".to_owned(),
                    author: "loc-lead".to_owned(),
                    logical_tick: 42,
                    body: "准备回滚至旧译文".to_owned(),
                    linked_risk_code: None,
                },
            })
            .expect("upsert annotation");
        assert_eq!(outcome.phase, I18nLocaleCatalogDeltaReviewPhase::Previewed);
        assert!(outcome.confirmation_token.is_none());

        vm.dispatch(I18nLocaleCatalogDeltaPatchAction::RemoveAnnotation {
            entry_id: "e.mod.hud_kills".to_owned(),
            annotation_id: "ann-1".to_owned(),
        })
        .expect("remove annotation");
        assert_eq!(vm.snapshot().summary.annotation_total, 0);
    }

    #[test]
    fn unit_json_ron_roundtrip_and_strict_rejection() {
        let vm = I18nLocaleCatalogDeltaPatchViewModel::new(sample_batches(), sample_entries());
        let snap = vm.snapshot();

        let json = format_i18n_locale_catalog_delta_patch_view_json(&snap);
        let ron = format_i18n_locale_catalog_delta_patch_view_ron(&snap);
        assert!(json.ends_with('\n') && !json.contains('\r'));
        assert!(ron.ends_with('\n') && !ron.contains('\r'));

        assert_eq!(
            parse_i18n_locale_catalog_delta_patch_view_json_strict(&json).expect("json rt"),
            snap
        );
        assert_eq!(
            parse_i18n_locale_catalog_delta_patch_view_ron_strict(&ron).expect("ron rt"),
            snap
        );

        let with_unknown = json.replacen(
            "\"schema_version\":1",
            "\"schema_version\":1,\"extra_unknown\":1",
            1,
        );
        assert!(matches!(
            parse_i18n_locale_catalog_delta_patch_view_json_strict(&with_unknown),
            Err(I18nLocaleCatalogDeltaPatchCodecError::UnknownField { .. })
        ));

        let with_float = json.replacen("\"view_revision\":0", "\"view_revision\":0.5", 1);
        assert!(matches!(
            parse_i18n_locale_catalog_delta_patch_view_json_strict(&with_float),
            Err(I18nLocaleCatalogDeltaPatchCodecError::FloatForbidden { .. })
        ));
    }
}
