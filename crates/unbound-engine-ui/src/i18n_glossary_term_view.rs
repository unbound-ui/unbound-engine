//! 多语言术语表审阅与翻译一致性违规核验无头视图模型（Spec #297）。
//!
//! 本模块面向 L1 UI 层提供纯无头、零新增外部依赖、全 `BTreeMap`/`BTreeSet`、零浮点、零墙钟的
//! 多语言术语表审阅视图模型与两阶段批准状态机：
//! - 投影术语条目（源词、目标语种译文、禁用词、保留占位符、大小写敏感策略、易混淆词与所属领域标签）
//!   以及翻译一致性核验违规记录（缺失译文、禁用词命中、占位符漂移、大小写不匹配、多义冲突），
//!   给出确定性严重级别（`Info`/`Warning`/`Error`/`Blocking`）与审阅裁决摘要
//!   （`Approved`/`ApprovedWithWarnings`/`NeedsTranslatorFix`/`Blocked`）；
//! - 支持按语种、领域标签、违规类型、严重级别、审阅状态、未解决违规与关键字多维确定性筛选与稳定排序，
//!   跨输入顺序产出逐字节一致的域隔离 BLAKE3 摘要；
//! - 实现 `Idle -> Previewed -> AwaitingApproval -> Approved / Deferred / Rejected / Cancelled`
//!   两阶段审阅与批准状态机及确定性 BLAKE3 确认令牌核验，存在 `Blocking` 级别未解决违规时强制拦截
//!   `Approve`，同时允许 `Defer` 或 `Reject`；
//! - 提供单条术语及整表基线 vs 目标差异预览、带 `*_into(&mut String)` 缓冲复用的规范 LF 结尾
//!   JSON/RON 导出，以及严格往返解析（拒绝未知字段、重复字段、缺失字段、不支持版本号与摘要篡改）。

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};

use unbound_engine_core::{Blake3Hasher, hash_to_hex, hex_to_hash};

use crate::i18n_locale_switch_view::normalize_locale_tag_canonical;

/// 多语言术语表审阅视图快照的 Schema 版本号。
pub const I18N_GLOSSARY_TERM_VIEW_SCHEMA_VERSION: u32 = 1;

/// 视图模型原始状态 BLAKE3 摘要域隔离前缀。
pub const I18N_GLOSSARY_TERM_STATE_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-ui::i18n-glossary-term-state-v1";

/// 视图快照整体 BLAKE3 摘要域隔离前缀。
pub const I18N_GLOSSARY_TERM_VIEW_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-ui::i18n-glossary-term-view-v1";

/// 单条术语投影条目 BLAKE3 摘要域隔离前缀。
pub const I18N_GLOSSARY_TERM_ITEM_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-ui::i18n-glossary-term-item-v1";

/// 基线与目标术语/术语表差异预览 BLAKE3 摘要域隔离前缀。
pub const I18N_GLOSSARY_TERM_DIFF_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-ui::i18n-glossary-term-diff-v1";

/// 两阶段审阅批准确认令牌 BLAKE3 域隔离前缀。
pub const I18N_GLOSSARY_TERM_TOKEN_DOMAIN: &[u8] =
    b"unbound-engine-ui::i18n-glossary-term-token-v1";

/// 术语锁定策略。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum GlossaryTermLockPolicy {
    /// 严格锁定：所有目标语言必须使用规范译文，禁止偏离。
    #[default]
    StrictLocked,
    /// 优先推荐：建议使用规范译文，允许在特定语境下带告警偏离。
    Preferred,
    /// 禁止翻译：品牌名或代码标识符，目标译文须保持与源文本一致。
    DoNotTranslate,
    /// 语境审阅：存在多义或歧义场景，需结合上下文人工确认。
    ContextualReview,
}

impl GlossaryTermLockPolicy {
    /// 返回规范化静态标识字符串。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StrictLocked => "strict_locked",
            Self::Preferred => "preferred",
            Self::DoNotTranslate => "do_not_translate",
            Self::ContextualReview => "contextual_review",
        }
    }

    /// 严格从规范化标识字符串解析锁定策略。
    #[must_use]
    pub fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "strict_locked" => Some(Self::StrictLocked),
            "preferred" => Some(Self::Preferred),
            "do_not_translate" => Some(Self::DoNotTranslate),
            "contextual_review" => Some(Self::ContextualReview),
            _ => None,
        }
    }
}

/// 翻译一致性核验违规类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum GlossaryViolationKind {
    /// 缺失目标语种译文。
    MissingTranslation,
    /// 目标译文命中禁用词。
    ForbiddenTermHit,
    /// 源词与译文的具名占位符集合发生漂移。
    PlaceholderDrift,
    /// 大小写敏感策略或 `DoNotTranslate` 大小写不匹配。
    CaseMismatch,
    /// 同源词跨术语重叠领域冲突或命中易混淆多义词。
    AmbiguousConflict,
}

impl GlossaryViolationKind {
    /// 返回规范化静态标识字符串。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MissingTranslation => "missing_translation",
            Self::ForbiddenTermHit => "forbidden_term_hit",
            Self::PlaceholderDrift => "placeholder_drift",
            Self::CaseMismatch => "case_mismatch",
            Self::AmbiguousConflict => "ambiguous_conflict",
        }
    }

    /// 严格从规范化标识字符串解析违规类型。
    #[must_use]
    pub fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "missing_translation" => Some(Self::MissingTranslation),
            "forbidden_term_hit" => Some(Self::ForbiddenTermHit),
            "placeholder_drift" => Some(Self::PlaceholderDrift),
            "case_mismatch" => Some(Self::CaseMismatch),
            "ambiguous_conflict" => Some(Self::AmbiguousConflict),
            _ => None,
        }
    }
}

/// 翻译一致性违规严重级别（按严重度递增排序）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum GlossaryViolationSeverity {
    /// 信息提示。
    Info,
    /// 非阻断告警。
    Warning,
    /// 需译者修复的错误级违规。
    Error,
    /// 阻断批准放行的严重违规。
    Blocking,
}

impl GlossaryViolationSeverity {
    /// 返回用于排序和阈值过滤的数值等级（越大越严重）。
    #[must_use]
    pub const fn severity_rank(self) -> u8 {
        match self {
            Self::Info => 0,
            Self::Warning => 1,
            Self::Error => 2,
            Self::Blocking => 3,
        }
    }

    /// 返回规范化静态标识字符串。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Error => "error",
            Self::Blocking => "blocking",
        }
    }

    /// 严格从规范化标识字符串解析严重级别。
    #[must_use]
    pub fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "info" => Some(Self::Info),
            "warning" => Some(Self::Warning),
            "error" => Some(Self::Error),
            "blocking" => Some(Self::Blocking),
            _ => None,
        }
    }
}

/// 术语条目或整表审阅裁决摘要。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum GlossaryReviewVerdict {
    /// 无未解决的告警、错误或阻断违规，可直接批准。
    Approved,
    /// 仅存在非阻断告警，可带告警批准。
    ApprovedWithWarnings,
    /// 存在需译者修复的错误级违规，但无阻断级违规。
    NeedsTranslatorFix,
    /// 存在阻断级未解决违规，强制拦截批准。
    Blocked,
}

impl GlossaryReviewVerdict {
    /// 返回规范化静态标识字符串。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Approved => "approved",
            Self::ApprovedWithWarnings => "approved_with_warnings",
            Self::NeedsTranslatorFix => "needs_translator_fix",
            Self::Blocked => "blocked",
        }
    }

    /// 严格从规范化标识字符串解析审阅裁决。
    #[must_use]
    pub fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "approved" => Some(Self::Approved),
            "approved_with_warnings" => Some(Self::ApprovedWithWarnings),
            "needs_translator_fix" => Some(Self::NeedsTranslatorFix),
            "blocked" => Some(Self::Blocked),
            _ => None,
        }
    }
}

/// 单条术语的审阅处置状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum GlossaryTermReviewStatus {
    /// 待审阅。
    #[default]
    Pending,
    /// 已批准。
    Approved,
    /// 已暂缓延后处理。
    Deferred,
    /// 已退回拒绝。
    Rejected,
}

impl GlossaryTermReviewStatus {
    /// 返回规范化静态标识字符串。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Approved => "approved",
            Self::Deferred => "deferred",
            Self::Rejected => "rejected",
        }
    }

    /// 严格从规范化标识字符串解析审阅状态。
    #[must_use]
    pub fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "pending" => Some(Self::Pending),
            "approved" => Some(Self::Approved),
            "deferred" => Some(Self::Deferred),
            "rejected" => Some(Self::Rejected),
            _ => None,
        }
    }
}

/// 两阶段审阅批准处置目标动作。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum GlossaryDispositionTarget {
    /// 批准放行（存在 `Blocking` 级未解决违规时强制拦截）。
    Approve,
    /// 暂缓延后（允许在存在 `Blocking` 违规时执行）。
    Defer,
    /// 退回拒绝（允许在存在 `Blocking` 违规时执行）。
    Reject,
}

impl GlossaryDispositionTarget {
    /// 返回规范化静态标识字符串。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Approve => "approve",
            Self::Defer => "defer",
            Self::Reject => "reject",
        }
    }

    /// 严格从规范化标识字符串解析处置目标。
    #[must_use]
    pub fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "approve" => Some(Self::Approve),
            "defer" => Some(Self::Defer),
            "reject" => Some(Self::Reject),
            _ => None,
        }
    }
}

/// 两阶段审阅与批准状态机阶段。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum GlossaryReviewPhase {
    /// 空闲态，尚未发起审阅处置。
    #[default]
    Idle,
    /// 阶段一：已预览目标术语处置影响，等待进入二次确认。
    Previewed,
    /// 阶段二前奏：已颁发确定性 BLAKE3 确认令牌，等待显式提交。
    AwaitingApproval,
    /// 已确认批准。
    Approved,
    /// 已确认暂缓。
    Deferred,
    /// 已确认拒绝。
    Rejected,
    /// 审阅流程已取消。
    Cancelled,
}

impl GlossaryReviewPhase {
    /// 返回规范化静态标识字符串。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Previewed => "previewed",
            Self::AwaitingApproval => "awaiting_approval",
            Self::Approved => "approved",
            Self::Deferred => "deferred",
            Self::Rejected => "rejected",
            Self::Cancelled => "cancelled",
        }
    }

    /// 严格从规范化标识字符串解析状态机阶段。
    #[must_use]
    pub fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "idle" => Some(Self::Idle),
            "previewed" => Some(Self::Previewed),
            "awaiting_approval" => Some(Self::AwaitingApproval),
            "approved" => Some(Self::Approved),
            "deferred" => Some(Self::Deferred),
            "rejected" => Some(Self::Rejected),
            "cancelled" => Some(Self::Cancelled),
            _ => None,
        }
    }
}

/// 翻译一致性核验违规条目（输入与投影共用）。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct GlossaryViolationView {
    /// 确定性违规记录唯一标识。
    pub violation_id: String,
    /// 违规类型。
    pub kind: GlossaryViolationKind,
    /// 违规严重级别。
    pub severity: GlossaryViolationSeverity,
    /// 命中的目标语言标签（规范化 BCP-47）。
    pub locale_tag: String,
    /// 结构化规则码（如 `E_GLOSSARY_FORBIDDEN_TERM`）。
    pub rule_code: String,
    /// 命中的关键词、占位符或冲突词元。
    pub matched_token: String,
    /// 人类可读的违规说明。
    pub detail: String,
    /// 该违规是否已由审阅人标记为解决。
    pub resolved: bool,
}

/// 多语言术语表条目的视图模型输入结构。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GlossaryTermEntryInput {
    /// 术语唯一标识（如 `combat.critical_strike`）。
    pub term_id: String,
    /// 源语言标签（构建时自动规范化 BCP-47）。
    pub source_locale: String,
    /// 源语言术语原文。
    pub source_text: String,
    /// 目标语种译文映射（语种标签 -> 译文）。
    pub target_translations: BTreeMap<String, String>,
    /// 要求必须覆盖的目标语种集合（缺失时自动生成 `MissingTranslation` 违规）。
    pub expected_target_locales: BTreeSet<String>,
    /// 术语锁定策略。
    pub lock_policy: GlossaryTermLockPolicy,
    /// 各语种禁用词集合。
    pub forbidden_terms: BTreeMap<String, BTreeSet<String>>,
    /// 需完整保留的占位符集合（如 `{player}`；亦会自动合并源词中提取的 `{...}` 占位符）。
    pub required_placeholders: BTreeSet<String>,
    /// 是否启用严格大小写敏感核验。
    pub case_sensitive: bool,
    /// 易混淆或多义候选词集合。
    pub ambiguous_terms: BTreeSet<String>,
    /// 术语所属领域标签集合（如 `combat`、`ui`、`lore`）。
    pub domain_tags: BTreeSet<String>,
    /// 术语语境说明或注释。
    pub notes: String,
    /// 初始审阅状态。
    pub initial_review_status: GlossaryTermReviewStatus,
    /// 外部或上游附加的结构化违规记录（与自动核验结果去重合并）。
    pub extra_violations: Vec<GlossaryViolationView>,
}

/// 单条术语的只读投影视图条目。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nGlossaryTermItemView {
    /// 术语唯一标识。
    pub term_id: String,
    /// 规范化 BCP-47 源语言标签。
    pub source_locale: String,
    /// 源语言术语原文。
    pub source_text: String,
    /// 按规范化目标语言标签升序排列的译文映射。
    pub target_translations: BTreeMap<String, String>,
    /// 要求覆盖的目标语种集合。
    pub expected_target_locales: BTreeSet<String>,
    /// 术语锁定策略。
    pub lock_policy: GlossaryTermLockPolicy,
    /// 各语种禁用词集合。
    pub forbidden_terms: BTreeMap<String, BTreeSet<String>>,
    /// 生效的保留占位符集合（显式声明与源词提取的并集）。
    pub required_placeholders: BTreeSet<String>,
    /// 是否启用大小写敏感策略。
    pub case_sensitive: bool,
    /// 易混淆或多义候选词集合。
    pub ambiguous_terms: BTreeSet<String>,
    /// 所属领域标签集合。
    pub domain_tags: BTreeSet<String>,
    /// 语境说明注释。
    pub notes: String,
    /// 当前生效审阅状态。
    pub review_status: GlossaryTermReviewStatus,
    /// 规范化排序去重后的全部一致性违规记录。
    pub violations: Vec<GlossaryViolationView>,
    /// 未解决的 `Info` 级违规数。
    pub unresolved_info_count: u32,
    /// 未解决的 `Warning` 级违规数。
    pub unresolved_warning_count: u32,
    /// 未解决的 `Error` 级违规数。
    pub unresolved_error_count: u32,
    /// 未解决的 `Blocking` 级违规数。
    pub unresolved_blocking_count: u32,
    /// 已解决违规数。
    pub resolved_violation_count: u32,
    /// 当前未解决违规中的最高严重级别（无未解决违规时为 `None`）。
    pub highest_unresolved_severity: Option<GlossaryViolationSeverity>,
    /// 确定性单条审阅裁决摘要。
    pub verdict: GlossaryReviewVerdict,
    /// 是否允许通过 `Approve` 放行。
    pub approve_allowed: bool,
    /// 禁止 `Approve` 放行时的全部拦截原因码。
    pub approve_block_reasons: Vec<String>,
    /// 条目域隔离 BLAKE3 摘要（64 位小写十六进制）。
    pub item_digest_blake3: String,
}

/// 多语言术语表审阅多维确定性筛选条件。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct I18nGlossaryTermFilter {
    /// 按规范化语种标签筛选（匹配源语种、目标译文语种、期望语种或违规语种）。
    pub locale_tag: Option<String>,
    /// 按所属领域标签筛选。
    pub domain_tag: Option<String>,
    /// 按违规类型筛选。
    pub violation_kind: Option<GlossaryViolationKind>,
    /// 按最低严重级别筛选（匹配存在该级别及以上未解决违规的条目）。
    pub min_severity: Option<GlossaryViolationSeverity>,
    /// 按审阅状态筛选。
    pub review_status: Option<GlossaryTermReviewStatus>,
    /// 仅保留存在任意未解决违规的术语。
    pub unresolved_only: bool,
    /// 关键字筛选（ASCII 大小写不敏感匹配术语 ID、源词、译文、领域、注释与违规详情）。
    pub keyword: String,
}

/// 多语言术语表审阅确定性排序策略。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum I18nGlossaryTermSortOrder {
    /// 默认：未解决最高严重级别降序，其次阻断数降序、未解决总数降序，最后按 `term_id` 升序。
    #[default]
    SeverityDescThenIdAsc,
    /// 按 `term_id` 字典序升序。
    IdAsc,
    /// 按源文本字典序升序，其次按 `term_id` 升序。
    SourceTextAscThenIdAsc,
    /// 按未解决违规总数降序，其次按 `term_id` 升序。
    UnresolvedCountDescThenIdAsc,
    /// 按审阅状态枚举序升序，其次按 `term_id` 升序。
    ReviewStatusAscThenIdAsc,
}

impl I18nGlossaryTermSortOrder {
    /// 返回规范化静态标识字符串。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SeverityDescThenIdAsc => "severity_desc_then_id_asc",
            Self::IdAsc => "id_asc",
            Self::SourceTextAscThenIdAsc => "source_text_asc_then_id_asc",
            Self::UnresolvedCountDescThenIdAsc => "unresolved_count_desc_then_id_asc",
            Self::ReviewStatusAscThenIdAsc => "review_status_asc_then_id_asc",
        }
    }

    /// 严格从规范化标识字符串解析排序策略。
    #[must_use]
    pub fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "severity_desc_then_id_asc" => Some(Self::SeverityDescThenIdAsc),
            "id_asc" => Some(Self::IdAsc),
            "source_text_asc_then_id_asc" => Some(Self::SourceTextAscThenIdAsc),
            "unresolved_count_desc_then_id_asc" => Some(Self::UnresolvedCountDescThenIdAsc),
            "review_status_asc_then_id_asc" => Some(Self::ReviewStatusAscThenIdAsc),
            _ => None,
        }
    }
}

/// 两阶段审阅批准状态机对外投影。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GlossaryReviewStateView {
    /// 当前审阅状态机阶段。
    pub phase: GlossaryReviewPhase,
    /// 当前正在审阅处置的目标术语 ID。
    pub target_term_id: Option<String>,
    /// 当前目标处置动作。
    pub target_disposition: Option<GlossaryDispositionTarget>,
    /// 进入 `AwaitingApproval` 时颁发的确定性 BLAKE3 确认令牌。
    pub confirmation_token: Option<String>,
    /// 审阅人填写的审阅说明。
    pub reason: Option<String>,
    /// 当前目标术语是否触发 `Approve` 强制拦截。
    pub approve_blocked: bool,
    /// 强制拦截原因码列表。
    pub block_reasons: Vec<String>,
}

/// 基线术语与目标术语之间的结构化差异预览视图。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nGlossaryTermDiffView {
    /// 基线术语 ID。
    pub baseline_term_id: String,
    /// 目标术语 ID。
    pub target_term_id: String,
    /// 源语言标签是否变化。
    pub source_locale_changed: bool,
    /// 源文本是否变化。
    pub source_text_changed: bool,
    /// 锁定策略是否变化。
    pub lock_policy_changed: bool,
    /// 大小写敏感策略是否变化。
    pub case_sensitive_changed: bool,
    /// 审阅裁决是否变化。
    pub verdict_changed: bool,
    /// 未解决阻断违规数变化量（目标 - 基线）。
    pub unresolved_blocking_delta: i32,
    /// 未解决错误违规数变化量（目标 - 基线）。
    pub unresolved_error_delta: i32,
    /// 未解决告警违规数变化量（目标 - 基线）。
    pub unresolved_warning_delta: i32,
    /// 新增译文的语种列表（升序）。
    pub added_locales: Vec<String>,
    /// 移除译文的语种列表（升序）。
    pub removed_locales: Vec<String>,
    /// 译文内容发生变化的语种列表（升序）。
    pub modified_locales: Vec<String>,
    /// 新增的领域标签列表（升序）。
    pub added_domain_tags: Vec<String>,
    /// 移除的领域标签列表（升序）。
    pub removed_domain_tags: Vec<String>,
    /// 新增的违规 ID 列表（升序）。
    pub added_violation_ids: Vec<String>,
    /// 消除的违规 ID 列表（升序）。
    pub removed_violation_ids: Vec<String>,
    /// 差异视图域隔离 BLAKE3 摘要（64 位小写十六进制）。
    pub diff_digest_blake3: String,
}

/// 基线术语表快照与目标术语表快照的整表差异预览视图。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nGlossaryTableDiffView {
    /// 基线视图快照摘要。
    pub baseline_view_digest_blake3: String,
    /// 目标视图快照摘要。
    pub target_view_digest_blake3: String,
    /// 基线整表裁决。
    pub baseline_verdict: GlossaryReviewVerdict,
    /// 目标整表裁决。
    pub target_verdict: GlossaryReviewVerdict,
    /// 新增术语 ID 列表（升序）。
    pub added_term_ids: Vec<String>,
    /// 移除术语 ID 列表（升序）。
    pub removed_term_ids: Vec<String>,
    /// 内容或违规发生变化的术语差异列表（按 `term_id` 升序）。
    pub modified_term_diffs: Vec<I18nGlossaryTermDiffView>,
    /// 保持不变的术语数量。
    pub unchanged_term_count: u32,
    /// 整表差异域隔离 BLAKE3 摘要（64 位小写十六进制）。
    pub diff_digest_blake3: String,
}

/// 审阅面板顶部汇总统计指标。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nGlossaryTermSummary {
    /// 术语总数。
    pub total_terms: u32,
    /// 当前筛选条件下可见术语数。
    pub visible_terms: u32,
    /// 整表综合审阅裁决摘要。
    pub overall_verdict: GlossaryReviewVerdict,
    /// 裁决为 `Approved` 的术语数。
    pub verdict_approved_count: u32,
    /// 裁决为 `ApprovedWithWarnings` 的术语数。
    pub verdict_warning_count: u32,
    /// 裁决为 `NeedsTranslatorFix` 的术语数。
    pub verdict_needs_fix_count: u32,
    /// 裁决为 `Blocked` 的术语数。
    pub verdict_blocked_count: u32,
    /// 累计未解决 `Info` 级违规数。
    pub unresolved_info_count: u32,
    /// 累计未解决 `Warning` 级违规数。
    pub unresolved_warning_count: u32,
    /// 累计未解决 `Error` 级违规数。
    pub unresolved_error_count: u32,
    /// 累计未解决 `Blocking` 级违规数。
    pub unresolved_blocking_count: u32,
    /// 审阅状态为 `Pending` 的术语数。
    pub pending_review_count: u32,
    /// 审阅状态为 `Approved` 的术语数。
    pub approved_review_count: u32,
    /// 审阅状态为 `Deferred` 的术语数。
    pub deferred_review_count: u32,
    /// 审阅状态为 `Rejected` 的术语数。
    pub rejected_review_count: u32,
}

impl Default for I18nGlossaryTermSummary {
    fn default() -> Self {
        Self {
            total_terms: 0,
            visible_terms: 0,
            overall_verdict: GlossaryReviewVerdict::Approved,
            verdict_approved_count: 0,
            verdict_warning_count: 0,
            verdict_needs_fix_count: 0,
            verdict_blocked_count: 0,
            unresolved_info_count: 0,
            unresolved_warning_count: 0,
            unresolved_error_count: 0,
            unresolved_blocking_count: 0,
            pending_review_count: 0,
            approved_review_count: 0,
            deferred_review_count: 0,
            rejected_review_count: 0,
        }
    }
}

/// 完整的多语言术语表审阅与翻译一致性核验只读快照。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nGlossaryTermView {
    /// 视图快照 Schema 版本号。
    pub schema_version: u32,
    /// 视图模型单调递增修订号。
    pub view_revision: u64,
    /// 当前激活的多维筛选条件。
    pub filter: I18nGlossaryTermFilter,
    /// 当前激活的确定性排序策略。
    pub sort_order: I18nGlossaryTermSortOrder,
    /// 当前选中的术语 ID。
    pub selected_term_id: Option<String>,
    /// 当前用于差异对比的基线术语 ID。
    pub baseline_term_id: Option<String>,
    /// 全局汇总统计与综合裁决。
    pub summary: I18nGlossaryTermSummary,
    /// 经过筛选与排序后的可见术语投影列表。
    pub items: Vec<I18nGlossaryTermItemView>,
    /// 当前选中术语的完整详情投影。
    pub selected_detail: Option<I18nGlossaryTermItemView>,
    /// 基线术语与当前选中术语的差异对比预览。
    pub term_diff: Option<I18nGlossaryTermDiffView>,
    /// 两阶段审阅批准状态机当前投影。
    pub review_state: GlossaryReviewStateView,
    /// 视图模型原始状态域隔离 BLAKE3 摘要。
    pub state_digest_blake3: String,
    /// 视图快照整体域隔离 BLAKE3 摘要。
    pub view_digest_blake3: String,
}

/// 视图模型可派发的受控审阅与核验指令。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum I18nGlossaryTermAction {
    /// 选中指定术语（传 `None` 清空选择）。
    SelectTerm {
        /// 目标术语 ID。
        term_id: Option<String>,
    },
    /// 设置基线差异对比术语（传 `None` 清空基线）。
    SetDiffBaseline {
        /// 基线术语 ID。
        term_id: Option<String>,
    },
    /// 更新多维筛选条件。
    SetFilter {
        /// 新筛选条件。
        filter: I18nGlossaryTermFilter,
    },
    /// 重置筛选条件为默认空过滤。
    ResetFilter,
    /// 切换列表确定性排序策略。
    SetSortOrder {
        /// 新排序策略。
        sort_order: I18nGlossaryTermSortOrder,
    },
    /// 标记或取消标记指定术语某条违规的已解决状态（状态变化会自动使过期确认令牌失效）。
    SetViolationResolved {
        /// 目标术语 ID。
        term_id: String,
        /// 目标违规 ID。
        violation_id: String,
        /// 是否已解决。
        resolved: bool,
    },
    /// 阶段一：预览指定术语的处置动作（存在 `Blocking` 级未解决违规时强制拦截 `Approve`）。
    PreviewDisposition {
        /// 目标术语 ID。
        term_id: String,
        /// 目标处置动作。
        target: GlossaryDispositionTarget,
        /// 可选审阅说明。
        reason: Option<String>,
    },
    /// 阶段二前奏：基于当前预览生成确定性 BLAKE3 确认令牌并进入 `AwaitingApproval`。
    RequestApproval,
    /// 阶段二提交：核验确认令牌并落盘审阅结果，同时产出外部执行意图。
    ConfirmApproval {
        /// 与当前状态机颁发的令牌一致的 64 位小写十六进制确认令牌。
        confirmation_token: String,
    },
    /// 取消当前处于预览或等待批准态的审阅流程。
    CancelReview,
    /// 将审阅状态机复位回 `Idle`。
    ResetReview,
}

/// 视图模型在确认提交后发出的外部业务执行意图。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum I18nGlossaryTermIntent {
    /// 请求上层引擎/持久化层落盘已确认的术语审阅处置。
    CommitDisposition {
        /// 目标术语 ID。
        term_id: String,
        /// 确认执行的处置动作。
        disposition: GlossaryDispositionTarget,
        /// 核验通过的确认令牌。
        confirmation_token: String,
        /// 审阅说明。
        reason: Option<String>,
        /// 确认时刻的条目摘要。
        item_digest_blake3: String,
    },
}

/// 单次派发操作的结果回报。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nGlossaryTermActionOutcome {
    /// 本次操作是否引发状态变化。
    pub changed: bool,
    /// 操作后的最新视图修订号。
    pub view_revision: u64,
    /// 操作后的审阅状态机阶段。
    pub phase: GlossaryReviewPhase,
    /// 若进入等待批准态，返回颁发的确定性确认令牌。
    pub confirmation_token: Option<String>,
    /// 本次操作产出的外部执行意图（若有）。
    pub emitted_intent: Option<I18nGlossaryTermIntent>,
}

/// 视图模型操作错误类型。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum I18nGlossaryTermError {
    /// 指定的术语 ID 不存在。
    TermNotFound {
        /// 未找到的术语 ID。
        term_id: String,
    },
    /// 指定的违规 ID 在该术语下不存在。
    ViolationNotFound {
        /// 术语 ID。
        term_id: String,
        /// 未找到的违规 ID。
        violation_id: String,
    },
    /// 强制安全拦截：目标术语存在 `Blocking` 级未解决违规，禁止 `Approve` 放行。
    ApproveBlocked {
        /// 被拦截的术语 ID。
        term_id: String,
        /// 全部强制拦截原因码。
        reasons: Vec<String>,
    },
    /// 当前状态机阶段不允许执行该流转。
    InvalidReviewTransition {
        /// 当前阶段。
        current_phase: GlossaryReviewPhase,
        /// 期望阶段说明。
        expected: &'static str,
    },
    /// 二次确认令牌不匹配或缺失。
    InvalidConfirmationToken {
        /// 实际传入的令牌。
        provided: String,
    },
}

impl fmt::Display for I18nGlossaryTermError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TermNotFound { term_id } => write!(f, "未找到术语条目：{term_id}"),
            Self::ViolationNotFound {
                term_id,
                violation_id,
            } => write!(f, "术语 {term_id} 下未找到违规记录：{violation_id}"),
            Self::ApproveBlocked { term_id, reasons } => write!(
                f,
                "强制拦截：术语 {term_id} 存在阻断级未解决违规，禁止批准（原因：{}）",
                reasons.join(", ")
            ),
            Self::InvalidReviewTransition {
                current_phase,
                expected,
            } => write!(
                f,
                "非法审阅状态流转：当前阶段 {}，期望 {}",
                current_phase.as_str(),
                expected
            ),
            Self::InvalidConfirmationToken { provided } => {
                write!(f, "二次确认令牌无效：{provided}")
            }
        }
    }
}

impl std::error::Error for I18nGlossaryTermError {}

/// 只读快照 JSON/RON 严格解析与往返校验错误。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum I18nGlossaryTermCodecError {
    /// 词法或语法错误。
    Syntax {
        /// 错误位置字节偏移。
        offset: usize,
        /// 错误详情。
        message: String,
    },
    /// 字段类型或取值非法。
    InvalidValue {
        /// 字段路径。
        field: String,
        /// 错误详情。
        message: String,
    },
    /// 存在未声明的未知字段（严格拒绝未知字段）。
    UnknownField {
        /// 未知字段名。
        field: String,
    },
    /// 同一对象中出现重复字段。
    DuplicateField {
        /// 重复字段名。
        field: String,
    },
    /// 缺失必填字段。
    MissingField {
        /// 缺失字段名。
        field: String,
    },
    /// 不支持的 Schema 版本号。
    UnsupportedSchemaVersion {
        /// 输入中的版本号。
        found: u32,
        /// 期望的版本号。
        expected: u32,
    },
    /// BLAKE3 摘要核验失败（内容被篡改）。
    DigestMismatch {
        /// 摘要字段名称。
        field: String,
        /// 重新计算的期望摘要。
        expected: String,
        /// 输入中声称的摘要。
        found: String,
    },
}

impl fmt::Display for I18nGlossaryTermCodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Syntax { offset, message } => {
                write!(f, "语法错误（偏移 {offset}）：{message}")
            }
            Self::InvalidValue { field, message } => {
                write!(f, "字段 `{field}` 取值非法：{message}")
            }
            Self::UnknownField { field } => write!(f, "存在未知字段：`{field}`"),
            Self::DuplicateField { field } => write!(f, "存在重复字段：`{field}`"),
            Self::MissingField { field } => write!(f, "缺失必填字段：`{field}`"),
            Self::UnsupportedSchemaVersion { found, expected } => {
                write!(f, "不支持的 Schema 版本：{found}（期望 {expected}）")
            }
            Self::DigestMismatch {
                field,
                expected,
                found,
            } => write!(f, "摘要核验失败（{field}）：期望 {expected}，实际 {found}"),
        }
    }
}

impl std::error::Error for I18nGlossaryTermCodecError {}

/// 计算两阶段术语审阅批准确认令牌（域隔离 BLAKE3 64 位小写十六进制）。
#[must_use]
pub fn compute_glossary_approval_token(
    term_id: &str,
    item_digest_blake3: &str,
    target: GlossaryDispositionTarget,
    state_digest_blake3: &str,
) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(I18N_GLOSSARY_TERM_TOKEN_DOMAIN);
    hash_str(&mut hasher, term_id);
    hash_str(&mut hasher, item_digest_blake3);
    hash_str(&mut hasher, target.as_str());
    hash_str(&mut hasher, state_digest_blake3);
    hash_to_hex(&hasher.finalize())
}

/// 提取文本中的具名 `{placeholder}` 占位符集合（确定性升序）。
#[must_use]
pub fn extract_glossary_placeholders(text: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'{' {
            let start = i + 1;
            let mut j = start;
            while j < bytes.len() && bytes[j] != b'}' && bytes[j] != b'{' {
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b'}' && j > start {
                let inner = &bytes[start..j];
                if inner
                    .iter()
                    .all(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'.' || *b == b'-')
                    && let Ok(token) = std::str::from_utf8(&bytes[i..=j])
                {
                    out.insert(token.to_string());
                }
                i = j + 1;
                continue;
            }
        }
        i += 1;
    }
    out
}

/// 对比基线与目标两份术语表只读视图快照，生成整表差异预览（确定性 BLAKE3 摘要）。
#[must_use]
pub fn diff_i18n_glossary_term_views(
    baseline: &I18nGlossaryTermView,
    target: &I18nGlossaryTermView,
) -> I18nGlossaryTableDiffView {
    let base_map: BTreeMap<&str, &I18nGlossaryTermItemView> = baseline
        .items
        .iter()
        .map(|item| (item.term_id.as_str(), item))
        .collect();
    let target_map: BTreeMap<&str, &I18nGlossaryTermItemView> = target
        .items
        .iter()
        .map(|item| (item.term_id.as_str(), item))
        .collect();

    let mut all_ids: BTreeSet<&str> = BTreeSet::new();
    all_ids.extend(base_map.keys().copied());
    all_ids.extend(target_map.keys().copied());

    let mut added_term_ids = Vec::new();
    let mut removed_term_ids = Vec::new();
    let mut modified_term_diffs = Vec::new();
    let mut unchanged_term_count = 0u32;

    for id in all_ids {
        match (base_map.get(id), target_map.get(id)) {
            (None, Some(_)) => added_term_ids.push(id.to_string()),
            (Some(_), None) => removed_term_ids.push(id.to_string()),
            (Some(b_item), Some(t_item)) => {
                if b_item.item_digest_blake3 == t_item.item_digest_blake3 {
                    unchanged_term_count = unchanged_term_count.saturating_add(1);
                } else {
                    modified_term_diffs.push(build_term_diff(b_item, t_item));
                }
            }
            (None, None) => {}
        }
    }

    let mut diff = I18nGlossaryTableDiffView {
        baseline_view_digest_blake3: baseline.view_digest_blake3.clone(),
        target_view_digest_blake3: target.view_digest_blake3.clone(),
        baseline_verdict: baseline.summary.overall_verdict,
        target_verdict: target.summary.overall_verdict,
        added_term_ids,
        removed_term_ids,
        modified_term_diffs,
        unchanged_term_count,
        diff_digest_blake3: String::new(),
    };
    diff.diff_digest_blake3 = compute_table_diff_digest(&diff);
    diff
}

/// 多语言术语表审阅与翻译一致性核验无头视图模型。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nGlossaryTermViewModel {
    entries: BTreeMap<String, GlossaryTermEntryInput>,
    filter: I18nGlossaryTermFilter,
    sort_order: I18nGlossaryTermSortOrder,
    selected_term_id: Option<String>,
    baseline_term_id: Option<String>,
    committed_dispositions: BTreeMap<String, GlossaryDispositionTarget>,
    violation_overrides: BTreeMap<(String, String), bool>,
    review_state: GlossaryReviewStateView,
    pending_intents: Vec<I18nGlossaryTermIntent>,
    view_revision: u64,
}

impl I18nGlossaryTermViewModel {
    /// 从一组多语言术语条目输入创建确定性视图模型（跨输入顺序逐字节一致）。
    #[must_use]
    pub fn new(entries: Vec<GlossaryTermEntryInput>) -> Self {
        let mut map = BTreeMap::new();
        for entry in entries {
            let canonical = canonicalize_term_input(entry);
            if !canonical.term_id.is_empty() {
                map.insert(canonical.term_id.clone(), canonical);
            }
        }
        Self {
            entries: map,
            filter: I18nGlossaryTermFilter::default(),
            sort_order: I18nGlossaryTermSortOrder::default(),
            selected_term_id: None,
            baseline_term_id: None,
            committed_dispositions: BTreeMap::new(),
            violation_overrides: BTreeMap::new(),
            review_state: GlossaryReviewStateView::default(),
            pending_intents: Vec::new(),
            view_revision: 0,
        }
    }

    /// 返回当前视图修订号。
    #[must_use]
    pub const fn view_revision(&self) -> u64 {
        self.view_revision
    }

    /// 返回待消费的外部执行意图只读切片。
    #[must_use]
    pub fn pending_intents(&self) -> &[I18nGlossaryTermIntent] {
        &self.pending_intents
    }

    /// 取出并清空当前累积的全部待消费外部执行意图。
    pub fn drain_pending_intents(&mut self) -> Vec<I18nGlossaryTermIntent> {
        std::mem::take(&mut self.pending_intents)
    }

    /// 返回视图模型原始状态的域隔离 BLAKE3 摘要（与输入顺序无关）。
    #[must_use]
    pub fn state_digest_blake3(&self) -> String {
        compute_state_digest(self)
    }

    /// 投影生成当前只读审阅视图快照。
    #[must_use]
    pub fn snapshot(&self) -> I18nGlossaryTermView {
        let state_digest_blake3 = self.state_digest_blake3();
        let cross_conflicts = detect_cross_term_conflicts(&self.entries);

        let mut all_items: BTreeMap<String, I18nGlossaryTermItemView> = BTreeMap::new();
        let mut summary = I18nGlossaryTermSummary {
            total_terms: u32::try_from(self.entries.len()).unwrap_or(u32::MAX),
            ..I18nGlossaryTermSummary::default()
        };

        for (id, entry) in &self.entries {
            let committed = self.committed_dispositions.get(id).copied();
            let conflicts = cross_conflicts.get(id).map(Vec::as_slice).unwrap_or(&[]);
            let projected =
                project_term_entry(entry, committed, conflicts, &self.violation_overrides);

            match projected.verdict {
                GlossaryReviewVerdict::Approved => summary.verdict_approved_count += 1,
                GlossaryReviewVerdict::ApprovedWithWarnings => summary.verdict_warning_count += 1,
                GlossaryReviewVerdict::NeedsTranslatorFix => summary.verdict_needs_fix_count += 1,
                GlossaryReviewVerdict::Blocked => summary.verdict_blocked_count += 1,
            }
            summary.unresolved_info_count = summary
                .unresolved_info_count
                .saturating_add(projected.unresolved_info_count);
            summary.unresolved_warning_count = summary
                .unresolved_warning_count
                .saturating_add(projected.unresolved_warning_count);
            summary.unresolved_error_count = summary
                .unresolved_error_count
                .saturating_add(projected.unresolved_error_count);
            summary.unresolved_blocking_count = summary
                .unresolved_blocking_count
                .saturating_add(projected.unresolved_blocking_count);
            match projected.review_status {
                GlossaryTermReviewStatus::Pending => summary.pending_review_count += 1,
                GlossaryTermReviewStatus::Approved => summary.approved_review_count += 1,
                GlossaryTermReviewStatus::Deferred => summary.deferred_review_count += 1,
                GlossaryTermReviewStatus::Rejected => summary.rejected_review_count += 1,
            }

            all_items.insert(id.clone(), projected);
        }

        summary.overall_verdict = verdict_from_counts(
            summary.unresolved_warning_count,
            summary.unresolved_error_count,
            summary.unresolved_blocking_count,
        );

        let mut visible: Vec<I18nGlossaryTermItemView> = all_items
            .values()
            .filter(|item| matches_filter(item, &self.filter))
            .cloned()
            .collect();
        sort_items(&mut visible, self.sort_order);
        summary.visible_terms = u32::try_from(visible.len()).unwrap_or(u32::MAX);

        let selected_detail = self
            .selected_term_id
            .as_ref()
            .and_then(|id| all_items.get(id).cloned());
        let term_diff = match (&self.baseline_term_id, &selected_detail) {
            (Some(base_id), Some(target_item)) => all_items
                .get(base_id)
                .map(|base_item| build_term_diff(base_item, target_item)),
            _ => None,
        };

        let mut view = I18nGlossaryTermView {
            schema_version: I18N_GLOSSARY_TERM_VIEW_SCHEMA_VERSION,
            view_revision: self.view_revision,
            filter: self.filter.clone(),
            sort_order: self.sort_order,
            selected_term_id: self.selected_term_id.clone(),
            baseline_term_id: self.baseline_term_id.clone(),
            summary,
            items: visible,
            selected_detail,
            term_diff,
            review_state: self.review_state.clone(),
            state_digest_blake3,
            view_digest_blake3: String::new(),
        };
        view.view_digest_blake3 = compute_view_digest(&view);
        view
    }

    /// 纯函数式派发操作：不修改原实例，返回更新后的新视图模型与操作回报。
    pub fn with_action(
        &self,
        action: I18nGlossaryTermAction,
    ) -> Result<(Self, I18nGlossaryTermActionOutcome), I18nGlossaryTermError> {
        let mut next = self.clone();
        let outcome = next.dispatch(action)?;
        Ok((next, outcome))
    }

    /// 原地派发审阅与核验操作指令。
    pub fn dispatch(
        &mut self,
        action: I18nGlossaryTermAction,
    ) -> Result<I18nGlossaryTermActionOutcome, I18nGlossaryTermError> {
        let mut changed = false;
        let mut emitted_intent = None;

        match action {
            I18nGlossaryTermAction::SelectTerm { term_id } => {
                let normalized = normalize_optional_text(term_id);
                if let Some(ref id) = normalized
                    && !self.entries.contains_key(id)
                {
                    return Err(I18nGlossaryTermError::TermNotFound {
                        term_id: id.clone(),
                    });
                }
                if self.selected_term_id != normalized {
                    self.selected_term_id = normalized;
                    changed = true;
                }
            }
            I18nGlossaryTermAction::SetDiffBaseline { term_id } => {
                let normalized = normalize_optional_text(term_id);
                if let Some(ref id) = normalized
                    && !self.entries.contains_key(id)
                {
                    return Err(I18nGlossaryTermError::TermNotFound {
                        term_id: id.clone(),
                    });
                }
                if self.baseline_term_id != normalized {
                    self.baseline_term_id = normalized;
                    changed = true;
                }
            }
            I18nGlossaryTermAction::SetFilter { filter } => {
                let normalized = normalize_filter(filter);
                if self.filter != normalized {
                    self.filter = normalized;
                    changed = true;
                }
            }
            I18nGlossaryTermAction::ResetFilter => {
                let default_filter = I18nGlossaryTermFilter::default();
                if self.filter != default_filter {
                    self.filter = default_filter;
                    changed = true;
                }
            }
            I18nGlossaryTermAction::SetSortOrder { sort_order } => {
                if self.sort_order != sort_order {
                    self.sort_order = sort_order;
                    changed = true;
                }
            }
            I18nGlossaryTermAction::SetViolationResolved {
                term_id,
                violation_id,
                resolved,
            } => {
                let tid = term_id.trim().to_string();
                let vid = violation_id.trim().to_string();
                let projected = self.project_by_id(&tid)?;
                let Some(existing) = projected.violations.iter().find(|v| v.violation_id == vid)
                else {
                    return Err(I18nGlossaryTermError::ViolationNotFound {
                        term_id: tid,
                        violation_id: vid,
                    });
                };
                if existing.resolved != resolved {
                    self.violation_overrides.insert((tid, vid), resolved);
                    self.invalidate_stale_confirmation_if_needed();
                    changed = true;
                }
            }
            I18nGlossaryTermAction::PreviewDisposition {
                term_id,
                target,
                reason,
            } => {
                let trimmed = term_id.trim().to_string();
                let projected = self.project_by_id(&trimmed)?;
                if target == GlossaryDispositionTarget::Approve && !projected.approve_allowed {
                    return Err(I18nGlossaryTermError::ApproveBlocked {
                        term_id: trimmed,
                        reasons: projected.approve_block_reasons,
                    });
                }
                self.selected_term_id = Some(trimmed.clone());
                self.review_state = GlossaryReviewStateView {
                    phase: GlossaryReviewPhase::Previewed,
                    target_term_id: Some(trimmed),
                    target_disposition: Some(target),
                    confirmation_token: None,
                    reason: normalize_optional_text(reason),
                    approve_blocked: !projected.approve_allowed,
                    block_reasons: projected.approve_block_reasons,
                };
                changed = true;
            }
            I18nGlossaryTermAction::RequestApproval => {
                if self.review_state.phase != GlossaryReviewPhase::Previewed {
                    return Err(I18nGlossaryTermError::InvalidReviewTransition {
                        current_phase: self.review_state.phase,
                        expected: "previewed",
                    });
                }
                let Some(target_id) = self.review_state.target_term_id.clone() else {
                    return Err(I18nGlossaryTermError::InvalidReviewTransition {
                        current_phase: self.review_state.phase,
                        expected: "previewed with target_term_id",
                    });
                };
                let Some(target_disp) = self.review_state.target_disposition else {
                    return Err(I18nGlossaryTermError::InvalidReviewTransition {
                        current_phase: self.review_state.phase,
                        expected: "previewed with target_disposition",
                    });
                };
                let projected = self.project_by_id(&target_id)?;
                if target_disp == GlossaryDispositionTarget::Approve && !projected.approve_allowed {
                    self.review_state.approve_blocked = true;
                    self.review_state.block_reasons = projected.approve_block_reasons.clone();
                    return Err(I18nGlossaryTermError::ApproveBlocked {
                        term_id: target_id,
                        reasons: projected.approve_block_reasons,
                    });
                }
                let state_digest = self.state_digest_blake3();
                let token = compute_glossary_approval_token(
                    &target_id,
                    &projected.item_digest_blake3,
                    target_disp,
                    &state_digest,
                );
                self.review_state.phase = GlossaryReviewPhase::AwaitingApproval;
                self.review_state.confirmation_token = Some(token);
                self.review_state.approve_blocked = !projected.approve_allowed;
                self.review_state.block_reasons = projected.approve_block_reasons;
                changed = true;
            }
            I18nGlossaryTermAction::ConfirmApproval { confirmation_token } => {
                if self.review_state.phase != GlossaryReviewPhase::AwaitingApproval {
                    return Err(I18nGlossaryTermError::InvalidReviewTransition {
                        current_phase: self.review_state.phase,
                        expected: "awaiting_approval",
                    });
                }
                let expected_token = self
                    .review_state
                    .confirmation_token
                    .as_deref()
                    .unwrap_or("");
                if confirmation_token.trim() != expected_token || expected_token.is_empty() {
                    return Err(I18nGlossaryTermError::InvalidConfirmationToken {
                        provided: confirmation_token,
                    });
                }
                let Some(target_id) = self.review_state.target_term_id.clone() else {
                    return Err(I18nGlossaryTermError::InvalidReviewTransition {
                        current_phase: self.review_state.phase,
                        expected: "awaiting_approval with target_term_id",
                    });
                };
                let Some(target_disp) = self.review_state.target_disposition else {
                    return Err(I18nGlossaryTermError::InvalidReviewTransition {
                        current_phase: self.review_state.phase,
                        expected: "awaiting_approval with target_disposition",
                    });
                };
                let projected = self.project_by_id(&target_id)?;
                if target_disp == GlossaryDispositionTarget::Approve && !projected.approve_allowed {
                    self.review_state.approve_blocked = true;
                    self.review_state.block_reasons = projected.approve_block_reasons.clone();
                    return Err(I18nGlossaryTermError::ApproveBlocked {
                        term_id: target_id,
                        reasons: projected.approve_block_reasons,
                    });
                }
                let next_phase = match target_disp {
                    GlossaryDispositionTarget::Approve => GlossaryReviewPhase::Approved,
                    GlossaryDispositionTarget::Defer => GlossaryReviewPhase::Deferred,
                    GlossaryDispositionTarget::Reject => GlossaryReviewPhase::Rejected,
                };
                self.committed_dispositions
                    .insert(target_id.clone(), target_disp);
                self.review_state.phase = next_phase;
                let intent = I18nGlossaryTermIntent::CommitDisposition {
                    term_id: target_id,
                    disposition: target_disp,
                    confirmation_token: expected_token.to_string(),
                    reason: self.review_state.reason.clone(),
                    item_digest_blake3: projected.item_digest_blake3,
                };
                self.pending_intents.push(intent.clone());
                emitted_intent = Some(intent);
                changed = true;
            }
            I18nGlossaryTermAction::CancelReview => match self.review_state.phase {
                GlossaryReviewPhase::Previewed | GlossaryReviewPhase::AwaitingApproval => {
                    self.review_state.phase = GlossaryReviewPhase::Cancelled;
                    self.review_state.confirmation_token = None;
                    changed = true;
                }
                GlossaryReviewPhase::Idle | GlossaryReviewPhase::Cancelled => {}
                other => {
                    return Err(I18nGlossaryTermError::InvalidReviewTransition {
                        current_phase: other,
                        expected: "previewed or awaiting_approval",
                    });
                }
            },
            I18nGlossaryTermAction::ResetReview => {
                let idle = GlossaryReviewStateView::default();
                if self.review_state != idle {
                    self.review_state = idle;
                    changed = true;
                }
            }
        }

        if changed {
            self.view_revision = self.view_revision.saturating_add(1);
        }

        Ok(I18nGlossaryTermActionOutcome {
            changed,
            view_revision: self.view_revision,
            phase: self.review_state.phase,
            confirmation_token: self.review_state.confirmation_token.clone(),
            emitted_intent,
        })
    }

    fn project_by_id(
        &self,
        term_id: &str,
    ) -> Result<I18nGlossaryTermItemView, I18nGlossaryTermError> {
        let Some(entry) = self.entries.get(term_id) else {
            return Err(I18nGlossaryTermError::TermNotFound {
                term_id: term_id.to_string(),
            });
        };
        let cross_conflicts = detect_cross_term_conflicts(&self.entries);
        let conflicts = cross_conflicts
            .get(term_id)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let committed = self.committed_dispositions.get(term_id).copied();
        Ok(project_term_entry(
            entry,
            committed,
            conflicts,
            &self.violation_overrides,
        ))
    }

    fn invalidate_stale_confirmation_if_needed(&mut self) {
        if self.review_state.phase == GlossaryReviewPhase::AwaitingApproval {
            self.review_state.phase = GlossaryReviewPhase::Previewed;
            self.review_state.confirmation_token = None;
        }
        if let Some(ref target_id) = self.review_state.target_term_id
            && let Ok(projected) = self.project_by_id(target_id)
        {
            self.review_state.approve_blocked = !projected.approve_allowed;
            self.review_state.block_reasons = projected.approve_block_reasons;
        }
    }
}

fn canonicalize_term_input(mut entry: GlossaryTermEntryInput) -> GlossaryTermEntryInput {
    entry.term_id = entry.term_id.trim().to_string();
    entry.source_locale = normalize_locale_tag_canonical(&entry.source_locale);
    entry.source_text = entry.source_text.trim().to_string();

    let mut norm_translations = BTreeMap::new();
    for (loc, text) in entry.target_translations {
        let norm_loc = normalize_locale_tag_canonical(&loc);
        let norm_text = text.trim().to_string();
        if !norm_loc.is_empty() && !norm_text.is_empty() {
            norm_translations.insert(norm_loc, norm_text);
        }
    }
    entry.target_translations = norm_translations;

    entry.expected_target_locales = entry
        .expected_target_locales
        .into_iter()
        .map(|loc| normalize_locale_tag_canonical(&loc))
        .filter(|loc| !loc.is_empty())
        .collect();

    let mut norm_forbidden: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (loc, phrases) in entry.forbidden_terms {
        let norm_loc = normalize_locale_tag_canonical(&loc);
        if norm_loc.is_empty() {
            continue;
        }
        let set = norm_forbidden.entry(norm_loc).or_default();
        for phrase in phrases {
            let trimmed = phrase.trim();
            if !trimmed.is_empty() {
                set.insert(trimmed.to_string());
            }
        }
    }
    entry.forbidden_terms = norm_forbidden;

    entry.required_placeholders = entry
        .required_placeholders
        .into_iter()
        .map(|p| p.trim().to_string())
        .filter(|p| !p.is_empty())
        .collect();

    entry.ambiguous_terms = entry
        .ambiguous_terms
        .into_iter()
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty())
        .collect();

    entry.domain_tags = entry
        .domain_tags
        .into_iter()
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty())
        .collect();

    entry.notes = entry.notes.trim().to_string();

    for v in &mut entry.extra_violations {
        v.violation_id = v.violation_id.trim().to_string();
        v.locale_tag = normalize_locale_tag_canonical(&v.locale_tag);
        v.rule_code = v.rule_code.trim().to_string();
        v.matched_token = v.matched_token.trim().to_string();
        v.detail = v.detail.trim().to_string();
    }
    entry.extra_violations.sort();
    entry.extra_violations.dedup();
    entry
}

fn normalize_filter(mut filter: I18nGlossaryTermFilter) -> I18nGlossaryTermFilter {
    filter.locale_tag =
        normalize_optional_text(filter.locale_tag).map(|raw| normalize_locale_tag_canonical(&raw));
    filter.domain_tag = normalize_optional_text(filter.domain_tag);
    filter.keyword = filter.keyword.trim().to_string();
    filter
}

fn normalize_optional_text(input: Option<String>) -> Option<String> {
    input.and_then(|raw| {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        }
    })
}

fn domains_overlap(a: &BTreeSet<String>, b: &BTreeSet<String>) -> bool {
    if a.is_empty() || b.is_empty() {
        return true;
    }
    a.iter().any(|tag| b.contains(tag))
}

fn detect_cross_term_conflicts(
    entries: &BTreeMap<String, GlossaryTermEntryInput>,
) -> BTreeMap<String, Vec<GlossaryViolationView>> {
    let mut by_source: BTreeMap<(&str, &str), Vec<&GlossaryTermEntryInput>> = BTreeMap::new();
    for entry in entries.values() {
        by_source
            .entry((entry.source_locale.as_str(), entry.source_text.as_str()))
            .or_default()
            .push(entry);
    }

    let mut out: BTreeMap<String, Vec<GlossaryViolationView>> = BTreeMap::new();
    for group in by_source.values() {
        if group.len() < 2 {
            continue;
        }
        for i in 0..group.len() {
            for j in (i + 1)..group.len() {
                let a = group[i];
                let b = group[j];
                if !domains_overlap(&a.domain_tags, &b.domain_tags) {
                    continue;
                }
                let conflict_sev = if matches!(
                    a.lock_policy,
                    GlossaryTermLockPolicy::StrictLocked | GlossaryTermLockPolicy::DoNotTranslate
                ) || matches!(
                    b.lock_policy,
                    GlossaryTermLockPolicy::StrictLocked | GlossaryTermLockPolicy::DoNotTranslate
                ) {
                    GlossaryViolationSeverity::Blocking
                } else {
                    GlossaryViolationSeverity::Error
                };

                if a.lock_policy != b.lock_policy {
                    for (subject, peer) in [(a, b), (b, a)] {
                        out.entry(subject.term_id.clone()).or_default().push(
                            GlossaryViolationView {
                                violation_id: format!(
                                    "auto:ambiguous_policy:{}:{}",
                                    subject.source_locale, peer.term_id
                                ),
                                kind: GlossaryViolationKind::AmbiguousConflict,
                                severity: conflict_sev,
                                locale_tag: subject.source_locale.clone(),
                                rule_code: "E_GLOSSARY_AMBIGUOUS_POLICY_CONFLICT".to_string(),
                                matched_token: peer.term_id.clone(),
                                detail: format!(
                                    "重叠领域下与 `{}` 存在锁定策略冲突（{} vs {}）",
                                    peer.term_id,
                                    subject.lock_policy.as_str(),
                                    peer.lock_policy.as_str()
                                ),
                                resolved: false,
                            },
                        );
                    }
                }

                for (loc, a_tr) in &a.target_translations {
                    if let Some(b_tr) = b.target_translations.get(loc)
                        && a_tr != b_tr
                    {
                        for (subject, peer, peer_tr) in [(a, b, b_tr), (b, a, a_tr)] {
                            out.entry(subject.term_id.clone()).or_default().push(
                                GlossaryViolationView {
                                    violation_id: format!(
                                        "auto:ambiguous_translation:{loc}:{}",
                                        peer.term_id
                                    ),
                                    kind: GlossaryViolationKind::AmbiguousConflict,
                                    severity: conflict_sev,
                                    locale_tag: loc.clone(),
                                    rule_code: "E_GLOSSARY_AMBIGUOUS_TRANSLATION_CONFLICT"
                                        .to_string(),
                                    matched_token: peer.term_id.clone(),
                                    detail: format!(
                                        "重叠领域下 `{loc}` 译文与 `{}` 冲突（对方译文：`{peer_tr}`）",
                                        peer.term_id
                                    ),
                                    resolved: false,
                                },
                            );
                        }
                    }
                }
            }
        }
    }
    out
}

fn verdict_from_counts(warning: u32, error: u32, blocking: u32) -> GlossaryReviewVerdict {
    if blocking > 0 {
        GlossaryReviewVerdict::Blocked
    } else if error > 0 {
        GlossaryReviewVerdict::NeedsTranslatorFix
    } else if warning > 0 {
        GlossaryReviewVerdict::ApprovedWithWarnings
    } else {
        GlossaryReviewVerdict::Approved
    }
}

fn project_term_entry(
    entry: &GlossaryTermEntryInput,
    committed: Option<GlossaryDispositionTarget>,
    cross_conflicts: &[GlossaryViolationView],
    overrides: &BTreeMap<(String, String), bool>,
) -> I18nGlossaryTermItemView {
    let mut required_placeholders = entry.required_placeholders.clone();
    required_placeholders.extend(extract_glossary_placeholders(&entry.source_text));

    let mut violations: Vec<GlossaryViolationView> = Vec::new();

    // 1. 缺失译文检查
    for expected_loc in &entry.expected_target_locales {
        if !entry.target_translations.contains_key(expected_loc) {
            let severity = match entry.lock_policy {
                GlossaryTermLockPolicy::StrictLocked | GlossaryTermLockPolicy::DoNotTranslate => {
                    GlossaryViolationSeverity::Blocking
                }
                GlossaryTermLockPolicy::Preferred => GlossaryViolationSeverity::Error,
                GlossaryTermLockPolicy::ContextualReview => GlossaryViolationSeverity::Warning,
            };
            violations.push(GlossaryViolationView {
                violation_id: format!("auto:missing:{expected_loc}"),
                kind: GlossaryViolationKind::MissingTranslation,
                severity,
                locale_tag: expected_loc.clone(),
                rule_code: "E_GLOSSARY_MISSING_TRANSLATION".to_string(),
                matched_token: expected_loc.clone(),
                detail: format!("缺少目标语种 `{expected_loc}` 的规范译文"),
                resolved: false,
            });
        }
    }

    // 2. 禁用词命中、占位符漂移、大小写不匹配与多义词检查
    for (loc, translation) in &entry.target_translations {
        if let Some(forbidden_set) = entry.forbidden_terms.get(loc) {
            let tr_lower = translation.to_lowercase();
            for forbidden in forbidden_set {
                let hit = if entry.case_sensitive {
                    translation.contains(forbidden.as_str())
                } else {
                    translation.contains(forbidden.as_str())
                        || tr_lower.contains(&forbidden.to_lowercase())
                };
                if hit {
                    violations.push(GlossaryViolationView {
                        violation_id: format!("auto:forbidden:{loc}:{forbidden}"),
                        kind: GlossaryViolationKind::ForbiddenTermHit,
                        severity: GlossaryViolationSeverity::Blocking,
                        locale_tag: loc.clone(),
                        rule_code: "E_GLOSSARY_FORBIDDEN_TERM".to_string(),
                        matched_token: forbidden.clone(),
                        detail: format!("`{loc}` 译文命中禁用词 `{forbidden}`"),
                        resolved: false,
                    });
                }
            }
        }

        let actual_placeholders = extract_glossary_placeholders(translation);
        for missing_ph in required_placeholders.difference(&actual_placeholders) {
            violations.push(GlossaryViolationView {
                violation_id: format!("auto:placeholder_missing:{loc}:{missing_ph}"),
                kind: GlossaryViolationKind::PlaceholderDrift,
                severity: GlossaryViolationSeverity::Blocking,
                locale_tag: loc.clone(),
                rule_code: "E_GLOSSARY_PLACEHOLDER_MISSING".to_string(),
                matched_token: missing_ph.clone(),
                detail: format!("`{loc}` 译文缺失保留占位符 `{missing_ph}`"),
                resolved: false,
            });
        }
        for extra_ph in actual_placeholders.difference(&required_placeholders) {
            violations.push(GlossaryViolationView {
                violation_id: format!("auto:placeholder_extra:{loc}:{extra_ph}"),
                kind: GlossaryViolationKind::PlaceholderDrift,
                severity: GlossaryViolationSeverity::Blocking,
                locale_tag: loc.clone(),
                rule_code: "E_GLOSSARY_PLACEHOLDER_EXTRA".to_string(),
                matched_token: extra_ph.clone(),
                detail: format!("`{loc}` 译文出现未声明占位符 `{extra_ph}`"),
                resolved: false,
            });
        }

        if entry.lock_policy == GlossaryTermLockPolicy::DoNotTranslate
            && translation != &entry.source_text
        {
            let severity =
                if entry.case_sensitive || !translation.eq_ignore_ascii_case(&entry.source_text) {
                    GlossaryViolationSeverity::Blocking
                } else {
                    GlossaryViolationSeverity::Error
                };
            violations.push(GlossaryViolationView {
                violation_id: format!("auto:case_dnt:{loc}"),
                kind: GlossaryViolationKind::CaseMismatch,
                severity,
                locale_tag: loc.clone(),
                rule_code: "E_GLOSSARY_DNT_CASE_MISMATCH".to_string(),
                matched_token: translation.clone(),
                detail: format!(
                    "`DoNotTranslate` 术语 `{loc}` 译文 `{translation}` 与源词 `{}` 不一致",
                    entry.source_text
                ),
                resolved: false,
            });
        } else if entry.case_sensitive
            && translation != &entry.source_text
            && translation.eq_ignore_ascii_case(&entry.source_text)
        {
            violations.push(GlossaryViolationView {
                violation_id: format!("auto:case_mismatch:{loc}"),
                kind: GlossaryViolationKind::CaseMismatch,
                severity: GlossaryViolationSeverity::Error,
                locale_tag: loc.clone(),
                rule_code: "E_GLOSSARY_CASE_MISMATCH".to_string(),
                matched_token: translation.clone(),
                detail: format!(
                    "大小写敏感术语 `{loc}` 译文 `{translation}` 与源词 `{}` 大小写不匹配",
                    entry.source_text
                ),
                resolved: false,
            });
        }

        for ambiguous in &entry.ambiguous_terms {
            if translation == ambiguous {
                let severity = if entry.lock_policy == GlossaryTermLockPolicy::StrictLocked {
                    GlossaryViolationSeverity::Error
                } else {
                    GlossaryViolationSeverity::Warning
                };
                violations.push(GlossaryViolationView {
                    violation_id: format!("auto:ambiguous_term:{loc}:{ambiguous}"),
                    kind: GlossaryViolationKind::AmbiguousConflict,
                    severity,
                    locale_tag: loc.clone(),
                    rule_code: "E_GLOSSARY_AMBIGUOUS_TERM_HIT".to_string(),
                    matched_token: ambiguous.clone(),
                    detail: format!("`{loc}` 译文命中易混淆候选词 `{ambiguous}`，需结合语境确认"),
                    resolved: false,
                });
            }
        }
    }

    // 3. 合并跨术语多义冲突与外部附加违规
    violations.extend(cross_conflicts.iter().cloned());
    violations.extend(entry.extra_violations.iter().cloned());

    // 去重并按确定性顺序排列
    let mut dedup_map: BTreeMap<String, GlossaryViolationView> = BTreeMap::new();
    for mut v in violations {
        if let Some(&override_resolved) =
            overrides.get(&(entry.term_id.clone(), v.violation_id.clone()))
        {
            v.resolved = override_resolved;
        }
        dedup_map.entry(v.violation_id.clone()).or_insert(v);
    }
    let mut final_violations: Vec<GlossaryViolationView> = dedup_map.into_values().collect();
    final_violations.sort_by(|a, b| {
        a.resolved
            .cmp(&b.resolved)
            .then_with(|| b.severity.severity_rank().cmp(&a.severity.severity_rank()))
            .then_with(|| a.violation_id.cmp(&b.violation_id))
    });

    let mut unresolved_info_count = 0u32;
    let mut unresolved_warning_count = 0u32;
    let mut unresolved_error_count = 0u32;
    let mut unresolved_blocking_count = 0u32;
    let mut resolved_violation_count = 0u32;
    let mut highest_unresolved_severity: Option<GlossaryViolationSeverity> = None;
    let mut approve_block_reasons = Vec::new();

    for v in &final_violations {
        if v.resolved {
            resolved_violation_count = resolved_violation_count.saturating_add(1);
            continue;
        }
        highest_unresolved_severity = Some(match highest_unresolved_severity {
            Some(cur) if cur.severity_rank() >= v.severity.severity_rank() => cur,
            _ => v.severity,
        });
        match v.severity {
            GlossaryViolationSeverity::Info => unresolved_info_count += 1,
            GlossaryViolationSeverity::Warning => unresolved_warning_count += 1,
            GlossaryViolationSeverity::Error => unresolved_error_count += 1,
            GlossaryViolationSeverity::Blocking => {
                unresolved_blocking_count += 1;
                approve_block_reasons.push(format!("{}:{}", v.kind.as_str(), v.violation_id));
            }
        }
    }

    let verdict = verdict_from_counts(
        unresolved_warning_count,
        unresolved_error_count,
        unresolved_blocking_count,
    );
    let approve_allowed = unresolved_blocking_count == 0;
    let review_status = match committed {
        Some(GlossaryDispositionTarget::Approve) => GlossaryTermReviewStatus::Approved,
        Some(GlossaryDispositionTarget::Defer) => GlossaryTermReviewStatus::Deferred,
        Some(GlossaryDispositionTarget::Reject) => GlossaryTermReviewStatus::Rejected,
        None => entry.initial_review_status,
    };

    let mut item = I18nGlossaryTermItemView {
        term_id: entry.term_id.clone(),
        source_locale: entry.source_locale.clone(),
        source_text: entry.source_text.clone(),
        target_translations: entry.target_translations.clone(),
        expected_target_locales: entry.expected_target_locales.clone(),
        lock_policy: entry.lock_policy,
        forbidden_terms: entry.forbidden_terms.clone(),
        required_placeholders,
        case_sensitive: entry.case_sensitive,
        ambiguous_terms: entry.ambiguous_terms.clone(),
        domain_tags: entry.domain_tags.clone(),
        notes: entry.notes.clone(),
        review_status,
        violations: final_violations,
        unresolved_info_count,
        unresolved_warning_count,
        unresolved_error_count,
        unresolved_blocking_count,
        resolved_violation_count,
        highest_unresolved_severity,
        verdict,
        approve_allowed,
        approve_block_reasons,
        item_digest_blake3: String::new(),
    };
    item.item_digest_blake3 = compute_item_digest(&item);
    item
}

fn matches_filter(item: &I18nGlossaryTermItemView, filter: &I18nGlossaryTermFilter) -> bool {
    if let Some(ref expected_locale) = filter.locale_tag {
        let hit = item.source_locale == *expected_locale
            || item.target_translations.contains_key(expected_locale)
            || item.expected_target_locales.contains(expected_locale)
            || item
                .violations
                .iter()
                .any(|v| v.locale_tag == *expected_locale);
        if !hit {
            return false;
        }
    }
    if let Some(ref domain) = filter.domain_tag
        && !item.domain_tags.contains(domain)
    {
        return false;
    }
    if let Some(expected_kind) = filter.violation_kind
        && !item.violations.iter().any(|v| v.kind == expected_kind)
    {
        return false;
    }
    if let Some(min_sev) = filter.min_severity {
        let Some(actual) = item.highest_unresolved_severity else {
            return false;
        };
        if actual.severity_rank() < min_sev.severity_rank() {
            return false;
        }
    }
    if let Some(expected_status) = filter.review_status
        && item.review_status != expected_status
    {
        return false;
    }
    if filter.unresolved_only && item.highest_unresolved_severity.is_none() {
        return false;
    }
    if !filter.keyword.is_empty() {
        let needle = filter.keyword.to_ascii_lowercase();
        let hay_hit = item.term_id.to_ascii_lowercase().contains(&needle)
            || item.source_locale.to_ascii_lowercase().contains(&needle)
            || item.source_text.to_ascii_lowercase().contains(&needle)
            || item.notes.to_ascii_lowercase().contains(&needle)
            || item
                .domain_tags
                .iter()
                .any(|t| t.to_ascii_lowercase().contains(&needle))
            || item.target_translations.iter().any(|(loc, text)| {
                loc.to_ascii_lowercase().contains(&needle)
                    || text.to_ascii_lowercase().contains(&needle)
            })
            || item.violations.iter().any(|v| {
                v.violation_id.to_ascii_lowercase().contains(&needle)
                    || v.rule_code.to_ascii_lowercase().contains(&needle)
                    || v.matched_token.to_ascii_lowercase().contains(&needle)
                    || v.detail.to_ascii_lowercase().contains(&needle)
            });
        if !hay_hit {
            return false;
        }
    }
    true
}

fn unresolved_total(item: &I18nGlossaryTermItemView) -> u32 {
    item.unresolved_info_count
        .saturating_add(item.unresolved_warning_count)
        .saturating_add(item.unresolved_error_count)
        .saturating_add(item.unresolved_blocking_count)
}

fn severity_sort_key(item: &I18nGlossaryTermItemView) -> u8 {
    item.highest_unresolved_severity
        .map_or(0, |s| s.severity_rank() + 1)
}

fn sort_items(items: &mut [I18nGlossaryTermItemView], order: I18nGlossaryTermSortOrder) {
    items.sort_by(|a, b| match order {
        I18nGlossaryTermSortOrder::SeverityDescThenIdAsc => severity_sort_key(b)
            .cmp(&severity_sort_key(a))
            .then_with(|| {
                b.unresolved_blocking_count
                    .cmp(&a.unresolved_blocking_count)
            })
            .then_with(|| unresolved_total(b).cmp(&unresolved_total(a)))
            .then_with(|| a.term_id.cmp(&b.term_id)),
        I18nGlossaryTermSortOrder::IdAsc => a.term_id.cmp(&b.term_id),
        I18nGlossaryTermSortOrder::SourceTextAscThenIdAsc => a
            .source_text
            .cmp(&b.source_text)
            .then_with(|| a.term_id.cmp(&b.term_id)),
        I18nGlossaryTermSortOrder::UnresolvedCountDescThenIdAsc => unresolved_total(b)
            .cmp(&unresolved_total(a))
            .then_with(|| a.term_id.cmp(&b.term_id)),
        I18nGlossaryTermSortOrder::ReviewStatusAscThenIdAsc => a
            .review_status
            .cmp(&b.review_status)
            .then_with(|| a.term_id.cmp(&b.term_id)),
    });
}

fn build_term_diff(
    baseline: &I18nGlossaryTermItemView,
    target: &I18nGlossaryTermItemView,
) -> I18nGlossaryTermDiffView {
    let mut all_locales: BTreeSet<&str> = BTreeSet::new();
    all_locales.extend(baseline.target_translations.keys().map(String::as_str));
    all_locales.extend(target.target_translations.keys().map(String::as_str));

    let mut added_locales = Vec::new();
    let mut removed_locales = Vec::new();
    let mut modified_locales = Vec::new();
    for loc in all_locales {
        match (
            baseline.target_translations.get(loc),
            target.target_translations.get(loc),
        ) {
            (None, Some(_)) => added_locales.push(loc.to_string()),
            (Some(_), None) => removed_locales.push(loc.to_string()),
            (Some(b_tr), Some(t_tr)) if b_tr != t_tr => modified_locales.push(loc.to_string()),
            _ => {}
        }
    }

    let added_domain_tags: Vec<String> = target
        .domain_tags
        .difference(&baseline.domain_tags)
        .cloned()
        .collect();
    let removed_domain_tags: Vec<String> = baseline
        .domain_tags
        .difference(&target.domain_tags)
        .cloned()
        .collect();

    let base_vids: BTreeSet<&str> = baseline
        .violations
        .iter()
        .map(|v| v.violation_id.as_str())
        .collect();
    let target_vids: BTreeSet<&str> = target
        .violations
        .iter()
        .map(|v| v.violation_id.as_str())
        .collect();
    let added_violation_ids: Vec<String> = target_vids
        .difference(&base_vids)
        .map(|s| (*s).to_string())
        .collect();
    let removed_violation_ids: Vec<String> = base_vids
        .difference(&target_vids)
        .map(|s| (*s).to_string())
        .collect();

    let mut diff = I18nGlossaryTermDiffView {
        baseline_term_id: baseline.term_id.clone(),
        target_term_id: target.term_id.clone(),
        source_locale_changed: baseline.source_locale != target.source_locale,
        source_text_changed: baseline.source_text != target.source_text,
        lock_policy_changed: baseline.lock_policy != target.lock_policy,
        case_sensitive_changed: baseline.case_sensitive != target.case_sensitive,
        verdict_changed: baseline.verdict != target.verdict,
        unresolved_blocking_delta: saturating_diff_u32(
            target.unresolved_blocking_count,
            baseline.unresolved_blocking_count,
        ),
        unresolved_error_delta: saturating_diff_u32(
            target.unresolved_error_count,
            baseline.unresolved_error_count,
        ),
        unresolved_warning_delta: saturating_diff_u32(
            target.unresolved_warning_count,
            baseline.unresolved_warning_count,
        ),
        added_locales,
        removed_locales,
        modified_locales,
        added_domain_tags,
        removed_domain_tags,
        added_violation_ids,
        removed_violation_ids,
        diff_digest_blake3: String::new(),
    };
    diff.diff_digest_blake3 = compute_term_diff_digest(&diff);
    diff
}

fn saturating_diff_u32(target: u32, baseline: u32) -> i32 {
    match target.cmp(&baseline) {
        Ordering::Greater => i32::try_from(target - baseline).unwrap_or(i32::MAX),
        Ordering::Less => {
            let mag = baseline - target;
            i32::try_from(mag).map(|v| -v).unwrap_or(i32::MIN)
        }
        Ordering::Equal => 0,
    }
}

fn hash_u32(hasher: &mut Blake3Hasher, v: u32) {
    hasher.write_bytes(&v.to_le_bytes());
}

fn hash_i32(hasher: &mut Blake3Hasher, v: i32) {
    hasher.write_bytes(&v.to_le_bytes());
}

fn hash_u64(hasher: &mut Blake3Hasher, v: u64) {
    hasher.write_bytes(&v.to_le_bytes());
}

fn hash_bool(hasher: &mut Blake3Hasher, v: bool) {
    hasher.write_bytes(&[u8::from(v)]);
}

fn hash_str(hasher: &mut Blake3Hasher, s: &str) {
    hash_u64(hasher, s.len() as u64);
    hasher.write_bytes(s.as_bytes());
}

fn hash_opt_str(hasher: &mut Blake3Hasher, s: Option<&str>) {
    match s {
        Some(val) => {
            hash_bool(hasher, true);
            hash_str(hasher, val);
        }
        None => hash_bool(hasher, false),
    }
}

fn hash_str_set(hasher: &mut Blake3Hasher, set: &BTreeSet<String>) {
    hash_u64(hasher, set.len() as u64);
    for s in set {
        hash_str(hasher, s);
    }
}

fn hash_str_map(hasher: &mut Blake3Hasher, map: &BTreeMap<String, String>) {
    hash_u64(hasher, map.len() as u64);
    for (k, v) in map {
        hash_str(hasher, k);
        hash_str(hasher, v);
    }
}

fn hash_str_set_map(hasher: &mut Blake3Hasher, map: &BTreeMap<String, BTreeSet<String>>) {
    hash_u64(hasher, map.len() as u64);
    for (k, set) in map {
        hash_str(hasher, k);
        hash_str_set(hasher, set);
    }
}

fn hash_violation(hasher: &mut Blake3Hasher, v: &GlossaryViolationView) {
    hash_str(hasher, &v.violation_id);
    hash_str(hasher, v.kind.as_str());
    hash_str(hasher, v.severity.as_str());
    hash_str(hasher, &v.locale_tag);
    hash_str(hasher, &v.rule_code);
    hash_str(hasher, &v.matched_token);
    hash_str(hasher, &v.detail);
    hash_bool(hasher, v.resolved);
}

fn compute_state_digest(vm: &I18nGlossaryTermViewModel) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(I18N_GLOSSARY_TERM_STATE_DIGEST_DOMAIN);
    hash_u32(&mut hasher, I18N_GLOSSARY_TERM_VIEW_SCHEMA_VERSION);

    hash_u64(&mut hasher, vm.entries.len() as u64);
    for entry in vm.entries.values() {
        hash_str(&mut hasher, &entry.term_id);
        hash_str(&mut hasher, &entry.source_locale);
        hash_str(&mut hasher, &entry.source_text);
        hash_str_map(&mut hasher, &entry.target_translations);
        hash_str_set(&mut hasher, &entry.expected_target_locales);
        hash_str(&mut hasher, entry.lock_policy.as_str());
        hash_str_set_map(&mut hasher, &entry.forbidden_terms);
        hash_str_set(&mut hasher, &entry.required_placeholders);
        hash_bool(&mut hasher, entry.case_sensitive);
        hash_str_set(&mut hasher, &entry.ambiguous_terms);
        hash_str_set(&mut hasher, &entry.domain_tags);
        hash_str(&mut hasher, &entry.notes);
        hash_str(&mut hasher, entry.initial_review_status.as_str());
        hash_u64(&mut hasher, entry.extra_violations.len() as u64);
        for v in &entry.extra_violations {
            hash_violation(&mut hasher, v);
        }
    }

    hash_u64(&mut hasher, vm.committed_dispositions.len() as u64);
    for (k, disp) in &vm.committed_dispositions {
        hash_str(&mut hasher, k);
        hash_str(&mut hasher, disp.as_str());
    }

    hash_u64(&mut hasher, vm.violation_overrides.len() as u64);
    for ((tid, vid), resolved) in &vm.violation_overrides {
        hash_str(&mut hasher, tid);
        hash_str(&mut hasher, vid);
        hash_bool(&mut hasher, *resolved);
    }

    hash_to_hex(&hasher.finalize())
}

fn compute_item_digest(item: &I18nGlossaryTermItemView) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(I18N_GLOSSARY_TERM_ITEM_DIGEST_DOMAIN);
    hash_str(&mut hasher, &item.term_id);
    hash_str(&mut hasher, &item.source_locale);
    hash_str(&mut hasher, &item.source_text);
    hash_str_map(&mut hasher, &item.target_translations);
    hash_str_set(&mut hasher, &item.expected_target_locales);
    hash_str(&mut hasher, item.lock_policy.as_str());
    hash_str_set_map(&mut hasher, &item.forbidden_terms);
    hash_str_set(&mut hasher, &item.required_placeholders);
    hash_bool(&mut hasher, item.case_sensitive);
    hash_str_set(&mut hasher, &item.ambiguous_terms);
    hash_str_set(&mut hasher, &item.domain_tags);
    hash_str(&mut hasher, &item.notes);
    hash_str(&mut hasher, item.review_status.as_str());
    hash_u64(&mut hasher, item.violations.len() as u64);
    for v in &item.violations {
        hash_violation(&mut hasher, v);
    }
    hash_u32(&mut hasher, item.unresolved_info_count);
    hash_u32(&mut hasher, item.unresolved_warning_count);
    hash_u32(&mut hasher, item.unresolved_error_count);
    hash_u32(&mut hasher, item.unresolved_blocking_count);
    hash_u32(&mut hasher, item.resolved_violation_count);
    hash_opt_str(
        &mut hasher,
        item.highest_unresolved_severity
            .map(GlossaryViolationSeverity::as_str),
    );
    hash_str(&mut hasher, item.verdict.as_str());
    hash_bool(&mut hasher, item.approve_allowed);
    hash_u64(&mut hasher, item.approve_block_reasons.len() as u64);
    for r in &item.approve_block_reasons {
        hash_str(&mut hasher, r);
    }
    hash_to_hex(&hasher.finalize())
}

fn compute_term_diff_digest(diff: &I18nGlossaryTermDiffView) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(I18N_GLOSSARY_TERM_DIFF_DIGEST_DOMAIN);
    hash_str(&mut hasher, &diff.baseline_term_id);
    hash_str(&mut hasher, &diff.target_term_id);
    hash_bool(&mut hasher, diff.source_locale_changed);
    hash_bool(&mut hasher, diff.source_text_changed);
    hash_bool(&mut hasher, diff.lock_policy_changed);
    hash_bool(&mut hasher, diff.case_sensitive_changed);
    hash_bool(&mut hasher, diff.verdict_changed);
    hash_i32(&mut hasher, diff.unresolved_blocking_delta);
    hash_i32(&mut hasher, diff.unresolved_error_delta);
    hash_i32(&mut hasher, diff.unresolved_warning_delta);
    for list in [
        &diff.added_locales,
        &diff.removed_locales,
        &diff.modified_locales,
        &diff.added_domain_tags,
        &diff.removed_domain_tags,
        &diff.added_violation_ids,
        &diff.removed_violation_ids,
    ] {
        hash_u64(&mut hasher, list.len() as u64);
        for item in list {
            hash_str(&mut hasher, item);
        }
    }
    hash_to_hex(&hasher.finalize())
}

fn compute_table_diff_digest(diff: &I18nGlossaryTableDiffView) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(I18N_GLOSSARY_TERM_DIFF_DIGEST_DOMAIN);
    hash_str(&mut hasher, "table");
    hash_str(&mut hasher, &diff.baseline_view_digest_blake3);
    hash_str(&mut hasher, &diff.target_view_digest_blake3);
    hash_str(&mut hasher, diff.baseline_verdict.as_str());
    hash_str(&mut hasher, diff.target_verdict.as_str());
    hash_u64(&mut hasher, diff.added_term_ids.len() as u64);
    for id in &diff.added_term_ids {
        hash_str(&mut hasher, id);
    }
    hash_u64(&mut hasher, diff.removed_term_ids.len() as u64);
    for id in &diff.removed_term_ids {
        hash_str(&mut hasher, id);
    }
    hash_u64(&mut hasher, diff.modified_term_diffs.len() as u64);
    for d in &diff.modified_term_diffs {
        hash_str(&mut hasher, &d.diff_digest_blake3);
    }
    hash_u32(&mut hasher, diff.unchanged_term_count);
    hash_to_hex(&hasher.finalize())
}

fn compute_view_digest(view: &I18nGlossaryTermView) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(I18N_GLOSSARY_TERM_VIEW_DIGEST_DOMAIN);
    hash_u32(&mut hasher, view.schema_version);
    hash_u64(&mut hasher, view.view_revision);
    hash_opt_str(&mut hasher, view.filter.locale_tag.as_deref());
    hash_opt_str(&mut hasher, view.filter.domain_tag.as_deref());
    hash_opt_str(
        &mut hasher,
        view.filter
            .violation_kind
            .map(GlossaryViolationKind::as_str),
    );
    hash_opt_str(
        &mut hasher,
        view.filter
            .min_severity
            .map(GlossaryViolationSeverity::as_str),
    );
    hash_opt_str(
        &mut hasher,
        view.filter
            .review_status
            .map(GlossaryTermReviewStatus::as_str),
    );
    hash_bool(&mut hasher, view.filter.unresolved_only);
    hash_str(&mut hasher, &view.filter.keyword);
    hash_str(&mut hasher, view.sort_order.as_str());
    hash_opt_str(&mut hasher, view.selected_term_id.as_deref());
    hash_opt_str(&mut hasher, view.baseline_term_id.as_deref());
    hash_u32(&mut hasher, view.summary.total_terms);
    hash_u32(&mut hasher, view.summary.visible_terms);
    hash_str(&mut hasher, view.summary.overall_verdict.as_str());
    hash_u32(&mut hasher, view.summary.verdict_approved_count);
    hash_u32(&mut hasher, view.summary.verdict_warning_count);
    hash_u32(&mut hasher, view.summary.verdict_needs_fix_count);
    hash_u32(&mut hasher, view.summary.verdict_blocked_count);
    hash_u32(&mut hasher, view.summary.unresolved_info_count);
    hash_u32(&mut hasher, view.summary.unresolved_warning_count);
    hash_u32(&mut hasher, view.summary.unresolved_error_count);
    hash_u32(&mut hasher, view.summary.unresolved_blocking_count);
    hash_u32(&mut hasher, view.summary.pending_review_count);
    hash_u32(&mut hasher, view.summary.approved_review_count);
    hash_u32(&mut hasher, view.summary.deferred_review_count);
    hash_u32(&mut hasher, view.summary.rejected_review_count);
    hash_u64(&mut hasher, view.items.len() as u64);
    for item in &view.items {
        hash_str(&mut hasher, &item.item_digest_blake3);
    }
    hash_opt_str(
        &mut hasher,
        view.selected_detail
            .as_ref()
            .map(|d| d.item_digest_blake3.as_str()),
    );
    hash_opt_str(
        &mut hasher,
        view.term_diff
            .as_ref()
            .map(|d| d.diff_digest_blake3.as_str()),
    );
    hash_str(&mut hasher, view.review_state.phase.as_str());
    hash_opt_str(&mut hasher, view.review_state.target_term_id.as_deref());
    hash_opt_str(
        &mut hasher,
        view.review_state
            .target_disposition
            .map(GlossaryDispositionTarget::as_str),
    );
    hash_opt_str(&mut hasher, view.review_state.confirmation_token.as_deref());
    hash_opt_str(&mut hasher, view.review_state.reason.as_deref());
    hash_bool(&mut hasher, view.review_state.approve_blocked);
    hash_u64(&mut hasher, view.review_state.block_reasons.len() as u64);
    for r in &view.review_state.block_reasons {
        hash_str(&mut hasher, r);
    }
    hash_str(&mut hasher, &view.state_digest_blake3);
    hash_to_hex(&hasher.finalize())
}

/// 将视图快照格式化为紧凑只读审阅摘要文本。
#[must_use]
pub fn format_i18n_glossary_term_summary(view: &I18nGlossaryTermView) -> String {
    let mut out = String::with_capacity(512);
    format_i18n_glossary_term_summary_into(view, &mut out);
    out
}

/// 将视图快照格式化为紧凑只读审阅摘要文本并复用目标缓冲区。
pub fn format_i18n_glossary_term_summary_into(view: &I18nGlossaryTermView, out: &mut String) {
    out.clear();
    let _ = writeln!(
        out,
        "I18nGlossaryTermView v{} (rev={}, verdict={})",
        view.schema_version,
        view.view_revision,
        view.summary.overall_verdict.as_str()
    );
    let _ = writeln!(
        out,
        "Terms={}/{} Unresolved(Blocking={}, Error={}, Warning={}, Info={})",
        view.summary.visible_terms,
        view.summary.total_terms,
        view.summary.unresolved_blocking_count,
        view.summary.unresolved_error_count,
        view.summary.unresolved_warning_count,
        view.summary.unresolved_info_count
    );
    let _ = writeln!(
        out,
        "ReviewPhase={} ViewDigest={}",
        view.review_state.phase.as_str(),
        view.view_digest_blake3
    );
}

/// 将视图快照格式化为规范化 LF 结尾 JSON 字符串。
#[must_use]
pub fn format_i18n_glossary_term_view_json(view: &I18nGlossaryTermView) -> String {
    let mut out = String::with_capacity(4096);
    format_i18n_glossary_term_view_json_into(view, &mut out);
    out
}

/// 将视图快照格式化为规范化 LF 结尾 JSON 字符串并复用目标缓冲区。
pub fn format_i18n_glossary_term_view_json_into(view: &I18nGlossaryTermView, out: &mut String) {
    out.clear();
    let mut w = JsonWriter::new(out);
    w.write_view(view);
    out.push('\n');
}

/// 将视图快照格式化为规范化 LF 结尾 RON 字符串。
#[must_use]
pub fn format_i18n_glossary_term_view_ron(view: &I18nGlossaryTermView) -> String {
    let mut out = String::with_capacity(4096);
    format_i18n_glossary_term_view_ron_into(view, &mut out);
    out
}

/// 将视图快照格式化为规范化 LF 结尾 RON 字符串并复用目标缓冲区。
pub fn format_i18n_glossary_term_view_ron_into(view: &I18nGlossaryTermView, out: &mut String) {
    out.clear();
    let mut w = RonWriter::new(out);
    w.write_view(view);
    out.push('\n');
}

fn push_escaped_str(out: &mut String, s: &str) {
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

struct JsonWriter<'a> {
    out: &'a mut String,
}

impl<'a> JsonWriter<'a> {
    fn new(out: &'a mut String) -> Self {
        Self { out }
    }

    fn key(&mut self, name: &str, first: bool) {
        if !first {
            self.out.push(',');
        }
        push_escaped_str(self.out, name);
        self.out.push(':');
    }

    fn str_val(&mut self, s: &str) {
        push_escaped_str(self.out, s);
    }

    fn opt_str_val(&mut self, s: Option<&str>) {
        match s {
            Some(v) => push_escaped_str(self.out, v),
            None => self.out.push_str("null"),
        }
    }

    fn bool_val(&mut self, b: bool) {
        self.out.push_str(if b { "true" } else { "false" });
    }

    fn str_list(&mut self, list: &[String]) {
        self.out.push('[');
        for (i, s) in list.iter().enumerate() {
            if i > 0 {
                self.out.push(',');
            }
            push_escaped_str(self.out, s);
        }
        self.out.push(']');
    }

    fn str_set(&mut self, set: &BTreeSet<String>) {
        self.out.push('[');
        for (i, s) in set.iter().enumerate() {
            if i > 0 {
                self.out.push(',');
            }
            push_escaped_str(self.out, s);
        }
        self.out.push(']');
    }

    fn str_map(&mut self, map: &BTreeMap<String, String>) {
        self.out.push('{');
        for (i, (k, v)) in map.iter().enumerate() {
            if i > 0 {
                self.out.push(',');
            }
            push_escaped_str(self.out, k);
            self.out.push(':');
            push_escaped_str(self.out, v);
        }
        self.out.push('}');
    }

    fn str_set_map(&mut self, map: &BTreeMap<String, BTreeSet<String>>) {
        self.out.push('{');
        for (i, (k, set)) in map.iter().enumerate() {
            if i > 0 {
                self.out.push(',');
            }
            push_escaped_str(self.out, k);
            self.out.push(':');
            self.str_set(set);
        }
        self.out.push('}');
    }

    fn write_view(&mut self, view: &I18nGlossaryTermView) {
        self.out.push('{');
        self.key("schema_version", true);
        let _ = write!(self.out, "{}", view.schema_version);
        self.key("view_revision", false);
        let _ = write!(self.out, "{}", view.view_revision);
        self.key("filter", false);
        self.write_filter(&view.filter);
        self.key("sort_order", false);
        self.str_val(view.sort_order.as_str());
        self.key("selected_term_id", false);
        self.opt_str_val(view.selected_term_id.as_deref());
        self.key("baseline_term_id", false);
        self.opt_str_val(view.baseline_term_id.as_deref());
        self.key("summary", false);
        self.write_summary(&view.summary);
        self.key("items", false);
        self.out.push('[');
        for (i, item) in view.items.iter().enumerate() {
            if i > 0 {
                self.out.push(',');
            }
            self.write_item(item);
        }
        self.out.push(']');
        self.key("selected_detail", false);
        match &view.selected_detail {
            Some(item) => self.write_item(item),
            None => self.out.push_str("null"),
        }
        self.key("term_diff", false);
        match &view.term_diff {
            Some(diff) => self.write_diff(diff),
            None => self.out.push_str("null"),
        }
        self.key("review_state", false);
        self.write_review_state(&view.review_state);
        self.key("state_digest_blake3", false);
        self.str_val(&view.state_digest_blake3);
        self.key("view_digest_blake3", false);
        self.str_val(&view.view_digest_blake3);
        self.out.push('}');
    }

    fn write_filter(&mut self, f: &I18nGlossaryTermFilter) {
        self.out.push('{');
        self.key("locale_tag", true);
        self.opt_str_val(f.locale_tag.as_deref());
        self.key("domain_tag", false);
        self.opt_str_val(f.domain_tag.as_deref());
        self.key("violation_kind", false);
        self.opt_str_val(f.violation_kind.map(GlossaryViolationKind::as_str));
        self.key("min_severity", false);
        self.opt_str_val(f.min_severity.map(GlossaryViolationSeverity::as_str));
        self.key("review_status", false);
        self.opt_str_val(f.review_status.map(GlossaryTermReviewStatus::as_str));
        self.key("unresolved_only", false);
        self.bool_val(f.unresolved_only);
        self.key("keyword", false);
        self.str_val(&f.keyword);
        self.out.push('}');
    }

    fn write_summary(&mut self, s: &I18nGlossaryTermSummary) {
        self.out.push('{');
        self.key("total_terms", true);
        let _ = write!(self.out, "{}", s.total_terms);
        self.key("visible_terms", false);
        let _ = write!(self.out, "{}", s.visible_terms);
        self.key("overall_verdict", false);
        self.str_val(s.overall_verdict.as_str());
        self.key("verdict_approved_count", false);
        let _ = write!(self.out, "{}", s.verdict_approved_count);
        self.key("verdict_warning_count", false);
        let _ = write!(self.out, "{}", s.verdict_warning_count);
        self.key("verdict_needs_fix_count", false);
        let _ = write!(self.out, "{}", s.verdict_needs_fix_count);
        self.key("verdict_blocked_count", false);
        let _ = write!(self.out, "{}", s.verdict_blocked_count);
        self.key("unresolved_info_count", false);
        let _ = write!(self.out, "{}", s.unresolved_info_count);
        self.key("unresolved_warning_count", false);
        let _ = write!(self.out, "{}", s.unresolved_warning_count);
        self.key("unresolved_error_count", false);
        let _ = write!(self.out, "{}", s.unresolved_error_count);
        self.key("unresolved_blocking_count", false);
        let _ = write!(self.out, "{}", s.unresolved_blocking_count);
        self.key("pending_review_count", false);
        let _ = write!(self.out, "{}", s.pending_review_count);
        self.key("approved_review_count", false);
        let _ = write!(self.out, "{}", s.approved_review_count);
        self.key("deferred_review_count", false);
        let _ = write!(self.out, "{}", s.deferred_review_count);
        self.key("rejected_review_count", false);
        let _ = write!(self.out, "{}", s.rejected_review_count);
        self.out.push('}');
    }

    fn write_item(&mut self, item: &I18nGlossaryTermItemView) {
        self.out.push('{');
        self.key("term_id", true);
        self.str_val(&item.term_id);
        self.key("source_locale", false);
        self.str_val(&item.source_locale);
        self.key("source_text", false);
        self.str_val(&item.source_text);
        self.key("target_translations", false);
        self.str_map(&item.target_translations);
        self.key("expected_target_locales", false);
        self.str_set(&item.expected_target_locales);
        self.key("lock_policy", false);
        self.str_val(item.lock_policy.as_str());
        self.key("forbidden_terms", false);
        self.str_set_map(&item.forbidden_terms);
        self.key("required_placeholders", false);
        self.str_set(&item.required_placeholders);
        self.key("case_sensitive", false);
        self.bool_val(item.case_sensitive);
        self.key("ambiguous_terms", false);
        self.str_set(&item.ambiguous_terms);
        self.key("domain_tags", false);
        self.str_set(&item.domain_tags);
        self.key("notes", false);
        self.str_val(&item.notes);
        self.key("review_status", false);
        self.str_val(item.review_status.as_str());
        self.key("violations", false);
        self.out.push('[');
        for (i, v) in item.violations.iter().enumerate() {
            if i > 0 {
                self.out.push(',');
            }
            self.write_violation(v);
        }
        self.out.push(']');
        self.key("unresolved_info_count", false);
        let _ = write!(self.out, "{}", item.unresolved_info_count);
        self.key("unresolved_warning_count", false);
        let _ = write!(self.out, "{}", item.unresolved_warning_count);
        self.key("unresolved_error_count", false);
        let _ = write!(self.out, "{}", item.unresolved_error_count);
        self.key("unresolved_blocking_count", false);
        let _ = write!(self.out, "{}", item.unresolved_blocking_count);
        self.key("resolved_violation_count", false);
        let _ = write!(self.out, "{}", item.resolved_violation_count);
        self.key("highest_unresolved_severity", false);
        self.opt_str_val(
            item.highest_unresolved_severity
                .map(GlossaryViolationSeverity::as_str),
        );
        self.key("verdict", false);
        self.str_val(item.verdict.as_str());
        self.key("approve_allowed", false);
        self.bool_val(item.approve_allowed);
        self.key("approve_block_reasons", false);
        self.str_list(&item.approve_block_reasons);
        self.key("item_digest_blake3", false);
        self.str_val(&item.item_digest_blake3);
        self.out.push('}');
    }

    fn write_violation(&mut self, v: &GlossaryViolationView) {
        self.out.push('{');
        self.key("violation_id", true);
        self.str_val(&v.violation_id);
        self.key("kind", false);
        self.str_val(v.kind.as_str());
        self.key("severity", false);
        self.str_val(v.severity.as_str());
        self.key("locale_tag", false);
        self.str_val(&v.locale_tag);
        self.key("rule_code", false);
        self.str_val(&v.rule_code);
        self.key("matched_token", false);
        self.str_val(&v.matched_token);
        self.key("detail", false);
        self.str_val(&v.detail);
        self.key("resolved", false);
        self.bool_val(v.resolved);
        self.out.push('}');
    }

    fn write_diff(&mut self, d: &I18nGlossaryTermDiffView) {
        self.out.push('{');
        self.key("baseline_term_id", true);
        self.str_val(&d.baseline_term_id);
        self.key("target_term_id", false);
        self.str_val(&d.target_term_id);
        self.key("source_locale_changed", false);
        self.bool_val(d.source_locale_changed);
        self.key("source_text_changed", false);
        self.bool_val(d.source_text_changed);
        self.key("lock_policy_changed", false);
        self.bool_val(d.lock_policy_changed);
        self.key("case_sensitive_changed", false);
        self.bool_val(d.case_sensitive_changed);
        self.key("verdict_changed", false);
        self.bool_val(d.verdict_changed);
        self.key("unresolved_blocking_delta", false);
        let _ = write!(self.out, "{}", d.unresolved_blocking_delta);
        self.key("unresolved_error_delta", false);
        let _ = write!(self.out, "{}", d.unresolved_error_delta);
        self.key("unresolved_warning_delta", false);
        let _ = write!(self.out, "{}", d.unresolved_warning_delta);
        self.key("added_locales", false);
        self.str_list(&d.added_locales);
        self.key("removed_locales", false);
        self.str_list(&d.removed_locales);
        self.key("modified_locales", false);
        self.str_list(&d.modified_locales);
        self.key("added_domain_tags", false);
        self.str_list(&d.added_domain_tags);
        self.key("removed_domain_tags", false);
        self.str_list(&d.removed_domain_tags);
        self.key("added_violation_ids", false);
        self.str_list(&d.added_violation_ids);
        self.key("removed_violation_ids", false);
        self.str_list(&d.removed_violation_ids);
        self.key("diff_digest_blake3", false);
        self.str_val(&d.diff_digest_blake3);
        self.out.push('}');
    }

    fn write_review_state(&mut self, s: &GlossaryReviewStateView) {
        self.out.push('{');
        self.key("phase", true);
        self.str_val(s.phase.as_str());
        self.key("target_term_id", false);
        self.opt_str_val(s.target_term_id.as_deref());
        self.key("target_disposition", false);
        self.opt_str_val(s.target_disposition.map(GlossaryDispositionTarget::as_str));
        self.key("confirmation_token", false);
        self.opt_str_val(s.confirmation_token.as_deref());
        self.key("reason", false);
        self.opt_str_val(s.reason.as_deref());
        self.key("approve_blocked", false);
        self.bool_val(s.approve_blocked);
        self.key("block_reasons", false);
        self.str_list(&s.block_reasons);
        self.out.push('}');
    }
}

struct RonWriter<'a> {
    out: &'a mut String,
}

impl<'a> RonWriter<'a> {
    fn new(out: &'a mut String) -> Self {
        Self { out }
    }

    fn key(&mut self, name: &str, first: bool) {
        if !first {
            self.out.push(',');
        }
        self.out.push_str(name);
        self.out.push(':');
    }

    fn str_val(&mut self, s: &str) {
        push_escaped_str(self.out, s);
    }

    fn opt_str_val(&mut self, s: Option<&str>) {
        match s {
            Some(v) => {
                self.out.push_str("Some(");
                push_escaped_str(self.out, v);
                self.out.push(')');
            }
            None => self.out.push_str("None"),
        }
    }

    fn bool_val(&mut self, b: bool) {
        self.out.push_str(if b { "true" } else { "false" });
    }

    fn str_list(&mut self, list: &[String]) {
        self.out.push('[');
        for (i, s) in list.iter().enumerate() {
            if i > 0 {
                self.out.push(',');
            }
            push_escaped_str(self.out, s);
        }
        self.out.push(']');
    }

    fn str_set(&mut self, set: &BTreeSet<String>) {
        self.out.push('[');
        for (i, s) in set.iter().enumerate() {
            if i > 0 {
                self.out.push(',');
            }
            push_escaped_str(self.out, s);
        }
        self.out.push(']');
    }

    fn str_map(&mut self, map: &BTreeMap<String, String>) {
        self.out.push('{');
        for (i, (k, v)) in map.iter().enumerate() {
            if i > 0 {
                self.out.push(',');
            }
            push_escaped_str(self.out, k);
            self.out.push(':');
            push_escaped_str(self.out, v);
        }
        self.out.push('}');
    }

    fn str_set_map(&mut self, map: &BTreeMap<String, BTreeSet<String>>) {
        self.out.push('{');
        for (i, (k, set)) in map.iter().enumerate() {
            if i > 0 {
                self.out.push(',');
            }
            push_escaped_str(self.out, k);
            self.out.push(':');
            self.str_set(set);
        }
        self.out.push('}');
    }

    fn write_view(&mut self, view: &I18nGlossaryTermView) {
        self.out.push('(');
        self.key("schema_version", true);
        let _ = write!(self.out, "{}", view.schema_version);
        self.key("view_revision", false);
        let _ = write!(self.out, "{}", view.view_revision);
        self.key("filter", false);
        self.write_filter(&view.filter);
        self.key("sort_order", false);
        self.str_val(view.sort_order.as_str());
        self.key("selected_term_id", false);
        self.opt_str_val(view.selected_term_id.as_deref());
        self.key("baseline_term_id", false);
        self.opt_str_val(view.baseline_term_id.as_deref());
        self.key("summary", false);
        self.write_summary(&view.summary);
        self.key("items", false);
        self.out.push('[');
        for (i, item) in view.items.iter().enumerate() {
            if i > 0 {
                self.out.push(',');
            }
            self.write_item(item);
        }
        self.out.push(']');
        self.key("selected_detail", false);
        match &view.selected_detail {
            Some(item) => {
                self.out.push_str("Some(");
                self.write_item(item);
                self.out.push(')');
            }
            None => self.out.push_str("None"),
        }
        self.key("term_diff", false);
        match &view.term_diff {
            Some(diff) => {
                self.out.push_str("Some(");
                self.write_diff(diff);
                self.out.push(')');
            }
            None => self.out.push_str("None"),
        }
        self.key("review_state", false);
        self.write_review_state(&view.review_state);
        self.key("state_digest_blake3", false);
        self.str_val(&view.state_digest_blake3);
        self.key("view_digest_blake3", false);
        self.str_val(&view.view_digest_blake3);
        self.out.push(')');
    }

    fn write_filter(&mut self, f: &I18nGlossaryTermFilter) {
        self.out.push('(');
        self.key("locale_tag", true);
        self.opt_str_val(f.locale_tag.as_deref());
        self.key("domain_tag", false);
        self.opt_str_val(f.domain_tag.as_deref());
        self.key("violation_kind", false);
        self.opt_str_val(f.violation_kind.map(GlossaryViolationKind::as_str));
        self.key("min_severity", false);
        self.opt_str_val(f.min_severity.map(GlossaryViolationSeverity::as_str));
        self.key("review_status", false);
        self.opt_str_val(f.review_status.map(GlossaryTermReviewStatus::as_str));
        self.key("unresolved_only", false);
        self.bool_val(f.unresolved_only);
        self.key("keyword", false);
        self.str_val(&f.keyword);
        self.out.push(')');
    }

    fn write_summary(&mut self, s: &I18nGlossaryTermSummary) {
        self.out.push('(');
        self.key("total_terms", true);
        let _ = write!(self.out, "{}", s.total_terms);
        self.key("visible_terms", false);
        let _ = write!(self.out, "{}", s.visible_terms);
        self.key("overall_verdict", false);
        self.str_val(s.overall_verdict.as_str());
        self.key("verdict_approved_count", false);
        let _ = write!(self.out, "{}", s.verdict_approved_count);
        self.key("verdict_warning_count", false);
        let _ = write!(self.out, "{}", s.verdict_warning_count);
        self.key("verdict_needs_fix_count", false);
        let _ = write!(self.out, "{}", s.verdict_needs_fix_count);
        self.key("verdict_blocked_count", false);
        let _ = write!(self.out, "{}", s.verdict_blocked_count);
        self.key("unresolved_info_count", false);
        let _ = write!(self.out, "{}", s.unresolved_info_count);
        self.key("unresolved_warning_count", false);
        let _ = write!(self.out, "{}", s.unresolved_warning_count);
        self.key("unresolved_error_count", false);
        let _ = write!(self.out, "{}", s.unresolved_error_count);
        self.key("unresolved_blocking_count", false);
        let _ = write!(self.out, "{}", s.unresolved_blocking_count);
        self.key("pending_review_count", false);
        let _ = write!(self.out, "{}", s.pending_review_count);
        self.key("approved_review_count", false);
        let _ = write!(self.out, "{}", s.approved_review_count);
        self.key("deferred_review_count", false);
        let _ = write!(self.out, "{}", s.deferred_review_count);
        self.key("rejected_review_count", false);
        let _ = write!(self.out, "{}", s.rejected_review_count);
        self.out.push(')');
    }

    fn write_item(&mut self, item: &I18nGlossaryTermItemView) {
        self.out.push('(');
        self.key("term_id", true);
        self.str_val(&item.term_id);
        self.key("source_locale", false);
        self.str_val(&item.source_locale);
        self.key("source_text", false);
        self.str_val(&item.source_text);
        self.key("target_translations", false);
        self.str_map(&item.target_translations);
        self.key("expected_target_locales", false);
        self.str_set(&item.expected_target_locales);
        self.key("lock_policy", false);
        self.str_val(item.lock_policy.as_str());
        self.key("forbidden_terms", false);
        self.str_set_map(&item.forbidden_terms);
        self.key("required_placeholders", false);
        self.str_set(&item.required_placeholders);
        self.key("case_sensitive", false);
        self.bool_val(item.case_sensitive);
        self.key("ambiguous_terms", false);
        self.str_set(&item.ambiguous_terms);
        self.key("domain_tags", false);
        self.str_set(&item.domain_tags);
        self.key("notes", false);
        self.str_val(&item.notes);
        self.key("review_status", false);
        self.str_val(item.review_status.as_str());
        self.key("violations", false);
        self.out.push('[');
        for (i, v) in item.violations.iter().enumerate() {
            if i > 0 {
                self.out.push(',');
            }
            self.write_violation(v);
        }
        self.out.push(']');
        self.key("unresolved_info_count", false);
        let _ = write!(self.out, "{}", item.unresolved_info_count);
        self.key("unresolved_warning_count", false);
        let _ = write!(self.out, "{}", item.unresolved_warning_count);
        self.key("unresolved_error_count", false);
        let _ = write!(self.out, "{}", item.unresolved_error_count);
        self.key("unresolved_blocking_count", false);
        let _ = write!(self.out, "{}", item.unresolved_blocking_count);
        self.key("resolved_violation_count", false);
        let _ = write!(self.out, "{}", item.resolved_violation_count);
        self.key("highest_unresolved_severity", false);
        self.opt_str_val(
            item.highest_unresolved_severity
                .map(GlossaryViolationSeverity::as_str),
        );
        self.key("verdict", false);
        self.str_val(item.verdict.as_str());
        self.key("approve_allowed", false);
        self.bool_val(item.approve_allowed);
        self.key("approve_block_reasons", false);
        self.str_list(&item.approve_block_reasons);
        self.key("item_digest_blake3", false);
        self.str_val(&item.item_digest_blake3);
        self.out.push(')');
    }

    fn write_violation(&mut self, v: &GlossaryViolationView) {
        self.out.push('(');
        self.key("violation_id", true);
        self.str_val(&v.violation_id);
        self.key("kind", false);
        self.str_val(v.kind.as_str());
        self.key("severity", false);
        self.str_val(v.severity.as_str());
        self.key("locale_tag", false);
        self.str_val(&v.locale_tag);
        self.key("rule_code", false);
        self.str_val(&v.rule_code);
        self.key("matched_token", false);
        self.str_val(&v.matched_token);
        self.key("detail", false);
        self.str_val(&v.detail);
        self.key("resolved", false);
        self.bool_val(v.resolved);
        self.out.push(')');
    }

    fn write_diff(&mut self, d: &I18nGlossaryTermDiffView) {
        self.out.push('(');
        self.key("baseline_term_id", true);
        self.str_val(&d.baseline_term_id);
        self.key("target_term_id", false);
        self.str_val(&d.target_term_id);
        self.key("source_locale_changed", false);
        self.bool_val(d.source_locale_changed);
        self.key("source_text_changed", false);
        self.bool_val(d.source_text_changed);
        self.key("lock_policy_changed", false);
        self.bool_val(d.lock_policy_changed);
        self.key("case_sensitive_changed", false);
        self.bool_val(d.case_sensitive_changed);
        self.key("verdict_changed", false);
        self.bool_val(d.verdict_changed);
        self.key("unresolved_blocking_delta", false);
        let _ = write!(self.out, "{}", d.unresolved_blocking_delta);
        self.key("unresolved_error_delta", false);
        let _ = write!(self.out, "{}", d.unresolved_error_delta);
        self.key("unresolved_warning_delta", false);
        let _ = write!(self.out, "{}", d.unresolved_warning_delta);
        self.key("added_locales", false);
        self.str_list(&d.added_locales);
        self.key("removed_locales", false);
        self.str_list(&d.removed_locales);
        self.key("modified_locales", false);
        self.str_list(&d.modified_locales);
        self.key("added_domain_tags", false);
        self.str_list(&d.added_domain_tags);
        self.key("removed_domain_tags", false);
        self.str_list(&d.removed_domain_tags);
        self.key("added_violation_ids", false);
        self.str_list(&d.added_violation_ids);
        self.key("removed_violation_ids", false);
        self.str_list(&d.removed_violation_ids);
        self.key("diff_digest_blake3", false);
        self.str_val(&d.diff_digest_blake3);
        self.out.push(')');
    }

    fn write_review_state(&mut self, s: &GlossaryReviewStateView) {
        self.out.push('(');
        self.key("phase", true);
        self.str_val(s.phase.as_str());
        self.key("target_term_id", false);
        self.opt_str_val(s.target_term_id.as_deref());
        self.key("target_disposition", false);
        self.opt_str_val(s.target_disposition.map(GlossaryDispositionTarget::as_str));
        self.key("confirmation_token", false);
        self.opt_str_val(s.confirmation_token.as_deref());
        self.key("reason", false);
        self.opt_str_val(s.reason.as_deref());
        self.key("approve_blocked", false);
        self.bool_val(s.approve_blocked);
        self.key("block_reasons", false);
        self.str_list(&s.block_reasons);
        self.out.push(')');
    }
}

/// 严格解析 JSON 格式的多语言术语表审阅快照，拒绝未知字段、重复字段、缺失字段、不支持版本号与摘要篡改。
pub fn parse_i18n_glossary_term_view_json_strict(
    input: &str,
) -> Result<I18nGlossaryTermView, I18nGlossaryTermCodecError> {
    let mut parser = JsonParser::new(input);
    let val = parser.parse_value()?;
    parser.skip_ws();
    if !parser.is_eof() {
        return Err(I18nGlossaryTermCodecError::Syntax {
            offset: parser.pos,
            message: "JSON 末尾存在多余字符".to_string(),
        });
    }
    decode_and_verify_view(val)
}

/// 严格解析 RON 格式的多语言术语表审阅快照，拒绝未知字段、重复字段、缺失字段、不支持版本号与摘要篡改。
pub fn parse_i18n_glossary_term_view_ron_strict(
    input: &str,
) -> Result<I18nGlossaryTermView, I18nGlossaryTermCodecError> {
    let mut parser = RonParser::new(input);
    let val = parser.parse_value()?;
    parser.skip_ws();
    if !parser.is_eof() {
        return Err(I18nGlossaryTermCodecError::Syntax {
            offset: parser.pos,
            message: "RON 末尾存在多余字符".to_string(),
        });
    }
    decode_and_verify_view(val)
}

#[derive(Debug, Clone)]
enum WireValue {
    Null,
    Bool(bool),
    Int(i128),
    Str(String),
    Array(Vec<WireValue>),
    Object(BTreeMap<String, WireValue>),
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
        }
    }

    fn is_eof(&self) -> bool {
        self.pos >= self.bytes.len()
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn expect_byte(&mut self, expected: u8) -> Result<(), I18nGlossaryTermCodecError> {
        self.skip_ws();
        match self.peek() {
            Some(b) if b == expected => {
                self.pos += 1;
                Ok(())
            }
            _ => Err(I18nGlossaryTermCodecError::Syntax {
                offset: self.pos,
                message: format!("期望字符 '{}'", expected as char),
            }),
        }
    }

    fn parse_value(&mut self) -> Result<WireValue, I18nGlossaryTermCodecError> {
        self.skip_ws();
        let Some(b) = self.peek() else {
            return Err(I18nGlossaryTermCodecError::Syntax {
                offset: self.pos,
                message: "意外遇到输入结束".to_string(),
            });
        };
        match b {
            b'{' => self.parse_object(),
            b'[' => self.parse_array(),
            b'"' => self.parse_string().map(WireValue::Str),
            b't' => self.parse_literal(b"true", WireValue::Bool(true)),
            b'f' => self.parse_literal(b"false", WireValue::Bool(false)),
            b'n' => self.parse_literal(b"null", WireValue::Null),
            b'-' | b'0'..=b'9' => self.parse_int(),
            _ => Err(I18nGlossaryTermCodecError::Syntax {
                offset: self.pos,
                message: format!("非法起始字符 '{}'", b as char),
            }),
        }
    }

    fn parse_literal(
        &mut self,
        lit: &[u8],
        val: WireValue,
    ) -> Result<WireValue, I18nGlossaryTermCodecError> {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err(I18nGlossaryTermCodecError::Syntax {
                offset: self.pos,
                message: "非法字面量".to_string(),
            })
        }
    }

    fn parse_int(&mut self) -> Result<WireValue, I18nGlossaryTermCodecError> {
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
            return Err(I18nGlossaryTermCodecError::Syntax {
                offset: start,
                message: "无效整数".to_string(),
            });
        }
        let slice = std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|_| {
            I18nGlossaryTermCodecError::Syntax {
                offset: start,
                message: "非 UTF-8 数字".to_string(),
            }
        })?;
        let parsed = slice
            .parse::<i128>()
            .map_err(|_| I18nGlossaryTermCodecError::Syntax {
                offset: start,
                message: format!("整数溢出或非法：{slice}"),
            })?;
        Ok(WireValue::Int(parsed))
    }

    fn parse_string(&mut self) -> Result<String, I18nGlossaryTermCodecError> {
        self.expect_byte(b'"')?;
        let mut out = String::new();
        while let Some(b) = self.peek() {
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let Some(esc) = self.peek() else {
                        return Err(I18nGlossaryTermCodecError::Syntax {
                            offset: self.pos,
                            message: "字符串转义未闭合".to_string(),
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
                                return Err(I18nGlossaryTermCodecError::Syntax {
                                    offset: self.pos,
                                    message: "Unicode 转义不足 4 位".to_string(),
                                });
                            }
                            let hex = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
                                .map_err(|_| I18nGlossaryTermCodecError::Syntax {
                                    offset: self.pos,
                                    message: "非法 Unicode 转义".to_string(),
                                })?;
                            let code = u32::from_str_radix(hex, 16).map_err(|_| {
                                I18nGlossaryTermCodecError::Syntax {
                                    offset: self.pos,
                                    message: "非法十六进制转义".to_string(),
                                }
                            })?;
                            let ch = char::from_u32(code).ok_or_else(|| {
                                I18nGlossaryTermCodecError::Syntax {
                                    offset: self.pos,
                                    message: "无效 Unicode 码点".to_string(),
                                }
                            })?;
                            self.pos += 4;
                            out.push(ch);
                        }
                        _ => {
                            return Err(I18nGlossaryTermCodecError::Syntax {
                                offset: self.pos,
                                message: format!("不支持的转义字符 '{}'", esc as char),
                            });
                        }
                    }
                }
                _ => {
                    let start = self.pos - 1;
                    let remaining = std::str::from_utf8(&self.bytes[start..]).map_err(|_| {
                        I18nGlossaryTermCodecError::Syntax {
                            offset: start,
                            message: "非法 UTF-8 字符".to_string(),
                        }
                    })?;
                    let ch = remaining.chars().next().ok_or_else(|| {
                        I18nGlossaryTermCodecError::Syntax {
                            offset: start,
                            message: "空字符读取失败".to_string(),
                        }
                    })?;
                    self.pos = start + ch.len_utf8();
                    out.push(ch);
                }
            }
        }
        Err(I18nGlossaryTermCodecError::Syntax {
            offset: self.pos,
            message: "字符串未闭合".to_string(),
        })
    }

    fn parse_array(&mut self) -> Result<WireValue, I18nGlossaryTermCodecError> {
        self.expect_byte(b'[')?;
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(WireValue::Array(items));
        }
        loop {
            items.push(self.parse_value()?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(WireValue::Array(items));
                }
                _ => {
                    return Err(I18nGlossaryTermCodecError::Syntax {
                        offset: self.pos,
                        message: "数组缺少 ',' 或 ']'".to_string(),
                    });
                }
            }
        }
    }

    fn parse_object(&mut self) -> Result<WireValue, I18nGlossaryTermCodecError> {
        self.expect_byte(b'{')?;
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(WireValue::Object(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.expect_byte(b':')?;
            let val = self.parse_value()?;
            if map.insert(key.clone(), val).is_some() {
                return Err(I18nGlossaryTermCodecError::DuplicateField { field: key });
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(WireValue::Object(map));
                }
                _ => {
                    return Err(I18nGlossaryTermCodecError::Syntax {
                        offset: self.pos,
                        message: "对象缺少 ',' 或 '}'".to_string(),
                    });
                }
            }
        }
    }
}

struct RonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> RonParser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
        }
    }

    fn is_eof(&self) -> bool {
        self.pos >= self.bytes.len()
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn expect_byte(&mut self, expected: u8) -> Result<(), I18nGlossaryTermCodecError> {
        self.skip_ws();
        match self.peek() {
            Some(b) if b == expected => {
                self.pos += 1;
                Ok(())
            }
            _ => Err(I18nGlossaryTermCodecError::Syntax {
                offset: self.pos,
                message: format!("RON 期望字符 '{}'", expected as char),
            }),
        }
    }

    fn parse_ident(&mut self) -> Result<String, I18nGlossaryTermCodecError> {
        self.skip_ws();
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_alphanumeric() || b == b'_' {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(I18nGlossaryTermCodecError::Syntax {
                offset: start,
                message: "期望 RON 标识符".to_string(),
            });
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|_| {
            I18nGlossaryTermCodecError::Syntax {
                offset: start,
                message: "非 UTF-8 标识符".to_string(),
            }
        })?;
        Ok(s.to_string())
    }

    fn parse_string(&mut self) -> Result<String, I18nGlossaryTermCodecError> {
        let mut jp = JsonParser {
            bytes: self.bytes,
            pos: self.pos,
        };
        let s = jp.parse_string()?;
        self.pos = jp.pos;
        Ok(s)
    }

    fn parse_value(&mut self) -> Result<WireValue, I18nGlossaryTermCodecError> {
        self.skip_ws();
        let Some(b) = self.peek() else {
            return Err(I18nGlossaryTermCodecError::Syntax {
                offset: self.pos,
                message: "RON 意外结束".to_string(),
            });
        };
        match b {
            b'(' => self.parse_struct(),
            b'{' => self.parse_map(),
            b'[' => self.parse_array(),
            b'"' => self.parse_string().map(WireValue::Str),
            b'-' | b'0'..=b'9' => {
                let mut jp = JsonParser {
                    bytes: self.bytes,
                    pos: self.pos,
                };
                let v = jp.parse_int()?;
                self.pos = jp.pos;
                Ok(v)
            }
            _ => {
                let ident = self.parse_ident()?;
                match ident.as_str() {
                    "true" => Ok(WireValue::Bool(true)),
                    "false" => Ok(WireValue::Bool(false)),
                    "None" => Ok(WireValue::Null),
                    "Some" => {
                        self.expect_byte(b'(')?;
                        let inner = self.parse_value()?;
                        self.expect_byte(b')')?;
                        Ok(inner)
                    }
                    _ => Err(I18nGlossaryTermCodecError::Syntax {
                        offset: self.pos,
                        message: format!("未知 RON 标识符：{ident}"),
                    }),
                }
            }
        }
    }

    fn parse_array(&mut self) -> Result<WireValue, I18nGlossaryTermCodecError> {
        self.expect_byte(b'[')?;
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(WireValue::Array(items));
        }
        loop {
            items.push(self.parse_value()?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                    self.skip_ws();
                    if self.peek() == Some(b']') {
                        self.pos += 1;
                        return Ok(WireValue::Array(items));
                    }
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(WireValue::Array(items));
                }
                _ => {
                    return Err(I18nGlossaryTermCodecError::Syntax {
                        offset: self.pos,
                        message: "RON 数组缺少 ',' 或 ']'".to_string(),
                    });
                }
            }
        }
    }

    fn parse_map(&mut self) -> Result<WireValue, I18nGlossaryTermCodecError> {
        self.expect_byte(b'{')?;
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(WireValue::Object(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.expect_byte(b':')?;
            let val = self.parse_value()?;
            if map.insert(key.clone(), val).is_some() {
                return Err(I18nGlossaryTermCodecError::DuplicateField { field: key });
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                    self.skip_ws();
                    if self.peek() == Some(b'}') {
                        self.pos += 1;
                        return Ok(WireValue::Object(map));
                    }
                }
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(WireValue::Object(map));
                }
                _ => {
                    return Err(I18nGlossaryTermCodecError::Syntax {
                        offset: self.pos,
                        message: "RON 映射缺少 ',' 或 '}'".to_string(),
                    });
                }
            }
        }
    }

    fn parse_struct(&mut self) -> Result<WireValue, I18nGlossaryTermCodecError> {
        self.expect_byte(b'(')?;
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b')') {
            self.pos += 1;
            return Ok(WireValue::Object(map));
        }
        loop {
            let key = self.parse_ident()?;
            self.expect_byte(b':')?;
            let val = self.parse_value()?;
            if map.insert(key.clone(), val).is_some() {
                return Err(I18nGlossaryTermCodecError::DuplicateField { field: key });
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                    self.skip_ws();
                    if self.peek() == Some(b')') {
                        self.pos += 1;
                        return Ok(WireValue::Object(map));
                    }
                }
                Some(b')') => {
                    self.pos += 1;
                    return Ok(WireValue::Object(map));
                }
                _ => {
                    return Err(I18nGlossaryTermCodecError::Syntax {
                        offset: self.pos,
                        message: "RON 结构体缺少 ',' 或 ')'".to_string(),
                    });
                }
            }
        }
    }
}

fn expect_obj(
    val: WireValue,
    field: &str,
) -> Result<BTreeMap<String, WireValue>, I18nGlossaryTermCodecError> {
    match val {
        WireValue::Object(map) => Ok(map),
        _ => Err(I18nGlossaryTermCodecError::InvalidValue {
            field: field.to_string(),
            message: "期望对象/结构体".to_string(),
        }),
    }
}

fn ensure_no_unknown_fields(
    map: &BTreeMap<String, WireValue>,
) -> Result<(), I18nGlossaryTermCodecError> {
    if let Some(key) = map.keys().next() {
        return Err(I18nGlossaryTermCodecError::UnknownField { field: key.clone() });
    }
    Ok(())
}

fn take_field(
    map: &mut BTreeMap<String, WireValue>,
    field: &str,
) -> Result<WireValue, I18nGlossaryTermCodecError> {
    map.remove(field)
        .ok_or_else(|| I18nGlossaryTermCodecError::MissingField {
            field: field.to_string(),
        })
}

fn take_str(
    map: &mut BTreeMap<String, WireValue>,
    field: &str,
) -> Result<String, I18nGlossaryTermCodecError> {
    match take_field(map, field)? {
        WireValue::Str(s) => Ok(s),
        _ => Err(I18nGlossaryTermCodecError::InvalidValue {
            field: field.to_string(),
            message: "期望字符串".to_string(),
        }),
    }
}

fn take_opt_str(
    map: &mut BTreeMap<String, WireValue>,
    field: &str,
) -> Result<Option<String>, I18nGlossaryTermCodecError> {
    match take_field(map, field)? {
        WireValue::Null => Ok(None),
        WireValue::Str(s) => Ok(Some(s)),
        _ => Err(I18nGlossaryTermCodecError::InvalidValue {
            field: field.to_string(),
            message: "期望字符串或 null/None".to_string(),
        }),
    }
}

fn take_bool(
    map: &mut BTreeMap<String, WireValue>,
    field: &str,
) -> Result<bool, I18nGlossaryTermCodecError> {
    match take_field(map, field)? {
        WireValue::Bool(b) => Ok(b),
        _ => Err(I18nGlossaryTermCodecError::InvalidValue {
            field: field.to_string(),
            message: "期望布尔值".to_string(),
        }),
    }
}

fn take_u32(
    map: &mut BTreeMap<String, WireValue>,
    field: &str,
) -> Result<u32, I18nGlossaryTermCodecError> {
    match take_field(map, field)? {
        WireValue::Int(v) => {
            u32::try_from(v).map_err(|_| I18nGlossaryTermCodecError::InvalidValue {
                field: field.to_string(),
                message: format!("超出 u32 范围：{v}"),
            })
        }
        _ => Err(I18nGlossaryTermCodecError::InvalidValue {
            field: field.to_string(),
            message: "期望 u32 整数".to_string(),
        }),
    }
}

fn take_i32(
    map: &mut BTreeMap<String, WireValue>,
    field: &str,
) -> Result<i32, I18nGlossaryTermCodecError> {
    match take_field(map, field)? {
        WireValue::Int(v) => {
            i32::try_from(v).map_err(|_| I18nGlossaryTermCodecError::InvalidValue {
                field: field.to_string(),
                message: format!("超出 i32 范围：{v}"),
            })
        }
        _ => Err(I18nGlossaryTermCodecError::InvalidValue {
            field: field.to_string(),
            message: "期望 i32 整数".to_string(),
        }),
    }
}

fn take_u64(
    map: &mut BTreeMap<String, WireValue>,
    field: &str,
) -> Result<u64, I18nGlossaryTermCodecError> {
    match take_field(map, field)? {
        WireValue::Int(v) => {
            u64::try_from(v).map_err(|_| I18nGlossaryTermCodecError::InvalidValue {
                field: field.to_string(),
                message: format!("超出 u64 范围：{v}"),
            })
        }
        _ => Err(I18nGlossaryTermCodecError::InvalidValue {
            field: field.to_string(),
            message: "期望 u64 整数".to_string(),
        }),
    }
}

fn take_str_list(
    map: &mut BTreeMap<String, WireValue>,
    field: &str,
) -> Result<Vec<String>, I18nGlossaryTermCodecError> {
    let WireValue::Array(arr) = take_field(map, field)? else {
        return Err(I18nGlossaryTermCodecError::InvalidValue {
            field: field.to_string(),
            message: "期望字符串数组".to_string(),
        });
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let WireValue::Str(s) = item else {
            return Err(I18nGlossaryTermCodecError::InvalidValue {
                field: field.to_string(),
                message: "数组元素必须为字符串".to_string(),
            });
        };
        out.push(s);
    }
    Ok(out)
}

fn take_str_set(
    map: &mut BTreeMap<String, WireValue>,
    field: &str,
) -> Result<BTreeSet<String>, I18nGlossaryTermCodecError> {
    Ok(take_str_list(map, field)?.into_iter().collect())
}

fn take_str_map(
    map: &mut BTreeMap<String, WireValue>,
    field: &str,
) -> Result<BTreeMap<String, String>, I18nGlossaryTermCodecError> {
    let obj = expect_obj(take_field(map, field)?, field)?;
    let mut out = BTreeMap::new();
    for (k, v) in obj {
        let WireValue::Str(s) = v else {
            return Err(I18nGlossaryTermCodecError::InvalidValue {
                field: format!("{field}.{k}"),
                message: "期望字符串值".to_string(),
            });
        };
        out.insert(k, s);
    }
    Ok(out)
}

fn take_str_set_map(
    map: &mut BTreeMap<String, WireValue>,
    field: &str,
) -> Result<BTreeMap<String, BTreeSet<String>>, I18nGlossaryTermCodecError> {
    let obj = expect_obj(take_field(map, field)?, field)?;
    let mut out = BTreeMap::new();
    for (k, v) in obj {
        let WireValue::Array(arr) = v else {
            return Err(I18nGlossaryTermCodecError::InvalidValue {
                field: format!("{field}.{k}"),
                message: "期望字符串数组".to_string(),
            });
        };
        let mut set = BTreeSet::new();
        for elem in arr {
            let WireValue::Str(s) = elem else {
                return Err(I18nGlossaryTermCodecError::InvalidValue {
                    field: format!("{field}.{k}"),
                    message: "数组元素必须为字符串".to_string(),
                });
            };
            set.insert(s);
        }
        out.insert(k, set);
    }
    Ok(out)
}

fn validate_blake3_hex(value: &str, field: &str) -> Result<(), I18nGlossaryTermCodecError> {
    if hex_to_hash(value).is_none() || value.chars().any(|c| c.is_ascii_uppercase()) {
        return Err(I18nGlossaryTermCodecError::InvalidValue {
            field: field.to_string(),
            message: format!("无效的 64 位小写 BLAKE3 十六进制摘要：{value}"),
        });
    }
    Ok(())
}

fn decode_and_verify_view(
    val: WireValue,
) -> Result<I18nGlossaryTermView, I18nGlossaryTermCodecError> {
    let mut obj = expect_obj(val, "root")?;
    let schema_version = take_u32(&mut obj, "schema_version")?;
    if schema_version != I18N_GLOSSARY_TERM_VIEW_SCHEMA_VERSION {
        return Err(I18nGlossaryTermCodecError::UnsupportedSchemaVersion {
            found: schema_version,
            expected: I18N_GLOSSARY_TERM_VIEW_SCHEMA_VERSION,
        });
    }
    let view_revision = take_u64(&mut obj, "view_revision")?;
    let filter = decode_filter(take_field(&mut obj, "filter")?)?;
    let sort_raw = take_str(&mut obj, "sort_order")?;
    let sort_order = I18nGlossaryTermSortOrder::from_str_strict(&sort_raw).ok_or_else(|| {
        I18nGlossaryTermCodecError::InvalidValue {
            field: "sort_order".to_string(),
            message: format!("未知排序策略：{sort_raw}"),
        }
    })?;
    let selected_term_id = take_opt_str(&mut obj, "selected_term_id")?;
    let baseline_term_id = take_opt_str(&mut obj, "baseline_term_id")?;
    let summary = decode_summary(take_field(&mut obj, "summary")?)?;

    let WireValue::Array(raw_items) = take_field(&mut obj, "items")? else {
        return Err(I18nGlossaryTermCodecError::InvalidValue {
            field: "items".to_string(),
            message: "期望术语条目数组".to_string(),
        });
    };
    let mut items = Vec::with_capacity(raw_items.len());
    for raw in raw_items {
        items.push(decode_and_verify_item(raw)?);
    }

    let selected_detail = match take_field(&mut obj, "selected_detail")? {
        WireValue::Null => None,
        other => Some(decode_and_verify_item(other)?),
    };
    let term_diff = match take_field(&mut obj, "term_diff")? {
        WireValue::Null => None,
        other => Some(decode_and_verify_diff(other)?),
    };
    let review_state = decode_review_state(take_field(&mut obj, "review_state")?)?;
    let state_digest_blake3 = take_str(&mut obj, "state_digest_blake3")?;
    validate_blake3_hex(&state_digest_blake3, "state_digest_blake3")?;
    let view_digest_blake3 = take_str(&mut obj, "view_digest_blake3")?;
    validate_blake3_hex(&view_digest_blake3, "view_digest_blake3")?;
    ensure_no_unknown_fields(&obj)?;

    let view = I18nGlossaryTermView {
        schema_version,
        view_revision,
        filter,
        sort_order,
        selected_term_id,
        baseline_term_id,
        summary,
        items,
        selected_detail,
        term_diff,
        review_state,
        state_digest_blake3,
        view_digest_blake3: view_digest_blake3.clone(),
    };

    let expected_digest = compute_view_digest(&view);
    if expected_digest != view_digest_blake3 {
        return Err(I18nGlossaryTermCodecError::DigestMismatch {
            field: "view_digest_blake3".to_string(),
            expected: expected_digest,
            found: view_digest_blake3,
        });
    }
    Ok(view)
}

fn decode_filter(val: WireValue) -> Result<I18nGlossaryTermFilter, I18nGlossaryTermCodecError> {
    let mut obj = expect_obj(val, "filter")?;
    let locale_tag = take_opt_str(&mut obj, "locale_tag")?;
    let domain_tag = take_opt_str(&mut obj, "domain_tag")?;
    let violation_kind = match take_opt_str(&mut obj, "violation_kind")? {
        Some(raw) => Some(GlossaryViolationKind::from_str_strict(&raw).ok_or_else(|| {
            I18nGlossaryTermCodecError::InvalidValue {
                field: "filter.violation_kind".to_string(),
                message: format!("未知违规类型：{raw}"),
            }
        })?),
        None => None,
    };
    let min_severity =
        match take_opt_str(&mut obj, "min_severity")? {
            Some(raw) => Some(GlossaryViolationSeverity::from_str_strict(&raw).ok_or_else(
                || I18nGlossaryTermCodecError::InvalidValue {
                    field: "filter.min_severity".to_string(),
                    message: format!("未知严重级别：{raw}"),
                },
            )?),
            None => None,
        };
    let review_status =
        match take_opt_str(&mut obj, "review_status")? {
            Some(raw) => Some(GlossaryTermReviewStatus::from_str_strict(&raw).ok_or_else(
                || I18nGlossaryTermCodecError::InvalidValue {
                    field: "filter.review_status".to_string(),
                    message: format!("未知审阅状态：{raw}"),
                },
            )?),
            None => None,
        };
    let unresolved_only = take_bool(&mut obj, "unresolved_only")?;
    let keyword = take_str(&mut obj, "keyword")?;
    ensure_no_unknown_fields(&obj)?;
    Ok(I18nGlossaryTermFilter {
        locale_tag,
        domain_tag,
        violation_kind,
        min_severity,
        review_status,
        unresolved_only,
        keyword,
    })
}

fn decode_summary(val: WireValue) -> Result<I18nGlossaryTermSummary, I18nGlossaryTermCodecError> {
    let mut obj = expect_obj(val, "summary")?;
    let verdict_raw = take_str(&mut obj, "overall_verdict")?;
    let overall_verdict =
        GlossaryReviewVerdict::from_str_strict(&verdict_raw).ok_or_else(|| {
            I18nGlossaryTermCodecError::InvalidValue {
                field: "summary.overall_verdict".to_string(),
                message: format!("未知审阅裁决：{verdict_raw}"),
            }
        })?;
    let out = I18nGlossaryTermSummary {
        total_terms: take_u32(&mut obj, "total_terms")?,
        visible_terms: take_u32(&mut obj, "visible_terms")?,
        overall_verdict,
        verdict_approved_count: take_u32(&mut obj, "verdict_approved_count")?,
        verdict_warning_count: take_u32(&mut obj, "verdict_warning_count")?,
        verdict_needs_fix_count: take_u32(&mut obj, "verdict_needs_fix_count")?,
        verdict_blocked_count: take_u32(&mut obj, "verdict_blocked_count")?,
        unresolved_info_count: take_u32(&mut obj, "unresolved_info_count")?,
        unresolved_warning_count: take_u32(&mut obj, "unresolved_warning_count")?,
        unresolved_error_count: take_u32(&mut obj, "unresolved_error_count")?,
        unresolved_blocking_count: take_u32(&mut obj, "unresolved_blocking_count")?,
        pending_review_count: take_u32(&mut obj, "pending_review_count")?,
        approved_review_count: take_u32(&mut obj, "approved_review_count")?,
        deferred_review_count: take_u32(&mut obj, "deferred_review_count")?,
        rejected_review_count: take_u32(&mut obj, "rejected_review_count")?,
    };
    ensure_no_unknown_fields(&obj)?;
    Ok(out)
}

fn decode_and_verify_item(
    val: WireValue,
) -> Result<I18nGlossaryTermItemView, I18nGlossaryTermCodecError> {
    let mut obj = expect_obj(val, "item")?;
    let term_id = take_str(&mut obj, "term_id")?;
    let source_locale = take_str(&mut obj, "source_locale")?;
    let source_text = take_str(&mut obj, "source_text")?;
    let target_translations = take_str_map(&mut obj, "target_translations")?;
    let expected_target_locales = take_str_set(&mut obj, "expected_target_locales")?;
    let lock_raw = take_str(&mut obj, "lock_policy")?;
    let lock_policy = GlossaryTermLockPolicy::from_str_strict(&lock_raw).ok_or_else(|| {
        I18nGlossaryTermCodecError::InvalidValue {
            field: "item.lock_policy".to_string(),
            message: format!("未知锁定策略：{lock_raw}"),
        }
    })?;
    let forbidden_terms = take_str_set_map(&mut obj, "forbidden_terms")?;
    let required_placeholders = take_str_set(&mut obj, "required_placeholders")?;
    let case_sensitive = take_bool(&mut obj, "case_sensitive")?;
    let ambiguous_terms = take_str_set(&mut obj, "ambiguous_terms")?;
    let domain_tags = take_str_set(&mut obj, "domain_tags")?;
    let notes = take_str(&mut obj, "notes")?;
    let status_raw = take_str(&mut obj, "review_status")?;
    let review_status =
        GlossaryTermReviewStatus::from_str_strict(&status_raw).ok_or_else(|| {
            I18nGlossaryTermCodecError::InvalidValue {
                field: "item.review_status".to_string(),
                message: format!("未知审阅状态：{status_raw}"),
            }
        })?;

    let WireValue::Array(raw_violations) = take_field(&mut obj, "violations")? else {
        return Err(I18nGlossaryTermCodecError::InvalidValue {
            field: "item.violations".to_string(),
            message: "期望违规数组".to_string(),
        });
    };
    let mut violations = Vec::with_capacity(raw_violations.len());
    for raw in raw_violations {
        violations.push(decode_violation(raw)?);
    }

    let unresolved_info_count = take_u32(&mut obj, "unresolved_info_count")?;
    let unresolved_warning_count = take_u32(&mut obj, "unresolved_warning_count")?;
    let unresolved_error_count = take_u32(&mut obj, "unresolved_error_count")?;
    let unresolved_blocking_count = take_u32(&mut obj, "unresolved_blocking_count")?;
    let resolved_violation_count = take_u32(&mut obj, "resolved_violation_count")?;
    let highest_unresolved_severity =
        match take_opt_str(&mut obj, "highest_unresolved_severity")? {
            Some(raw) => Some(GlossaryViolationSeverity::from_str_strict(&raw).ok_or_else(
                || I18nGlossaryTermCodecError::InvalidValue {
                    field: "item.highest_unresolved_severity".to_string(),
                    message: format!("未知严重级别：{raw}"),
                },
            )?),
            None => None,
        };
    let verdict_raw = take_str(&mut obj, "verdict")?;
    let verdict = GlossaryReviewVerdict::from_str_strict(&verdict_raw).ok_or_else(|| {
        I18nGlossaryTermCodecError::InvalidValue {
            field: "item.verdict".to_string(),
            message: format!("未知审阅裁决：{verdict_raw}"),
        }
    })?;
    let approve_allowed = take_bool(&mut obj, "approve_allowed")?;
    let approve_block_reasons = take_str_list(&mut obj, "approve_block_reasons")?;
    let item_digest_blake3 = take_str(&mut obj, "item_digest_blake3")?;
    validate_blake3_hex(&item_digest_blake3, "item_digest_blake3")?;
    ensure_no_unknown_fields(&obj)?;

    let item = I18nGlossaryTermItemView {
        term_id,
        source_locale,
        source_text,
        target_translations,
        expected_target_locales,
        lock_policy,
        forbidden_terms,
        required_placeholders,
        case_sensitive,
        ambiguous_terms,
        domain_tags,
        notes,
        review_status,
        violations,
        unresolved_info_count,
        unresolved_warning_count,
        unresolved_error_count,
        unresolved_blocking_count,
        resolved_violation_count,
        highest_unresolved_severity,
        verdict,
        approve_allowed,
        approve_block_reasons,
        item_digest_blake3: item_digest_blake3.clone(),
    };

    let expected_digest = compute_item_digest(&item);
    if expected_digest != item_digest_blake3 {
        return Err(I18nGlossaryTermCodecError::DigestMismatch {
            field: "item_digest_blake3".to_string(),
            expected: expected_digest,
            found: item_digest_blake3,
        });
    }
    Ok(item)
}

fn decode_violation(val: WireValue) -> Result<GlossaryViolationView, I18nGlossaryTermCodecError> {
    let mut obj = expect_obj(val, "violation")?;
    let violation_id = take_str(&mut obj, "violation_id")?;
    let kind_raw = take_str(&mut obj, "kind")?;
    let kind = GlossaryViolationKind::from_str_strict(&kind_raw).ok_or_else(|| {
        I18nGlossaryTermCodecError::InvalidValue {
            field: "violation.kind".to_string(),
            message: format!("未知违规类型：{kind_raw}"),
        }
    })?;
    let sev_raw = take_str(&mut obj, "severity")?;
    let severity = GlossaryViolationSeverity::from_str_strict(&sev_raw).ok_or_else(|| {
        I18nGlossaryTermCodecError::InvalidValue {
            field: "violation.severity".to_string(),
            message: format!("未知严重级别：{sev_raw}"),
        }
    })?;
    let locale_tag = take_str(&mut obj, "locale_tag")?;
    let rule_code = take_str(&mut obj, "rule_code")?;
    let matched_token = take_str(&mut obj, "matched_token")?;
    let detail = take_str(&mut obj, "detail")?;
    let resolved = take_bool(&mut obj, "resolved")?;
    ensure_no_unknown_fields(&obj)?;
    Ok(GlossaryViolationView {
        violation_id,
        kind,
        severity,
        locale_tag,
        rule_code,
        matched_token,
        detail,
        resolved,
    })
}

fn decode_and_verify_diff(
    val: WireValue,
) -> Result<I18nGlossaryTermDiffView, I18nGlossaryTermCodecError> {
    let mut obj = expect_obj(val, "term_diff")?;
    let diff_digest_blake3 = take_str(&mut obj, "diff_digest_blake3")?;
    validate_blake3_hex(&diff_digest_blake3, "diff_digest_blake3")?;
    let diff = I18nGlossaryTermDiffView {
        baseline_term_id: take_str(&mut obj, "baseline_term_id")?,
        target_term_id: take_str(&mut obj, "target_term_id")?,
        source_locale_changed: take_bool(&mut obj, "source_locale_changed")?,
        source_text_changed: take_bool(&mut obj, "source_text_changed")?,
        lock_policy_changed: take_bool(&mut obj, "lock_policy_changed")?,
        case_sensitive_changed: take_bool(&mut obj, "case_sensitive_changed")?,
        verdict_changed: take_bool(&mut obj, "verdict_changed")?,
        unresolved_blocking_delta: take_i32(&mut obj, "unresolved_blocking_delta")?,
        unresolved_error_delta: take_i32(&mut obj, "unresolved_error_delta")?,
        unresolved_warning_delta: take_i32(&mut obj, "unresolved_warning_delta")?,
        added_locales: take_str_list(&mut obj, "added_locales")?,
        removed_locales: take_str_list(&mut obj, "removed_locales")?,
        modified_locales: take_str_list(&mut obj, "modified_locales")?,
        added_domain_tags: take_str_list(&mut obj, "added_domain_tags")?,
        removed_domain_tags: take_str_list(&mut obj, "removed_domain_tags")?,
        added_violation_ids: take_str_list(&mut obj, "added_violation_ids")?,
        removed_violation_ids: take_str_list(&mut obj, "removed_violation_ids")?,
        diff_digest_blake3: diff_digest_blake3.clone(),
    };
    ensure_no_unknown_fields(&obj)?;

    let expected_digest = compute_term_diff_digest(&diff);
    if expected_digest != diff_digest_blake3 {
        return Err(I18nGlossaryTermCodecError::DigestMismatch {
            field: "diff_digest_blake3".to_string(),
            expected: expected_digest,
            found: diff_digest_blake3,
        });
    }
    Ok(diff)
}

fn decode_review_state(
    val: WireValue,
) -> Result<GlossaryReviewStateView, I18nGlossaryTermCodecError> {
    let mut obj = expect_obj(val, "review_state")?;
    let phase_raw = take_str(&mut obj, "phase")?;
    let phase = GlossaryReviewPhase::from_str_strict(&phase_raw).ok_or_else(|| {
        I18nGlossaryTermCodecError::InvalidValue {
            field: "review_state.phase".to_string(),
            message: format!("未知审阅阶段：{phase_raw}"),
        }
    })?;
    let target_term_id = take_opt_str(&mut obj, "target_term_id")?;
    let target_disposition =
        match take_opt_str(&mut obj, "target_disposition")? {
            Some(raw) => Some(GlossaryDispositionTarget::from_str_strict(&raw).ok_or_else(
                || I18nGlossaryTermCodecError::InvalidValue {
                    field: "review_state.target_disposition".to_string(),
                    message: format!("未知处置目标：{raw}"),
                },
            )?),
            None => None,
        };
    let confirmation_token = take_opt_str(&mut obj, "confirmation_token")?;
    let reason = take_opt_str(&mut obj, "reason")?;
    let approve_blocked = take_bool(&mut obj, "approve_blocked")?;
    let block_reasons = take_str_list(&mut obj, "block_reasons")?;
    ensure_no_unknown_fields(&obj)?;
    Ok(GlossaryReviewStateView {
        phase,
        target_term_id,
        target_disposition,
        confirmation_token,
        reason,
        approve_blocked,
        block_reasons,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_clean_term() -> GlossaryTermEntryInput {
        GlossaryTermEntryInput {
            term_id: "combat.stamina".to_string(),
            source_locale: "en_us".to_string(),
            source_text: "Stamina {value}".to_string(),
            target_translations: BTreeMap::from([(
                "zh_hans_cn".to_string(),
                "耐力 {value}".to_string(),
            )]),
            expected_target_locales: BTreeSet::from(["zh-Hans-CN".to_string()]),
            lock_policy: GlossaryTermLockPolicy::StrictLocked,
            forbidden_terms: BTreeMap::new(),
            required_placeholders: BTreeSet::new(),
            case_sensitive: false,
            ambiguous_terms: BTreeSet::new(),
            domain_tags: BTreeSet::from(["combat".to_string()]),
            notes: "base combat resource".to_string(),
            initial_review_status: GlossaryTermReviewStatus::Pending,
            extra_violations: Vec::new(),
        }
    }

    #[test]
    fn extract_placeholders_and_clean_roundtrip_work() {
        let ph = extract_glossary_placeholders("Deal {dmg} to {target_1} ({dmg})");
        assert_eq!(
            ph,
            BTreeSet::from(["{dmg}".to_string(), "{target_1}".to_string()])
        );

        let vm = I18nGlossaryTermViewModel::new(vec![sample_clean_term()]);
        let snap = vm.snapshot();
        assert_eq!(
            snap.summary.overall_verdict,
            GlossaryReviewVerdict::Approved
        );
        assert_eq!(snap.items[0].source_locale, "en-US");
        assert!(snap.items[0].approve_allowed);

        let json = format_i18n_glossary_term_view_json(&snap);
        let ron = format_i18n_glossary_term_view_ron(&snap);
        assert!(json.ends_with('\n'));
        assert!(ron.ends_with('\n'));
        assert_eq!(
            parse_i18n_glossary_term_view_json_strict(&json).expect("json roundtrip"),
            snap
        );
        assert_eq!(
            parse_i18n_glossary_term_view_ron_strict(&ron).expect("ron roundtrip"),
            snap
        );
    }
}
