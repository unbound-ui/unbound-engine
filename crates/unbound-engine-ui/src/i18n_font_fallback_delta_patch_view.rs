//! 无头 i18n 字体回退链增量补丁审查视图模型（Spec #297）。
//!
//! 与 `unbound-engine-persist` 中的 `i18n_font_fallback_delta_patch_store`（PR #571）
//! 保持数据契约与语义严格对齐，提供：
//! - 只读快照投影（输入乱序无关，确定性 `BTreeMap`/`BTreeSet` 排序与双层 BLAKE3 摘要校验）
//! - 多维筛选、ASCII 大小写无关检索、6 种确定性排序与安全分页
//! - 结构化正向 Diff 与逆向回滚预览
//! - 字体回退链脚本覆盖率与低覆盖率/阻断告警聚合（纯整数基点 `bps`，零浮点）
//! - 单条与批量两阶段 BLAKE3 确认令牌审查状态机 + 乐观并发 `view_revision` + 批注 CRUD
//! - 确定性 LF 文本摘要 / 严格 JSON / 严格 RON 导出（含 `*_into` 零重分配缓冲复用）与严格反序列化校验

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};

use unbound_engine_core::{Blake3Hasher, hash_to_hex};

/// 视图快照协议版本号。
pub const I18N_FONT_FALLBACK_DELTA_PATCH_VIEW_SCHEMA_VERSION: u32 = 1;
/// 基点满值（`10_000 = 100.00%`）。
pub const I18N_FONT_FALLBACK_DELTA_PATCH_BPS_SCALE: u16 = 10_000;
/// 默认低覆盖率告警阈值（`9_500 = 95.00%`）。
pub const I18N_FONT_FALLBACK_DELTA_PATCH_DEFAULT_WARN_COVERAGE_BPS: u16 = 9_500;
/// 单条回退链最大长度（与 Persist `MAX_CHAIN_LEN` 对齐）。
pub const I18N_FONT_FALLBACK_DELTA_PATCH_MAX_CHAIN_LEN: usize = 32;
/// OpenType 字重最小值。
pub const I18N_FONT_FALLBACK_DELTA_PATCH_MIN_WEIGHT_CLASS: u16 = 1;
/// OpenType 字重最大值。
pub const I18N_FONT_FALLBACK_DELTA_PATCH_MAX_WEIGHT_CLASS: u16 = 1000;
/// 字体缩放微调最小值（`5_000 = 50.00%`）。
pub const I18N_FONT_FALLBACK_DELTA_PATCH_MIN_SIZE_ADJUST_BPS: u16 = 5_000;
/// 字体缩放微调最大值（`20_000 = 200.00%`）。
pub const I18N_FONT_FALLBACK_DELTA_PATCH_MAX_SIZE_ADJUST_BPS: u16 = 20_000;
/// 默认分页大小。
pub const I18N_FONT_FALLBACK_DELTA_PATCH_DEFAULT_PAGE_SIZE: usize = 20;
/// 最大分页大小。
pub const I18N_FONT_FALLBACK_DELTA_PATCH_MAX_PAGE_SIZE: usize = 200;
/// 单视图允许保存的最大批注数量。
pub const I18N_FONT_FALLBACK_DELTA_PATCH_MAX_ANNOTATIONS: usize = 128;

/// 视图模型内部状态摘要域分离标签。
pub const I18N_FONT_FALLBACK_DELTA_PATCH_STATE_DIGEST_DOMAIN: &[u8] =
    b"unbound.ui.i18n_font_fallback_delta_patch.state.v1";
/// 视图快照整体防篡改摘要域分离标签。
pub const I18N_FONT_FALLBACK_DELTA_PATCH_VIEW_DIGEST_DOMAIN: &[u8] =
    b"unbound.ui.i18n_font_fallback_delta_patch.view.v1";
/// 单条增量项摘要域分离标签。
pub const I18N_FONT_FALLBACK_DELTA_PATCH_ITEM_DIGEST_DOMAIN: &[u8] =
    b"unbound.ui.i18n_font_fallback_delta_patch.item.v1";
/// 补丁批次摘要域分离标签。
pub const I18N_FONT_FALLBACK_DELTA_PATCH_BATCH_DIGEST_DOMAIN: &[u8] =
    b"unbound.ui.i18n_font_fallback_delta_patch.batch.v1";
/// 差异行与回滚预览摘要域分离标签。
pub const I18N_FONT_FALLBACK_DELTA_PATCH_DIFF_DIGEST_DOMAIN: &[u8] =
    b"unbound.ui.i18n_font_fallback_delta_patch.diff.v1";
/// 单条两阶段确认令牌域分离标签。
pub const I18N_FONT_FALLBACK_DELTA_PATCH_TOKEN_DOMAIN: &[u8] =
    b"unbound.ui.i18n_font_fallback_delta_patch.confirm_token.v1";
/// 批量两阶段确认令牌域分离标签。
pub const I18N_FONT_FALLBACK_DELTA_PATCH_BATCH_TOKEN_DOMAIN: &[u8] =
    b"unbound.ui.i18n_font_fallback_delta_patch.batch_confirm_token.v1";

const DIGEST_HEX_LEN: usize = 64;

/// 字体回退链增量补丁涉及的文字脚本枚举（与 Persist 14 种脚本一一对应）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum I18nFontFallbackDeltaScript {
    /// 拉丁文。
    Latin,
    /// 简体汉字。
    HanSimplified,
    /// 繁体汉字。
    HanTraditional,
    /// 日文（假名与汉字）。
    Japanese,
    /// 韩文（谚文）。
    Korean,
    /// 阿拉伯文。
    Arabic,
    /// 希伯来文。
    Hebrew,
    /// 西里尔文。
    Cyrillic,
    /// 希腊文。
    Greek,
    /// 天城文。
    Devanagari,
    /// 泰文。
    Thai,
    /// 表情符号。
    Emoji,
    /// 通用符号与标点。
    Symbols,
    /// 公共/未特定脚本。
    Common,
}

impl I18nFontFallbackDeltaScript {
    /// 全部 14 种标准脚本（按稳定枚举顺序）。
    pub const ALL: [Self; 14] = [
        Self::Latin,
        Self::HanSimplified,
        Self::HanTraditional,
        Self::Japanese,
        Self::Korean,
        Self::Arabic,
        Self::Hebrew,
        Self::Cyrillic,
        Self::Greek,
        Self::Devanagari,
        Self::Thai,
        Self::Emoji,
        Self::Symbols,
        Self::Common,
    ];

    /// 返回脚本的规范字符串标识。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Latin => "latin",
            Self::HanSimplified => "han_simplified",
            Self::HanTraditional => "han_traditional",
            Self::Japanese => "japanese",
            Self::Korean => "korean",
            Self::Arabic => "arabic",
            Self::Hebrew => "hebrew",
            Self::Cyrillic => "cyrillic",
            Self::Greek => "greek",
            Self::Devanagari => "devanagari",
            Self::Thai => "thai",
            Self::Emoji => "emoji",
            Self::Symbols => "symbols",
            Self::Common => "common",
        }
    }

    /// 严格解析规范字符串标识。
    #[must_use]
    pub fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "latin" => Some(Self::Latin),
            "han_simplified" => Some(Self::HanSimplified),
            "han_traditional" => Some(Self::HanTraditional),
            "japanese" => Some(Self::Japanese),
            "korean" => Some(Self::Korean),
            "arabic" => Some(Self::Arabic),
            "hebrew" => Some(Self::Hebrew),
            "cyrillic" => Some(Self::Cyrillic),
            "greek" => Some(Self::Greek),
            "devanagari" => Some(Self::Devanagari),
            "thai" => Some(Self::Thai),
            "emoji" => Some(Self::Emoji),
            "symbols" => Some(Self::Symbols),
            "common" => Some(Self::Common),
            _ => None,
        }
    }
}

/// 字体在回退链中的职责角色（与 Persist 4 种角色对齐）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum I18nFontFallbackDeltaRole {
    /// 主字体。
    Primary,
    /// 脚本级回退字体。
    ScriptFallback,
    /// 符号/表情回退字体。
    SymbolFallback,
    /// 最终兜底字体。
    LastResort,
}

impl I18nFontFallbackDeltaRole {
    /// 返回角色的规范字符串标识。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Primary => "primary",
            Self::ScriptFallback => "script_fallback",
            Self::SymbolFallback => "symbol_fallback",
            Self::LastResort => "last_resort",
        }
    }

    /// 严格解析角色字符串。
    #[must_use]
    pub fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "primary" => Some(Self::Primary),
            "script_fallback" => Some(Self::ScriptFallback),
            "symbol_fallback" => Some(Self::SymbolFallback),
            "last_resort" => Some(Self::LastResort),
            _ => None,
        }
    }
}

/// 增量补丁操作类型（与 Persist `I18nFontFallbackDeltaOpKind` 对齐）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum I18nFontFallbackDeltaOpKind {
    /// 新增项。
    Add,
    /// 修改项。
    Modify,
    /// 移除项。
    Remove,
}

impl I18nFontFallbackDeltaOpKind {
    /// 返回操作类型规范字符串。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Add => "add",
            Self::Modify => "modify",
            Self::Remove => "remove",
        }
    }

    /// 严格解析操作类型字符串。
    #[must_use]
    pub fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "add" => Some(Self::Add),
            "modify" => Some(Self::Modify),
            "remove" => Some(Self::Remove),
            _ => None,
        }
    }

    /// 返回逆向回滚操作类型。
    #[must_use]
    pub const fn inverse(self) -> Self {
        match self {
            Self::Add => Self::Remove,
            Self::Modify => Self::Modify,
            Self::Remove => Self::Add,
        }
    }
}

/// 增量补丁目标分类（对应 Persist 4 张增量表）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum I18nFontFallbackDeltaTargetKind {
    /// 字体条目增量（`font_deltas`）。
    FontEntry,
    /// 语言区域字体链增量（`locale_chain_deltas`）。
    LocaleChain,
    /// 文字脚本字体链增量（`script_chain_deltas`）。
    ScriptChain,
    /// 语言区域回退链增量（`locale_fallback_chain_deltas`）。
    LocaleFallbackChain,
}

impl I18nFontFallbackDeltaTargetKind {
    /// 返回目标分类规范字符串。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FontEntry => "font_entry",
            Self::LocaleChain => "locale_chain",
            Self::ScriptChain => "script_chain",
            Self::LocaleFallbackChain => "locale_fallback_chain",
        }
    }

    /// 严格解析目标分类字符串。
    #[must_use]
    pub fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "font_entry" => Some(Self::FontEntry),
            "locale_chain" => Some(Self::LocaleChain),
            "script_chain" => Some(Self::ScriptChain),
            "locale_fallback_chain" => Some(Self::LocaleFallbackChain),
            _ => None,
        }
    }
}

/// 风险严重等级（`Info < Warning < Blocking`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum I18nFontFallbackDeltaRiskSeverity {
    /// 提示信息。
    Info,
    /// 告警（需人工复核）。
    Warning,
    /// 阻断（禁止直接合入/应用）。
    Blocking,
}

impl I18nFontFallbackDeltaRiskSeverity {
    /// 返回严重等级规范字符串。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Blocking => "blocking",
        }
    }

    /// 严格解析严重等级字符串。
    #[must_use]
    pub fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "info" => Some(Self::Info),
            "warning" => Some(Self::Warning),
            "blocking" => Some(Self::Blocking),
            _ => None,
        }
    }
}

/// 风险诊断类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum I18nFontFallbackDeltaRiskKind {
    /// BLAKE3 摘要格式非法（非 64 位小写十六进制）。
    InvalidDigestFormat,
    /// 双层 BLAKE3 摘要（内容摘要或状态链摘要）校验不匹配。
    DualDigestMismatch,
    /// 补丁基线摘要与当前活跃基线摘要漂移。
    BaseBaselineDrift,
    /// 需审批补丁缺少审批令牌。
    MissingApprovalToken,
    /// 字体字重越界（允许 `1..=1000`）。
    InvalidFontWeightClass,
    /// 字体缩放微调越界（允许 `5_000..=20_000` bps）。
    InvalidSizeAdjustBps,
    /// 字体最小覆盖率越界（允许 `0..=10_000` bps）。
    InvalidCoverageBps,
    /// 字体未声明任何支持脚本。
    EmptyScriptCoverage,
    /// 回退链为空或超出最大长度 `32`。
    EmptyOrOversizedChain,
    /// 回退链包含重复元素。
    DuplicateChainElement,
    /// 语言区域回退链存在自环引用。
    LocaleFallbackSelfCycle,
    /// 增量操作类型与变更前后载荷不一致。
    OpPayloadMismatch,
    /// 字体覆盖率低于告警阈值。
    LowCoverageThreshold,
    /// 修改后字体覆盖率发生回退。
    CoverageRegression,
    /// 移除或降级了 `LastResort` 兜底字体。
    LastResortRoleRemoved,
    /// 变更触及受保护目标（如默认回退字体或核心区域）。
    ProtectedTargetMutation,
    /// 回退链长度缩短。
    ChainShortened,
    /// 回滚补丁提示。
    RollbackPatchNotice,
}

impl I18nFontFallbackDeltaRiskKind {
    /// 返回风险类型的规范字符串标识。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidDigestFormat => "invalid_digest_format",
            Self::DualDigestMismatch => "dual_digest_mismatch",
            Self::BaseBaselineDrift => "base_baseline_drift",
            Self::MissingApprovalToken => "missing_approval_token",
            Self::InvalidFontWeightClass => "invalid_font_weight_class",
            Self::InvalidSizeAdjustBps => "invalid_size_adjust_bps",
            Self::InvalidCoverageBps => "invalid_coverage_bps",
            Self::EmptyScriptCoverage => "empty_script_coverage",
            Self::EmptyOrOversizedChain => "empty_or_oversized_chain",
            Self::DuplicateChainElement => "duplicate_chain_element",
            Self::LocaleFallbackSelfCycle => "locale_fallback_self_cycle",
            Self::OpPayloadMismatch => "op_payload_mismatch",
            Self::LowCoverageThreshold => "low_coverage_threshold",
            Self::CoverageRegression => "coverage_regression",
            Self::LastResortRoleRemoved => "last_resort_role_removed",
            Self::ProtectedTargetMutation => "protected_target_mutation",
            Self::ChainShortened => "chain_shortened",
            Self::RollbackPatchNotice => "rollback_patch_notice",
        }
    }

    /// 严格解析风险类型字符串。
    #[must_use]
    pub fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "invalid_digest_format" => Some(Self::InvalidDigestFormat),
            "dual_digest_mismatch" => Some(Self::DualDigestMismatch),
            "base_baseline_drift" => Some(Self::BaseBaselineDrift),
            "missing_approval_token" => Some(Self::MissingApprovalToken),
            "invalid_font_weight_class" => Some(Self::InvalidFontWeightClass),
            "invalid_size_adjust_bps" => Some(Self::InvalidSizeAdjustBps),
            "invalid_coverage_bps" => Some(Self::InvalidCoverageBps),
            "empty_script_coverage" => Some(Self::EmptyScriptCoverage),
            "empty_or_oversized_chain" => Some(Self::EmptyOrOversizedChain),
            "duplicate_chain_element" => Some(Self::DuplicateChainElement),
            "locale_fallback_self_cycle" => Some(Self::LocaleFallbackSelfCycle),
            "op_payload_mismatch" => Some(Self::OpPayloadMismatch),
            "low_coverage_threshold" => Some(Self::LowCoverageThreshold),
            "coverage_regression" => Some(Self::CoverageRegression),
            "last_resort_role_removed" => Some(Self::LastResortRoleRemoved),
            "protected_target_mutation" => Some(Self::ProtectedTargetMutation),
            "chain_shortened" => Some(Self::ChainShortened),
            "rollback_patch_notice" => Some(Self::RollbackPatchNotice),
            _ => None,
        }
    }
}

/// 审查裁决状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum I18nFontFallbackDeltaReviewVerdict {
    /// 无告警与阻断，可直接批准。
    Ready,
    /// 存在告警项，需人工复核。
    NeedsReview,
    /// 存在阻断项，禁止批准。
    Blocked,
}

impl I18nFontFallbackDeltaReviewVerdict {
    /// 返回裁决状态规范字符串。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ready => "ready",
            Self::NeedsReview => "needs_review",
            Self::Blocked => "blocked",
        }
    }

    /// 严格解析裁决状态字符串。
    #[must_use]
    pub fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "ready" => Some(Self::Ready),
            "needs_review" => Some(Self::NeedsReview),
            "blocked" => Some(Self::Blocked),
            _ => None,
        }
    }
}

/// 审查处置目标。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum I18nFontFallbackDeltaDisposition {
    /// 批准应用。
    Approve,
    /// 拒绝应用。
    Reject,
    /// 延后处理。
    Defer,
    /// 发起回滚请求。
    RequestRollback,
}

impl I18nFontFallbackDeltaDisposition {
    /// 返回处置目标规范字符串。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Approve => "approve",
            Self::Reject => "reject",
            Self::Defer => "defer",
            Self::RequestRollback => "request_rollback",
        }
    }

    /// 严格解析处置目标字符串。
    #[must_use]
    pub fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "approve" => Some(Self::Approve),
            "reject" => Some(Self::Reject),
            "defer" => Some(Self::Defer),
            "request_rollback" => Some(Self::RequestRollback),
            _ => None,
        }
    }
}

/// 列表确定性排序方式。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum I18nFontFallbackDeltaSortOrder {
    /// 按最高严重等级降序，其次按条目 ID 升序。
    #[default]
    SeverityDescEntryAsc,
    /// 按条目 ID 升序。
    EntryIdAsc,
    /// 按补丁序号降序，其次按条目 ID 升序。
    PatchSeqDescEntryAsc,
    /// 按目标分类升序，其次按条目 ID 升序。
    TargetKindAscEntryAsc,
    /// 按字体覆盖率升序（最薄弱优先），其次按条目 ID 升序。
    CoverageAscEntryAsc,
    /// 按操作类型升序，其次按条目 ID 升序。
    OpKindAscEntryAsc,
}

/// 字体条目规格输入（镜像 Persist `I18nFontFallbackDeltaFontEntry`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nFontFallbackDeltaFontSpec {
    /// 字体家族名称。
    pub family_name: String,
    /// 虚拟资产路径。
    pub asset_virtual_path: String,
    /// 字体职责角色。
    pub role: I18nFontFallbackDeltaRole,
    /// OpenType 字重（`1..=1000`）。
    pub weight_class: u16,
    /// 是否斜体。
    pub italic: bool,
    /// 字体尺寸缩放微调基点（`5_000..=20_000`，`10_000 = 100%`）。
    pub size_adjust_bps: u16,
    /// 支持的文字脚本列表。
    pub scripts: Vec<I18nFontFallbackDeltaScript>,
    /// 绑定的语言区域标签列表。
    pub locales: Vec<String>,
    /// 最小字形覆盖率基点（`0..=10_000`）。
    pub min_coverage_bps: u16,
    /// 字体文件 BLAKE3 摘要（64 位小写十六进制）。
    pub font_blake3_hex: String,
}

/// 补丁批次级输入（镜像 Persist `I18nFontFallbackDeltaPatchRecord` 头部契约）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nFontFallbackDeltaBatchInput {
    /// 补丁唯一 ID。
    pub patch_id: String,
    /// 补丁单调递增序号。
    pub seq: u64,
    /// 逻辑时间戳 tick。
    pub logical_tick: u64,
    /// 作者标识。
    pub author: String,
    /// 基线 ID。
    pub base_baseline_id: String,
    /// 基线序号。
    pub base_baseline_sequence: u64,
    /// 补丁声明的基线 BLAKE3 摘要。
    pub base_baseline_blake3_hex: String,
    /// 当前运行态活跃基线 BLAKE3 摘要（若提供且与基线声明不等则触发漂移阻断）。
    pub current_baseline_blake3_hex: Option<String>,
    /// 目标基线序号。
    pub target_baseline_sequence: u64,
    /// 目标默认语言区域（可选覆盖）。
    pub target_default_locale: Option<String>,
    /// 目标默认兜底字体 ID（可选覆盖）。
    pub target_default_fallback_font_id: Option<String>,
    /// 目标全局回退链（可选覆盖）。
    pub target_global_fallbacks: Option<Vec<String>>,
    /// 若为回滚补丁，指明被回滚的序号。
    pub rollback_of_seq: Option<u64>,
    /// 若为回滚补丁，指明被回滚的补丁 ID。
    pub rollback_of_patch_id: Option<String>,
    /// 父状态链 BLAKE3 摘要。
    pub parent_state_chain_blake3_hex: String,
    /// 内容 BLAKE3 摘要。
    pub content_blake3_hex: String,
    /// 预期内容 BLAKE3 摘要（若提供且不一致则触发双层摘要不匹配阻断）。
    pub expected_content_blake3_hex: Option<String>,
    /// 状态链 BLAKE3 摘要。
    pub state_chain_blake3_hex: String,
    /// 预期状态链 BLAKE3 摘要（若提供且不一致则触发双层摘要不匹配阻断）。
    pub expected_state_chain_blake3_hex: Option<String>,
    /// 审批令牌 ID（如有）。
    pub approval_token_id: Option<String>,
    /// 审批人标识（如有）。
    pub approval_reviewer: Option<String>,
    /// 是否强制要求审批令牌。
    pub approval_required: bool,
    /// 补丁标签。
    pub tags: Vec<String>,
    /// 补丁说明备注。
    pub notes: String,
}

/// 单条增量变更输入（覆盖 `font_deltas` / `locale_chain_deltas` / `script_chain_deltas` / `locale_fallback_chain_deltas`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nFontFallbackDeltaEntryInput {
    /// 所属补丁 ID。
    pub patch_id: String,
    /// 条目全局唯一 ID。
    pub entry_id: String,
    /// 目标分类。
    pub target_kind: I18nFontFallbackDeltaTargetKind,
    /// 增量操作类型。
    pub op: I18nFontFallbackDeltaOpKind,
    /// 目标键（`font_id` / `locale_tag` / `script`）。
    pub target_key: String,
    /// 关联脚本（`ScriptChain` 或字体主脚本）。
    pub script: Option<I18nFontFallbackDeltaScript>,
    /// 关联语言区域标签（`LocaleChain` / `LocaleFallbackChain`）。
    pub locale_tag: Option<String>,
    /// 变更前字体规格（仅 `FontEntry` 使用）。
    pub before_font: Option<I18nFontFallbackDeltaFontSpec>,
    /// 变更后字体规格（仅 `FontEntry` 使用）。
    pub after_font: Option<I18nFontFallbackDeltaFontSpec>,
    /// 变更前回退链（`LocaleChain` / `ScriptChain` / `LocaleFallbackChain` 使用）。
    pub before_chain: Vec<String>,
    /// 变更后回退链（`LocaleChain` / `ScriptChain` / `LocaleFallbackChain` 使用）。
    pub after_chain: Vec<String>,
    /// 变更原因说明。
    pub reason: String,
    /// 是否为受保护目标（如默认兜底字体或核心语言区域）。
    pub is_protected_target: bool,
}

/// 多维筛选条件。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct I18nFontFallbackDeltaFilter {
    /// 按补丁 ID 精确筛选。
    pub patch_id: Option<String>,
    /// 按目标分类筛选。
    pub target_kind: Option<I18nFontFallbackDeltaTargetKind>,
    /// 按操作类型筛选。
    pub op: Option<I18nFontFallbackDeltaOpKind>,
    /// 按脚本筛选。
    pub script: Option<I18nFontFallbackDeltaScript>,
    /// 按语言区域标签（ASCII 大小写无关子串或精确匹配）筛选。
    pub locale_tag: Option<String>,
    /// 按字体角色筛选（匹配变更前或变更后字体角色）。
    pub role: Option<I18nFontFallbackDeltaRole>,
    /// 按最低风险严重等级筛选。
    pub min_severity: Option<I18nFontFallbackDeltaRiskSeverity>,
    /// 按裁决状态筛选。
    pub verdict: Option<I18nFontFallbackDeltaReviewVerdict>,
    /// 仅显示含阻断项的条目。
    pub only_blocking: bool,
    /// 仅显示低覆盖率或覆盖率回退的条目。
    pub only_low_coverage: bool,
    /// 仅显示尚未提交审查决定的条目。
    pub only_unreviewed: bool,
    /// ASCII 大小写无关全文检索关键字。
    pub search_query: Option<String>,
}

/// 分页参数。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct I18nFontFallbackDeltaPagination {
    /// 从 0 开始的页码（越界时自动夹紧至最后一页）。
    pub page_index: usize,
    /// 每页条数（自动夹紧至 `1..=200`）。
    pub page_size: usize,
}

impl Default for I18nFontFallbackDeltaPagination {
    fn default() -> Self {
        Self {
            page_index: 0,
            page_size: I18N_FONT_FALLBACK_DELTA_PATCH_DEFAULT_PAGE_SIZE,
        }
    }
}

/// 风险诊断只读视图。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nFontFallbackDeltaRiskFlagView {
    /// 风险类型。
    pub kind: I18nFontFallbackDeltaRiskKind,
    /// 严重等级。
    pub severity: I18nFontFallbackDeltaRiskSeverity,
    /// 人类可读诊断说明。
    pub message: String,
}

/// 结构化差异行只读视图。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nFontFallbackDeltaDiffLineView {
    /// 字段名称。
    pub field: String,
    /// 变更前值。
    pub before: Option<String>,
    /// 变更后值。
    pub after: Option<String>,
}

/// 逆向回滚预览视图。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nFontFallbackDeltaRollbackPreviewView {
    /// 回滚时需执行的逆向操作。
    pub inverse_op: I18nFontFallbackDeltaOpKind,
    /// 恢复行为摘要。
    pub restore_summary: String,
    /// 逆向差异行列表。
    pub diff_lines: Vec<I18nFontFallbackDeltaDiffLineView>,
    /// 差异内容 BLAKE3 摘要。
    pub diff_digest_blake3: String,
}

/// 单条审查阶段。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum I18nFontFallbackDeltaReviewPhase {
    /// 待审查。
    Pending,
    /// 等待二次确认令牌。
    AwaitingConfirmation,
    /// 已提交终态决策。
    Committed,
}

impl I18nFontFallbackDeltaReviewPhase {
    /// 返回阶段规范字符串。
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::AwaitingConfirmation => "awaiting_confirmation",
            Self::Committed => "committed",
        }
    }

    /// 严格解析阶段字符串。
    #[must_use]
    pub fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "pending" => Some(Self::Pending),
            "awaiting_confirmation" => Some(Self::AwaitingConfirmation),
            "committed" => Some(Self::Committed),
            _ => None,
        }
    }
}

/// 单条审查状态视图。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nFontFallbackDeltaReviewStateView {
    /// 当前阶段。
    pub phase: I18nFontFallbackDeltaReviewPhase,
    /// 已提交的处置目标。
    pub committed_target: Option<I18nFontFallbackDeltaDisposition>,
    /// 待确认的处置目标。
    pub pending_target: Option<I18nFontFallbackDeltaDisposition>,
    /// 当前两阶段 BLAKE3 确认令牌。
    pub confirmation_token: Option<String>,
    /// 审查原因说明。
    pub reason: Option<String>,
}

/// 批量两阶段审查状态视图。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nFontFallbackDeltaBatchReviewStateView {
    /// 是否有进行中的批量确认会话。
    pub active: bool,
    /// 批量处置目标。
    pub target: Option<I18nFontFallbackDeltaDisposition>,
    /// 参与批量审查的有序条目 ID 列表。
    pub entry_ids: Vec<String>,
    /// 批量两阶段 BLAKE3 确认令牌。
    pub confirmation_token: Option<String>,
    /// 批量审查原因。
    pub reason: Option<String>,
}

/// 审查批注视图。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nFontFallbackDeltaAnnotationView {
    /// 批注唯一 ID。
    pub annotation_id: String,
    /// 关联条目 ID。
    pub entry_id: String,
    /// 作者标识。
    pub author: String,
    /// 批注正文。
    pub body: String,
    /// 逻辑时间戳 tick。
    pub logical_tick: u64,
}

/// 单脚本覆盖率与告警统计视图。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nFontFallbackDeltaScriptCoverageView {
    /// 脚本类型。
    pub script: I18nFontFallbackDeltaScript,
    /// 涉及该脚本的字体条目增量数。
    pub font_delta_count: usize,
    /// 涉及该脚本的脚本回退链增量数。
    pub script_chain_delta_count: usize,
    /// 该脚本下有效字体最小覆盖率基点（无字体条目时为 0）。
    pub min_coverage_bps: u16,
    /// 该脚本下有效字体平均覆盖率基点（整数截断，无字体条目时为 0）。
    pub avg_coverage_bps: u16,
    /// 低于告警阈值的字体条目数。
    pub low_coverage_count: usize,
    /// 该脚本相关阻断告警数。
    pub blocking_count: usize,
    /// 该脚本相关警告数。
    pub warning_count: usize,
}

/// 全局回退链覆盖率与告警汇总视图。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nFontFallbackDeltaCoverageSummary {
    /// 当前生效的低覆盖率告警阈值（bps）。
    pub warn_coverage_bps: u16,
    /// 参与覆盖率评估的有效字体条目数（Add/Modify 后的字体条目）。
    pub evaluated_font_count: usize,
    /// 全部有效字体中的最低覆盖率（bps，无字体时为 0）。
    pub min_coverage_bps: u16,
    /// 全部有效字体的平均覆盖率（bps，无字体时为 0）。
    pub avg_coverage_bps: u16,
    /// 低于告警阈值的字体条目数。
    pub low_coverage_font_count: usize,
    /// 相比变更前发生覆盖率回退的字体条目数。
    pub regression_font_count: usize,
    /// 已有增量覆盖的脚本集合（确定性排序）。
    pub covered_scripts: Vec<I18nFontFallbackDeltaScript>,
    /// 尚未被任何增量覆盖的脚本集合（确定性排序）。
    pub uncovered_scripts: Vec<I18nFontFallbackDeltaScript>,
    /// 14 种标准脚本的覆盖率基点（`covered * 10_000 / 14`）。
    pub script_coverage_bps: u16,
    /// 分脚本详细统计列表（仅包含有变更涉及的脚本，按枚举顺序）。
    pub per_script: Vec<I18nFontFallbackDeltaScriptCoverageView>,
}

/// 补丁批次只读视图。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nFontFallbackDeltaBatchView {
    /// 补丁 ID。
    pub patch_id: String,
    /// 补丁序号。
    pub seq: u64,
    /// 逻辑 tick。
    pub logical_tick: u64,
    /// 作者。
    pub author: String,
    /// 基线 ID。
    pub base_baseline_id: String,
    /// 基线序号。
    pub base_baseline_sequence: u64,
    /// 目标基线序号。
    pub target_baseline_sequence: u64,
    /// 是否为回滚补丁。
    pub is_rollback: bool,
    /// 是否具备审批令牌。
    pub has_approval_token: bool,
    /// 是否强制要求审批。
    pub approval_required: bool,
    /// 双层摘要是否通过校验。
    pub dual_digest_valid: bool,
    /// 基线摘要是否存在漂移。
    pub base_baseline_drifted: bool,
    /// 补丁下条目总数。
    pub entry_count: usize,
    /// 补丁下阻断条目数。
    pub blocking_entry_count: usize,
    /// 补丁下警告条目数。
    pub warning_entry_count: usize,
    /// 批次综合裁决。
    pub verdict: I18nFontFallbackDeltaReviewVerdict,
    /// 批次视图 BLAKE3 摘要。
    pub batch_digest_blake3: String,
}

/// 全局统计摘要视图。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nFontFallbackDeltaPatchSummary {
    /// 补丁批次总数。
    pub total_batches: usize,
    /// 增量条目总数。
    pub total_entries: usize,
    /// 字体条目增量数。
    pub font_entry_count: usize,
    /// 语言区域字体链增量数。
    pub locale_chain_count: usize,
    /// 脚本字体链增量数。
    pub script_chain_count: usize,
    /// 语言区域回退链增量数。
    pub locale_fallback_chain_count: usize,
    /// 新增操作数。
    pub add_count: usize,
    /// 修改操作数。
    pub modify_count: usize,
    /// 移除操作数。
    pub remove_count: usize,
    /// 可直接批准（`Ready`）条目数。
    pub ready_count: usize,
    /// 需人工复核（`NeedsReview`）条目数。
    pub needs_review_count: usize,
    /// 阻断（`Blocked`）条目数。
    pub blocked_count: usize,
    /// 阻断风险标记总数。
    pub total_blocking_flags: usize,
    /// 警告风险标记总数。
    pub total_warning_flags: usize,
    /// 提示风险标记总数。
    pub total_info_flags: usize,
    /// 已提交终态决策的条目数。
    pub committed_count: usize,
    /// 待确认令牌的条目数。
    pub awaiting_confirmation_count: usize,
    /// 尚未审查的条目数。
    pub pending_count: usize,
    /// 批注总数。
    pub annotation_count: usize,
    /// 待消费的外部意图总数。
    pub pending_intent_count: usize,
}

/// 单条增量项投影视图。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nFontFallbackDeltaItemView {
    /// 所属补丁 ID。
    pub patch_id: String,
    /// 所属补丁序号。
    pub patch_seq: u64,
    /// 条目唯一 ID。
    pub entry_id: String,
    /// 目标分类。
    pub target_kind: I18nFontFallbackDeltaTargetKind,
    /// 操作类型。
    pub op: I18nFontFallbackDeltaOpKind,
    /// 目标键。
    pub target_key: String,
    /// 关联脚本（如有）。
    pub script: Option<I18nFontFallbackDeltaScript>,
    /// 关联语言区域标签（如有）。
    pub locale_tag: Option<String>,
    /// 有效字体角色（优先取变更后，否则变更前）。
    pub effective_role: Option<I18nFontFallbackDeltaRole>,
    /// 变更前覆盖率基点（仅 `FontEntry`）。
    pub before_coverage_bps: Option<u16>,
    /// 变更后覆盖率基点（仅 `FontEntry`）。
    pub after_coverage_bps: Option<u16>,
    /// 覆盖率变化差值（`after - before`，可为负）。
    pub coverage_delta_bps: Option<i32>,
    /// 变更前链长度（链类增量）。
    pub before_chain_len: usize,
    /// 变更后链长度（链类增量）。
    pub after_chain_len: usize,
    /// 是否受保护目标。
    pub is_protected_target: bool,
    /// 变更原因。
    pub reason: String,
    /// 最高风险严重等级（无风险时为 `None`）。
    pub max_severity: Option<I18nFontFallbackDeltaRiskSeverity>,
    /// 审查裁决。
    pub verdict: I18nFontFallbackDeltaReviewVerdict,
    /// 风险诊断列表（按严重等级降序 + 类型升序确定性排序）。
    pub risk_flags: Vec<I18nFontFallbackDeltaRiskFlagView>,
    /// 正向结构化差异行。
    pub forward_diff: Vec<I18nFontFallbackDeltaDiffLineView>,
    /// 逆向回滚预览。
    pub rollback_preview: I18nFontFallbackDeltaRollbackPreviewView,
    /// 审查状态。
    pub review_state: I18nFontFallbackDeltaReviewStateView,
    /// 关联批注数量。
    pub annotation_count: usize,
    /// 单条确定性 BLAKE3 摘要。
    pub item_digest_blake3: String,
}

/// 顶层无头只读视图快照。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nFontFallbackDeltaPatchView {
    /// 协议版本号。
    pub schema_version: u32,
    /// 视图模型单调递增修订号（用于乐观并发校验）。
    pub view_revision: u64,
    /// 底层视图模型状态 BLAKE3 摘要。
    pub state_digest_blake3: String,
    /// 快照整体防篡改 BLAKE3 摘要。
    pub view_digest_blake3: String,
    /// 全局统计摘要。
    pub summary: I18nFontFallbackDeltaPatchSummary,
    /// 回退链覆盖率与告警汇总。
    pub coverage: I18nFontFallbackDeltaCoverageSummary,
    /// 补丁批次列表（按 `seq` 降序 + `patch_id` 升序）。
    pub batches: Vec<I18nFontFallbackDeltaBatchView>,
    /// 当前筛选条件命中的条目总数。
    pub total_filtered_items: usize,
    /// 当前页码（从 0 开始，已夹紧）。
    pub page_index: usize,
    /// 当前每页条数（已夹紧）。
    pub page_size: usize,
    /// 总页数（至少为 1）。
    pub total_pages: usize,
    /// 当前页条目列表。
    pub items: Vec<I18nFontFallbackDeltaItemView>,
    /// 当前批量审查状态。
    pub batch_review: I18nFontFallbackDeltaBatchReviewStateView,
    /// 全部批注列表（按 `annotation_id` 升序）。
    pub annotations: Vec<I18nFontFallbackDeltaAnnotationView>,
}

/// 审查工作流产生的外部意图事件（供调用方/Persist 消费）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum I18nFontFallbackDeltaIntent {
    /// 提交单条审查决定。
    CommitEntryDecision {
        /// 所属补丁 ID。
        patch_id: String,
        /// 条目 ID。
        entry_id: String,
        /// 处置目标。
        target: I18nFontFallbackDeltaDisposition,
        /// 审查原因。
        reason: String,
        /// 条目摘要（用于防篡改对账）。
        item_digest_blake3: String,
    },
    /// 提交批量审查决定。
    CommitBatchDecision {
        /// 有序条目 ID 列表。
        entry_ids: Vec<String>,
        /// 处置目标。
        target: I18nFontFallbackDeltaDisposition,
        /// 审查原因。
        reason: String,
        /// 批量摘要。
        batch_digest_blake3: String,
    },
    /// 新增批注。
    RecordAnnotation {
        /// 批注 ID。
        annotation_id: String,
        /// 关联条目 ID。
        entry_id: String,
        /// 作者。
        author: String,
        /// 正文。
        body: String,
        /// 逻辑 tick。
        logical_tick: u64,
    },
    /// 删除批注。
    DeleteAnnotation {
        /// 批注 ID。
        annotation_id: String,
    },
}

/// 视图模型状态变更动作。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum I18nFontFallbackDeltaAction {
    /// 发起单条两阶段审查决策。
    BeginDecision {
        /// 目标条目 ID。
        entry_id: String,
        /// 处置目标。
        target: I18nFontFallbackDeltaDisposition,
        /// 原因说明。
        reason: String,
        /// 期望的 `view_revision`。
        expected_revision: u64,
    },
    /// 提交单条确认令牌完成决策。
    ConfirmDecision {
        /// 目标条目 ID。
        entry_id: String,
        /// BLAKE3 确认令牌。
        confirmation_token: String,
        /// 期望的 `view_revision`。
        expected_revision: u64,
    },
    /// 取消进行中的单条确认。
    CancelDecision {
        /// 目标条目 ID。
        entry_id: String,
        /// 期望的 `view_revision`。
        expected_revision: u64,
    },
    /// 发起批量两阶段审查决策。
    BeginBatchDecision {
        /// 目标条目 ID 列表（自动去重并确定性排序）。
        entry_ids: Vec<String>,
        /// 处置目标。
        target: I18nFontFallbackDeltaDisposition,
        /// 原因说明。
        reason: String,
        /// 期望的 `view_revision`。
        expected_revision: u64,
    },
    /// 提交批量确认令牌完成批量决策。
    ConfirmBatchDecision {
        /// 批量 BLAKE3 确认令牌。
        confirmation_token: String,
        /// 期望的 `view_revision`。
        expected_revision: u64,
    },
    /// 取消进行中的批量确认。
    CancelBatchDecision {
        /// 期望的 `view_revision`。
        expected_revision: u64,
    },
    /// 新增条目批注。
    AddAnnotation {
        /// 批注唯一 ID。
        annotation_id: String,
        /// 关联条目 ID。
        entry_id: String,
        /// 作者。
        author: String,
        /// 批注正文。
        body: String,
        /// 逻辑 tick。
        logical_tick: u64,
        /// 期望的 `view_revision`。
        expected_revision: u64,
    },
    /// 移除已有批注。
    RemoveAnnotation {
        /// 批注唯一 ID。
        annotation_id: String,
        /// 期望的 `view_revision`。
        expected_revision: u64,
    },
}

/// 视图模型操作错误。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum I18nFontFallbackDeltaError {
    /// 乐观并发版本号不匹配。
    StaleRevision {
        /// 调用方提供的版本号。
        expected: u64,
        /// 视图模型当前版本号。
        actual: u64,
    },
    /// 目标条目不存在。
    EntryNotFound(String),
    /// 条目存在阻断项，不允许批准。
    BlockedEntryCannotApprove(String),
    /// 条目当前不处于等待确认阶段。
    NoPendingDecision(String),
    /// 确认令牌不匹配。
    InvalidConfirmationToken {
        /// 目标标识（条目 ID 或 `"batch"`）。
        target: String,
    },
    /// 批量请求条目列表为空。
    EmptyBatchSelection,
    /// 当前无活跃批量确认会话。
    NoActiveBatchDecision,
    /// 批注字段非法（空 ID/作者/正文或重复 ID）。
    InvalidAnnotation(String),
    /// 批注数量达到上限。
    AnnotationLimitExceeded {
        /// 上限值。
        limit: usize,
    },
    /// 目标批注不存在。
    AnnotationNotFound(String),
    /// 告警覆盖率阈值非法（必须 `<= 10_000`）。
    InvalidWarnCoverageBps(u16),
}

impl fmt::Display for I18nFontFallbackDeltaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::StaleRevision { expected, actual } => {
                write!(
                    f,
                    "stale view_revision: expected {expected}, actual {actual}"
                )
            }
            Self::EntryNotFound(id) => write!(f, "entry not found: {id}"),
            Self::BlockedEntryCannotApprove(id) => {
                write!(f, "blocked entry cannot be approved: {id}")
            }
            Self::NoPendingDecision(id) => write!(f, "no pending decision for entry: {id}"),
            Self::InvalidConfirmationToken { target } => {
                write!(f, "invalid confirmation token for {target}")
            }
            Self::EmptyBatchSelection => write!(f, "batch selection cannot be empty"),
            Self::NoActiveBatchDecision => write!(f, "no active batch decision session"),
            Self::InvalidAnnotation(msg) => write!(f, "invalid annotation: {msg}"),
            Self::AnnotationLimitExceeded { limit } => {
                write!(f, "annotation limit exceeded: max {limit}")
            }
            Self::AnnotationNotFound(id) => write!(f, "annotation not found: {id}"),
            Self::InvalidWarnCoverageBps(bps) => {
                write!(
                    f,
                    "invalid warn_coverage_bps {bps}: must be <= {I18N_FONT_FALLBACK_DELTA_PATCH_BPS_SCALE}"
                )
            }
        }
    }
}

impl std::error::Error for I18nFontFallbackDeltaError {}

/// 严格 JSON/RON 编解码错误。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum I18nFontFallbackDeltaCodecError {
    /// 语法解析失败。
    Syntax {
        /// 字节偏移位置。
        offset: usize,
        /// 错误说明。
        message: String,
    },
    /// 拒绝浮点数输入。
    FloatNotAllowed {
        /// 字节偏移位置。
        offset: usize,
    },
    /// 未知字段。
    UnknownField {
        /// 所在结构体上下文。
        context: String,
        /// 未知字段名。
        field: String,
    },
    /// 重复字段。
    DuplicateField {
        /// 所在结构体上下文。
        context: String,
        /// 重复字段名。
        field: String,
    },
    /// 缺失必填字段。
    MissingField {
        /// 所在结构体上下文。
        context: String,
        /// 缺失字段名。
        field: String,
    },
    /// 枚举值非法。
    InvalidEnumValue {
        /// 字段名。
        field: String,
        /// 非法值。
        value: String,
    },
    /// 协议版本号不匹配。
    SchemaVersionMismatch {
        /// 期望版本号。
        expected: u32,
        /// 实际版本号。
        actual: u32,
    },
    /// 视图快照防篡改摘要不匹配。
    ViewDigestMismatch {
        /// 期望摘要。
        expected: String,
        /// 实际摘要。
        actual: String,
    },
}

impl fmt::Display for I18nFontFallbackDeltaCodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Syntax { offset, message } => {
                write!(f, "syntax error at byte {offset}: {message}")
            }
            Self::FloatNotAllowed { offset } => {
                write!(f, "floating-point literal not allowed at byte {offset}")
            }
            Self::UnknownField { context, field } => {
                write!(f, "unknown field `{field}` in {context}")
            }
            Self::DuplicateField { context, field } => {
                write!(f, "duplicate field `{field}` in {context}")
            }
            Self::MissingField { context, field } => {
                write!(f, "missing required field `{field}` in {context}")
            }
            Self::InvalidEnumValue { field, value } => {
                write!(f, "invalid enum value `{value}` for `{field}`")
            }
            Self::SchemaVersionMismatch { expected, actual } => {
                write!(
                    f,
                    "schema_version mismatch: expected {expected}, actual {actual}"
                )
            }
            Self::ViewDigestMismatch { expected, actual } => {
                write!(
                    f,
                    "view_digest_blake3 mismatch: expected {expected}, actual {actual}"
                )
            }
        }
    }
}

impl std::error::Error for I18nFontFallbackDeltaCodecError {}

#[derive(Debug, Clone)]
struct BatchReviewSession {
    target: I18nFontFallbackDeltaDisposition,
    entry_ids: Vec<String>,
    confirmation_token: String,
    reason: String,
}

/// 无头 i18n 字体回退链增量补丁视图模型。
#[derive(Debug, Clone)]
pub struct I18nFontFallbackDeltaPatchViewModel {
    batches: BTreeMap<String, I18nFontFallbackDeltaBatchInput>,
    entries: BTreeMap<String, I18nFontFallbackDeltaEntryInput>,
    review_states: BTreeMap<String, I18nFontFallbackDeltaReviewStateView>,
    batch_session: Option<BatchReviewSession>,
    annotations: BTreeMap<String, I18nFontFallbackDeltaAnnotationView>,
    pending_intents: Vec<I18nFontFallbackDeltaIntent>,
    warn_coverage_bps: u16,
    view_revision: u64,
}

impl I18nFontFallbackDeltaPatchViewModel {
    /// 根据批次与条目输入构造确定性视图模型（输入顺序无关）。
    #[must_use]
    pub fn new(
        batches: Vec<I18nFontFallbackDeltaBatchInput>,
        entries: Vec<I18nFontFallbackDeltaEntryInput>,
    ) -> Self {
        let mut batch_map = BTreeMap::new();
        for mut batch in batches {
            batch.tags.sort();
            batch.tags.dedup();
            batch_map.insert(batch.patch_id.clone(), batch);
        }

        let mut entry_map = BTreeMap::new();
        let mut review_map = BTreeMap::new();
        for mut entry in entries {
            if let Some(ref mut font) = entry.before_font {
                canonicalize_font_spec(font);
            }
            if let Some(ref mut font) = entry.after_font {
                canonicalize_font_spec(font);
            }
            review_map.insert(
                entry.entry_id.clone(),
                I18nFontFallbackDeltaReviewStateView {
                    phase: I18nFontFallbackDeltaReviewPhase::Pending,
                    committed_target: None,
                    pending_target: None,
                    confirmation_token: None,
                    reason: None,
                },
            );
            entry_map.insert(entry.entry_id.clone(), entry);
        }

        Self {
            batches: batch_map,
            entries: entry_map,
            review_states: review_map,
            batch_session: None,
            annotations: BTreeMap::new(),
            pending_intents: Vec::new(),
            warn_coverage_bps: I18N_FONT_FALLBACK_DELTA_PATCH_DEFAULT_WARN_COVERAGE_BPS,
            view_revision: 1,
        }
    }

    /// 设置低覆盖率告警阈值（bps，`<= 10_000`）。
    pub fn set_warn_coverage_bps(
        &mut self,
        warn_coverage_bps: u16,
    ) -> Result<(), I18nFontFallbackDeltaError> {
        if warn_coverage_bps > I18N_FONT_FALLBACK_DELTA_PATCH_BPS_SCALE {
            return Err(I18nFontFallbackDeltaError::InvalidWarnCoverageBps(
                warn_coverage_bps,
            ));
        }
        if self.warn_coverage_bps != warn_coverage_bps {
            self.warn_coverage_bps = warn_coverage_bps;
            self.view_revision = self.view_revision.saturating_add(1);
        }
        Ok(())
    }

    /// 获取当前低覆盖率告警阈值（bps）。
    #[must_use]
    pub const fn warn_coverage_bps(&self) -> u16 {
        self.warn_coverage_bps
    }

    /// 返回当前视图修订号。
    #[must_use]
    pub const fn view_revision(&self) -> u64 {
        self.view_revision
    }

    /// 查看当前待消费的外部意图切片。
    #[must_use]
    pub fn pending_intents(&self) -> &[I18nFontFallbackDeltaIntent] {
        &self.pending_intents
    }

    /// 取出并清空所有待消费的外部意图。
    pub fn drain_pending_intents(&mut self) -> Vec<I18nFontFallbackDeltaIntent> {
        std::mem::take(&mut self.pending_intents)
    }

    /// 计算当前视图模型底层状态的确定性 BLAKE3 摘要。
    #[must_use]
    pub fn state_digest_blake3(&self) -> String {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(I18N_FONT_FALLBACK_DELTA_PATCH_STATE_DIGEST_DOMAIN);
        hasher.write_bytes(&I18N_FONT_FALLBACK_DELTA_PATCH_VIEW_SCHEMA_VERSION.to_le_bytes());
        hasher.write_bytes(&self.view_revision.to_le_bytes());
        hasher.write_bytes(&self.warn_coverage_bps.to_le_bytes());

        hash_usize(&mut hasher, self.batches.len());
        for batch in self.batches.values() {
            hash_str(&mut hasher, &batch.patch_id);
            hasher.write_bytes(&batch.seq.to_le_bytes());
            hasher.write_bytes(&batch.logical_tick.to_le_bytes());
            hash_str(&mut hasher, &batch.author);
            hash_str(&mut hasher, &batch.base_baseline_id);
            hasher.write_bytes(&batch.base_baseline_sequence.to_le_bytes());
            hash_str(&mut hasher, &batch.base_baseline_blake3_hex);
            hash_opt_str(&mut hasher, batch.current_baseline_blake3_hex.as_deref());
            hasher.write_bytes(&batch.target_baseline_sequence.to_le_bytes());
            hash_str(&mut hasher, &batch.parent_state_chain_blake3_hex);
            hash_str(&mut hasher, &batch.content_blake3_hex);
            hash_opt_str(&mut hasher, batch.expected_content_blake3_hex.as_deref());
            hash_str(&mut hasher, &batch.state_chain_blake3_hex);
            hash_opt_str(
                &mut hasher,
                batch.expected_state_chain_blake3_hex.as_deref(),
            );
            hash_opt_str(&mut hasher, batch.approval_token_id.as_deref());
            hasher.write_bytes(&[u8::from(batch.approval_required)]);
        }

        hash_usize(&mut hasher, self.entries.len());
        for entry in self.entries.values() {
            let item = self.project_single_item(entry);
            hash_str(&mut hasher, &item.item_digest_blake3);
            hash_str(&mut hasher, item.review_state.phase.as_str());
            hash_opt_str(
                &mut hasher,
                item.review_state
                    .committed_target
                    .map(I18nFontFallbackDeltaDisposition::as_str),
            );
            hash_opt_str(
                &mut hasher,
                item.review_state
                    .pending_target
                    .map(I18nFontFallbackDeltaDisposition::as_str),
            );
            hash_opt_str(&mut hasher, item.review_state.confirmation_token.as_deref());
            hash_opt_str(&mut hasher, item.review_state.reason.as_deref());
        }

        if let Some(ref session) = self.batch_session {
            hasher.write_bytes(&[1]);
            hash_str(&mut hasher, session.target.as_str());
            hash_str(&mut hasher, &session.confirmation_token);
            hash_str(&mut hasher, &session.reason);
            hash_usize(&mut hasher, session.entry_ids.len());
            for id in &session.entry_ids {
                hash_str(&mut hasher, id);
            }
        } else {
            hasher.write_bytes(&[0]);
        }

        hash_usize(&mut hasher, self.annotations.len());
        for ann in self.annotations.values() {
            hash_str(&mut hasher, &ann.annotation_id);
            hash_str(&mut hasher, &ann.entry_id);
            hash_str(&mut hasher, &ann.author);
            hash_str(&mut hasher, &ann.body);
            hasher.write_bytes(&ann.logical_tick.to_le_bytes());
        }

        hash_to_hex(&hasher.finalize())
    }

    /// 执行审查工作流动作。
    pub fn apply_action(
        &mut self,
        action: I18nFontFallbackDeltaAction,
    ) -> Result<(), I18nFontFallbackDeltaError> {
        match action {
            I18nFontFallbackDeltaAction::BeginDecision {
                entry_id,
                target,
                reason,
                expected_revision,
            } => {
                self.check_revision(expected_revision)?;
                let entry = self
                    .entries
                    .get(&entry_id)
                    .ok_or_else(|| I18nFontFallbackDeltaError::EntryNotFound(entry_id.clone()))?
                    .clone();
                let projected = self.project_single_item(&entry);
                if target == I18nFontFallbackDeltaDisposition::Approve
                    && projected.verdict == I18nFontFallbackDeltaReviewVerdict::Blocked
                {
                    return Err(I18nFontFallbackDeltaError::BlockedEntryCannotApprove(
                        entry_id,
                    ));
                }
                let token = compute_i18n_font_fallback_delta_confirmation_token(
                    &entry.patch_id,
                    &entry.entry_id,
                    target,
                    &projected.item_digest_blake3,
                    self.view_revision,
                );
                if let Some(state) = self.review_states.get_mut(&entry_id) {
                    state.phase = I18nFontFallbackDeltaReviewPhase::AwaitingConfirmation;
                    state.pending_target = Some(target);
                    state.confirmation_token = Some(token);
                    state.reason = Some(reason);
                }
                self.view_revision = self.view_revision.saturating_add(1);
                Ok(())
            }
            I18nFontFallbackDeltaAction::ConfirmDecision {
                entry_id,
                confirmation_token,
                expected_revision,
            } => {
                self.check_revision(expected_revision)?;
                let entry = self
                    .entries
                    .get(&entry_id)
                    .ok_or_else(|| I18nFontFallbackDeltaError::EntryNotFound(entry_id.clone()))?
                    .clone();
                let projected = self.project_single_item(&entry);
                let state = self
                    .review_states
                    .get(&entry_id)
                    .ok_or_else(|| I18nFontFallbackDeltaError::EntryNotFound(entry_id.clone()))?;
                if state.phase != I18nFontFallbackDeltaReviewPhase::AwaitingConfirmation {
                    return Err(I18nFontFallbackDeltaError::NoPendingDecision(entry_id));
                }
                let expected_token = state.confirmation_token.as_deref().unwrap_or("");
                if expected_token != confirmation_token {
                    return Err(I18nFontFallbackDeltaError::InvalidConfirmationToken {
                        target: entry_id,
                    });
                }
                let target = state.pending_target.ok_or_else(|| {
                    I18nFontFallbackDeltaError::NoPendingDecision(entry_id.clone())
                })?;
                let reason = state.reason.clone().unwrap_or_default();
                if let Some(state_mut) = self.review_states.get_mut(&entry_id) {
                    state_mut.phase = I18nFontFallbackDeltaReviewPhase::Committed;
                    state_mut.committed_target = Some(target);
                    state_mut.pending_target = None;
                    state_mut.confirmation_token = None;
                }
                self.pending_intents
                    .push(I18nFontFallbackDeltaIntent::CommitEntryDecision {
                        patch_id: entry.patch_id,
                        entry_id,
                        target,
                        reason,
                        item_digest_blake3: projected.item_digest_blake3,
                    });
                self.view_revision = self.view_revision.saturating_add(1);
                Ok(())
            }
            I18nFontFallbackDeltaAction::CancelDecision {
                entry_id,
                expected_revision,
            } => {
                self.check_revision(expected_revision)?;
                let state = self
                    .review_states
                    .get_mut(&entry_id)
                    .ok_or_else(|| I18nFontFallbackDeltaError::EntryNotFound(entry_id.clone()))?;
                if state.phase != I18nFontFallbackDeltaReviewPhase::AwaitingConfirmation {
                    return Err(I18nFontFallbackDeltaError::NoPendingDecision(entry_id));
                }
                state.phase = if state.committed_target.is_some() {
                    I18nFontFallbackDeltaReviewPhase::Committed
                } else {
                    I18nFontFallbackDeltaReviewPhase::Pending
                };
                state.pending_target = None;
                state.confirmation_token = None;
                self.view_revision = self.view_revision.saturating_add(1);
                Ok(())
            }
            I18nFontFallbackDeltaAction::BeginBatchDecision {
                entry_ids,
                target,
                reason,
                expected_revision,
            } => {
                self.check_revision(expected_revision)?;
                let unique_ids: BTreeSet<String> = entry_ids.into_iter().collect();
                if unique_ids.is_empty() {
                    return Err(I18nFontFallbackDeltaError::EmptyBatchSelection);
                }
                let mut ordered_ids = Vec::with_capacity(unique_ids.len());
                let mut item_digests = Vec::with_capacity(unique_ids.len());
                for id in unique_ids {
                    let entry = self
                        .entries
                        .get(&id)
                        .ok_or_else(|| I18nFontFallbackDeltaError::EntryNotFound(id.clone()))?;
                    let projected = self.project_single_item(entry);
                    if target == I18nFontFallbackDeltaDisposition::Approve
                        && projected.verdict == I18nFontFallbackDeltaReviewVerdict::Blocked
                    {
                        return Err(I18nFontFallbackDeltaError::BlockedEntryCannotApprove(id));
                    }
                    ordered_ids.push(id);
                    item_digests.push(projected.item_digest_blake3);
                }
                let token = compute_i18n_font_fallback_delta_batch_confirmation_token(
                    &ordered_ids,
                    target,
                    &item_digests,
                    self.view_revision,
                );
                self.batch_session = Some(BatchReviewSession {
                    target,
                    entry_ids: ordered_ids,
                    confirmation_token: token,
                    reason,
                });
                self.view_revision = self.view_revision.saturating_add(1);
                Ok(())
            }
            I18nFontFallbackDeltaAction::ConfirmBatchDecision {
                confirmation_token,
                expected_revision,
            } => {
                self.check_revision(expected_revision)?;
                let session = self
                    .batch_session
                    .as_ref()
                    .ok_or(I18nFontFallbackDeltaError::NoActiveBatchDecision)?
                    .clone();
                if session.confirmation_token != confirmation_token {
                    return Err(I18nFontFallbackDeltaError::InvalidConfirmationToken {
                        target: "batch".to_string(),
                    });
                }
                let mut hasher = Blake3Hasher::new();
                hasher.write_bytes(I18N_FONT_FALLBACK_DELTA_PATCH_BATCH_DIGEST_DOMAIN);
                hash_str(&mut hasher, session.target.as_str());
                for id in &session.entry_ids {
                    if let Some(entry) = self.entries.get(id) {
                        let projected = self.project_single_item(entry);
                        hash_str(&mut hasher, &projected.item_digest_blake3);
                    }
                    if let Some(state) = self.review_states.get_mut(id) {
                        state.phase = I18nFontFallbackDeltaReviewPhase::Committed;
                        state.committed_target = Some(session.target);
                        state.pending_target = None;
                        state.confirmation_token = None;
                        state.reason = Some(session.reason.clone());
                    }
                }
                let batch_digest_blake3 = hash_to_hex(&hasher.finalize());
                self.batch_session = None;
                self.pending_intents
                    .push(I18nFontFallbackDeltaIntent::CommitBatchDecision {
                        entry_ids: session.entry_ids,
                        target: session.target,
                        reason: session.reason,
                        batch_digest_blake3,
                    });
                self.view_revision = self.view_revision.saturating_add(1);
                Ok(())
            }
            I18nFontFallbackDeltaAction::CancelBatchDecision { expected_revision } => {
                self.check_revision(expected_revision)?;
                if self.batch_session.is_none() {
                    return Err(I18nFontFallbackDeltaError::NoActiveBatchDecision);
                }
                self.batch_session = None;
                self.view_revision = self.view_revision.saturating_add(1);
                Ok(())
            }
            I18nFontFallbackDeltaAction::AddAnnotation {
                annotation_id,
                entry_id,
                author,
                body,
                logical_tick,
                expected_revision,
            } => {
                self.check_revision(expected_revision)?;
                if annotation_id.trim().is_empty()
                    || author.trim().is_empty()
                    || body.trim().is_empty()
                {
                    return Err(I18nFontFallbackDeltaError::InvalidAnnotation(
                        "annotation_id, author and body must be non-empty".to_string(),
                    ));
                }
                if !self.entries.contains_key(&entry_id) {
                    return Err(I18nFontFallbackDeltaError::EntryNotFound(entry_id));
                }
                if self.annotations.contains_key(&annotation_id) {
                    return Err(I18nFontFallbackDeltaError::InvalidAnnotation(format!(
                        "duplicate annotation_id: {annotation_id}"
                    )));
                }
                if self.annotations.len() >= I18N_FONT_FALLBACK_DELTA_PATCH_MAX_ANNOTATIONS {
                    return Err(I18nFontFallbackDeltaError::AnnotationLimitExceeded {
                        limit: I18N_FONT_FALLBACK_DELTA_PATCH_MAX_ANNOTATIONS,
                    });
                }
                let ann = I18nFontFallbackDeltaAnnotationView {
                    annotation_id: annotation_id.clone(),
                    entry_id: entry_id.clone(),
                    author: author.clone(),
                    body: body.clone(),
                    logical_tick,
                };
                self.annotations.insert(annotation_id.clone(), ann);
                self.pending_intents
                    .push(I18nFontFallbackDeltaIntent::RecordAnnotation {
                        annotation_id,
                        entry_id,
                        author,
                        body,
                        logical_tick,
                    });
                self.view_revision = self.view_revision.saturating_add(1);
                Ok(())
            }
            I18nFontFallbackDeltaAction::RemoveAnnotation {
                annotation_id,
                expected_revision,
            } => {
                self.check_revision(expected_revision)?;
                if self.annotations.remove(&annotation_id).is_none() {
                    return Err(I18nFontFallbackDeltaError::AnnotationNotFound(
                        annotation_id,
                    ));
                }
                self.pending_intents
                    .push(I18nFontFallbackDeltaIntent::DeleteAnnotation { annotation_id });
                self.view_revision = self.view_revision.saturating_add(1);
                Ok(())
            }
        }
    }

    /// 投影只读视图快照。
    #[must_use]
    pub fn project(
        &self,
        filter: &I18nFontFallbackDeltaFilter,
        sort: I18nFontFallbackDeltaSortOrder,
        pagination: I18nFontFallbackDeltaPagination,
    ) -> I18nFontFallbackDeltaPatchView {
        let all_items: Vec<I18nFontFallbackDeltaItemView> = self
            .entries
            .values()
            .map(|entry| self.project_single_item(entry))
            .collect();

        let summary = self.build_summary(&all_items);
        let coverage = self.build_coverage_summary(&all_items);
        let batches = self.build_batch_views(&all_items);

        let mut filtered: Vec<I18nFontFallbackDeltaItemView> = all_items
            .into_iter()
            .filter(|item| self.matches_filter(item, filter))
            .collect();

        sort_items(&mut filtered, sort);

        let total_filtered_items = filtered.len();
        let page_size = pagination
            .page_size
            .clamp(1, I18N_FONT_FALLBACK_DELTA_PATCH_MAX_PAGE_SIZE);
        let total_pages = if total_filtered_items == 0 {
            1
        } else {
            total_filtered_items.div_ceil(page_size)
        };
        let page_index = pagination.page_index.min(total_pages.saturating_sub(1));
        let start = page_index.saturating_mul(page_size);
        let end = start.saturating_add(page_size).min(total_filtered_items);
        let page_items = if start < total_filtered_items {
            filtered[start..end].to_vec()
        } else {
            Vec::new()
        };

        let batch_review = match &self.batch_session {
            Some(session) => I18nFontFallbackDeltaBatchReviewStateView {
                active: true,
                target: Some(session.target),
                entry_ids: session.entry_ids.clone(),
                confirmation_token: Some(session.confirmation_token.clone()),
                reason: Some(session.reason.clone()),
            },
            None => I18nFontFallbackDeltaBatchReviewStateView {
                active: false,
                target: None,
                entry_ids: Vec::new(),
                confirmation_token: None,
                reason: None,
            },
        };

        let annotations: Vec<I18nFontFallbackDeltaAnnotationView> =
            self.annotations.values().cloned().collect();
        let state_digest_blake3 = self.state_digest_blake3();

        let mut view = I18nFontFallbackDeltaPatchView {
            schema_version: I18N_FONT_FALLBACK_DELTA_PATCH_VIEW_SCHEMA_VERSION,
            view_revision: self.view_revision,
            state_digest_blake3,
            view_digest_blake3: String::new(),
            summary,
            coverage,
            batches,
            total_filtered_items,
            page_index,
            page_size,
            total_pages,
            items: page_items,
            batch_review,
            annotations,
        };
        view.view_digest_blake3 = compute_view_digest_blake3(&view);
        view
    }

    fn check_revision(&self, expected: u64) -> Result<(), I18nFontFallbackDeltaError> {
        if expected != self.view_revision {
            return Err(I18nFontFallbackDeltaError::StaleRevision {
                expected,
                actual: self.view_revision,
            });
        }
        Ok(())
    }

    fn project_single_item(
        &self,
        entry: &I18nFontFallbackDeltaEntryInput,
    ) -> I18nFontFallbackDeltaItemView {
        let batch = self.batches.get(&entry.patch_id);
        let patch_seq = batch.map_or(0, |b| b.seq);
        let risk_flags = evaluate_entry_risks(entry, batch, self.warn_coverage_bps);
        let max_severity = risk_flags.iter().map(|f| f.severity).max();
        let verdict = match max_severity {
            Some(I18nFontFallbackDeltaRiskSeverity::Blocking) => {
                I18nFontFallbackDeltaReviewVerdict::Blocked
            }
            Some(I18nFontFallbackDeltaRiskSeverity::Warning) => {
                I18nFontFallbackDeltaReviewVerdict::NeedsReview
            }
            _ => I18nFontFallbackDeltaReviewVerdict::Ready,
        };

        let effective_role = entry
            .after_font
            .as_ref()
            .or(entry.before_font.as_ref())
            .map(|f| f.role);
        let before_coverage_bps = entry.before_font.as_ref().map(|f| f.min_coverage_bps);
        let after_coverage_bps = entry.after_font.as_ref().map(|f| f.min_coverage_bps);
        let coverage_delta_bps = match (before_coverage_bps, after_coverage_bps) {
            (Some(before), Some(after)) => Some(i32::from(after) - i32::from(before)),
            _ => None,
        };

        let forward_diff = build_forward_diff(entry);
        let rollback_preview = build_rollback_preview(entry, &forward_diff);
        let review_state = self.review_states.get(&entry.entry_id).cloned().unwrap_or(
            I18nFontFallbackDeltaReviewStateView {
                phase: I18nFontFallbackDeltaReviewPhase::Pending,
                committed_target: None,
                pending_target: None,
                confirmation_token: None,
                reason: None,
            },
        );
        let annotation_count = self
            .annotations
            .values()
            .filter(|a| a.entry_id == entry.entry_id)
            .count();

        let item_digest_blake3 = compute_item_digest(
            entry,
            patch_seq,
            verdict,
            &risk_flags,
            &forward_diff,
            &rollback_preview.diff_digest_blake3,
        );

        I18nFontFallbackDeltaItemView {
            patch_id: entry.patch_id.clone(),
            patch_seq,
            entry_id: entry.entry_id.clone(),
            target_kind: entry.target_kind,
            op: entry.op,
            target_key: entry.target_key.clone(),
            script: entry.script,
            locale_tag: entry.locale_tag.clone(),
            effective_role,
            before_coverage_bps,
            after_coverage_bps,
            coverage_delta_bps,
            before_chain_len: entry.before_chain.len(),
            after_chain_len: entry.after_chain.len(),
            is_protected_target: entry.is_protected_target,
            reason: entry.reason.clone(),
            max_severity,
            verdict,
            risk_flags,
            forward_diff,
            rollback_preview,
            review_state,
            annotation_count,
            item_digest_blake3,
        }
    }

    fn build_summary(
        &self,
        items: &[I18nFontFallbackDeltaItemView],
    ) -> I18nFontFallbackDeltaPatchSummary {
        let mut s = I18nFontFallbackDeltaPatchSummary {
            total_batches: self.batches.len(),
            total_entries: items.len(),
            font_entry_count: 0,
            locale_chain_count: 0,
            script_chain_count: 0,
            locale_fallback_chain_count: 0,
            add_count: 0,
            modify_count: 0,
            remove_count: 0,
            ready_count: 0,
            needs_review_count: 0,
            blocked_count: 0,
            total_blocking_flags: 0,
            total_warning_flags: 0,
            total_info_flags: 0,
            committed_count: 0,
            awaiting_confirmation_count: 0,
            pending_count: 0,
            annotation_count: self.annotations.len(),
            pending_intent_count: self.pending_intents.len(),
        };

        for item in items {
            match item.target_kind {
                I18nFontFallbackDeltaTargetKind::FontEntry => s.font_entry_count += 1,
                I18nFontFallbackDeltaTargetKind::LocaleChain => s.locale_chain_count += 1,
                I18nFontFallbackDeltaTargetKind::ScriptChain => s.script_chain_count += 1,
                I18nFontFallbackDeltaTargetKind::LocaleFallbackChain => {
                    s.locale_fallback_chain_count += 1;
                }
            }
            match item.op {
                I18nFontFallbackDeltaOpKind::Add => s.add_count += 1,
                I18nFontFallbackDeltaOpKind::Modify => s.modify_count += 1,
                I18nFontFallbackDeltaOpKind::Remove => s.remove_count += 1,
            }
            match item.verdict {
                I18nFontFallbackDeltaReviewVerdict::Ready => s.ready_count += 1,
                I18nFontFallbackDeltaReviewVerdict::NeedsReview => s.needs_review_count += 1,
                I18nFontFallbackDeltaReviewVerdict::Blocked => s.blocked_count += 1,
            }
            for flag in &item.risk_flags {
                match flag.severity {
                    I18nFontFallbackDeltaRiskSeverity::Blocking => s.total_blocking_flags += 1,
                    I18nFontFallbackDeltaRiskSeverity::Warning => s.total_warning_flags += 1,
                    I18nFontFallbackDeltaRiskSeverity::Info => s.total_info_flags += 1,
                }
            }
            match item.review_state.phase {
                I18nFontFallbackDeltaReviewPhase::Pending => s.pending_count += 1,
                I18nFontFallbackDeltaReviewPhase::AwaitingConfirmation => {
                    s.awaiting_confirmation_count += 1;
                }
                I18nFontFallbackDeltaReviewPhase::Committed => s.committed_count += 1,
            }
        }
        s
    }

    fn build_coverage_summary(
        &self,
        items: &[I18nFontFallbackDeltaItemView],
    ) -> I18nFontFallbackDeltaCoverageSummary {
        #[derive(Default)]
        struct ScriptAcc {
            font_delta_count: usize,
            script_chain_delta_count: usize,
            cov_sum: u64,
            cov_count: usize,
            min_cov: Option<u16>,
            low_coverage_count: usize,
            blocking_count: usize,
            warning_count: usize,
        }

        let mut per_script_acc: BTreeMap<I18nFontFallbackDeltaScript, ScriptAcc> = BTreeMap::new();
        let mut evaluated_font_count = 0usize;
        let mut total_cov_sum = 0u64;
        let mut global_min_cov: Option<u16> = None;
        let mut low_coverage_font_count = 0usize;
        let mut regression_font_count = 0usize;

        for item in items {
            let entry = self.entries.get(&item.entry_id);
            let item_blocking = item
                .risk_flags
                .iter()
                .filter(|f| f.severity == I18nFontFallbackDeltaRiskSeverity::Blocking)
                .count();
            let item_warning = item
                .risk_flags
                .iter()
                .filter(|f| f.severity == I18nFontFallbackDeltaRiskSeverity::Warning)
                .count();

            if item.target_kind == I18nFontFallbackDeltaTargetKind::FontEntry {
                if let Some(after_cov) = item.after_coverage_bps {
                    evaluated_font_count += 1;
                    total_cov_sum += u64::from(after_cov);
                    global_min_cov = Some(global_min_cov.map_or(after_cov, |m| m.min(after_cov)));
                    if after_cov < self.warn_coverage_bps {
                        low_coverage_font_count += 1;
                    }
                    if let Some(before_cov) = item.before_coverage_bps
                        && after_cov < before_cov
                    {
                        regression_font_count += 1;
                    }
                }
                let scripts: BTreeSet<I18nFontFallbackDeltaScript> = entry
                    .and_then(|e| e.after_font.as_ref().or(e.before_font.as_ref()))
                    .map(|f| f.scripts.iter().copied().collect())
                    .unwrap_or_default();
                for script in scripts {
                    let acc = per_script_acc.entry(script).or_default();
                    acc.font_delta_count += 1;
                    acc.blocking_count += item_blocking;
                    acc.warning_count += item_warning;
                    if let Some(after_cov) = item.after_coverage_bps {
                        acc.cov_sum += u64::from(after_cov);
                        acc.cov_count += 1;
                        acc.min_cov = Some(acc.min_cov.map_or(after_cov, |m| m.min(after_cov)));
                        if after_cov < self.warn_coverage_bps {
                            acc.low_coverage_count += 1;
                        }
                    }
                }
            } else if item.target_kind == I18nFontFallbackDeltaTargetKind::ScriptChain
                && let Some(script) = item.script
            {
                let acc = per_script_acc.entry(script).or_default();
                acc.script_chain_delta_count += 1;
                acc.blocking_count += item_blocking;
                acc.warning_count += item_warning;
            }
        }

        let covered_scripts: Vec<I18nFontFallbackDeltaScript> =
            per_script_acc.keys().copied().collect();
        let uncovered_scripts: Vec<I18nFontFallbackDeltaScript> = I18nFontFallbackDeltaScript::ALL
            .iter()
            .copied()
            .filter(|s| !per_script_acc.contains_key(s))
            .collect();
        let script_coverage_bps =
            ((covered_scripts.len() as u64 * u64::from(I18N_FONT_FALLBACK_DELTA_PATCH_BPS_SCALE))
                / (I18nFontFallbackDeltaScript::ALL.len() as u64)) as u16;

        let per_script = per_script_acc
            .into_iter()
            .map(|(script, acc)| I18nFontFallbackDeltaScriptCoverageView {
                script,
                font_delta_count: acc.font_delta_count,
                script_chain_delta_count: acc.script_chain_delta_count,
                min_coverage_bps: acc.min_cov.unwrap_or(0),
                avg_coverage_bps: if acc.cov_count == 0 {
                    0
                } else {
                    (acc.cov_sum / acc.cov_count as u64) as u16
                },
                low_coverage_count: acc.low_coverage_count,
                blocking_count: acc.blocking_count,
                warning_count: acc.warning_count,
            })
            .collect();

        I18nFontFallbackDeltaCoverageSummary {
            warn_coverage_bps: self.warn_coverage_bps,
            evaluated_font_count,
            min_coverage_bps: global_min_cov.unwrap_or(0),
            avg_coverage_bps: if evaluated_font_count == 0 {
                0
            } else {
                (total_cov_sum / evaluated_font_count as u64) as u16
            },
            low_coverage_font_count,
            regression_font_count,
            covered_scripts,
            uncovered_scripts,
            script_coverage_bps,
            per_script,
        }
    }

    fn build_batch_views(
        &self,
        items: &[I18nFontFallbackDeltaItemView],
    ) -> Vec<I18nFontFallbackDeltaBatchView> {
        let mut views = Vec::with_capacity(self.batches.len());
        for batch in self.batches.values() {
            let mut entry_count = 0usize;
            let mut blocking_entry_count = 0usize;
            let mut warning_entry_count = 0usize;
            for item in items.iter().filter(|i| i.patch_id == batch.patch_id) {
                entry_count += 1;
                match item.verdict {
                    I18nFontFallbackDeltaReviewVerdict::Blocked => blocking_entry_count += 1,
                    I18nFontFallbackDeltaReviewVerdict::NeedsReview => warning_entry_count += 1,
                    I18nFontFallbackDeltaReviewVerdict::Ready => {}
                }
            }

            let dual_digest_valid = is_valid_digest_hex(&batch.parent_state_chain_blake3_hex)
                && is_valid_digest_hex(&batch.content_blake3_hex)
                && is_valid_digest_hex(&batch.state_chain_blake3_hex)
                && batch
                    .expected_content_blake3_hex
                    .as_deref()
                    .is_none_or(|exp| exp == batch.content_blake3_hex)
                && batch
                    .expected_state_chain_blake3_hex
                    .as_deref()
                    .is_none_or(|exp| exp == batch.state_chain_blake3_hex);
            let base_baseline_drifted = batch
                .current_baseline_blake3_hex
                .as_deref()
                .is_some_and(|cur| cur != batch.base_baseline_blake3_hex);
            let missing_approval = batch.approval_required && batch.approval_token_id.is_none();

            let verdict = if blocking_entry_count > 0
                || !dual_digest_valid
                || base_baseline_drifted
                || missing_approval
            {
                I18nFontFallbackDeltaReviewVerdict::Blocked
            } else if warning_entry_count > 0 {
                I18nFontFallbackDeltaReviewVerdict::NeedsReview
            } else {
                I18nFontFallbackDeltaReviewVerdict::Ready
            };

            let mut hasher = Blake3Hasher::new();
            hasher.write_bytes(I18N_FONT_FALLBACK_DELTA_PATCH_BATCH_DIGEST_DOMAIN);
            hash_str(&mut hasher, &batch.patch_id);
            hasher.write_bytes(&batch.seq.to_le_bytes());
            hasher.write_bytes(&batch.logical_tick.to_le_bytes());
            hash_str(&mut hasher, &batch.content_blake3_hex);
            hash_str(&mut hasher, &batch.state_chain_blake3_hex);
            hash_str(&mut hasher, verdict.as_str());
            hash_usize(&mut hasher, entry_count);
            let batch_digest_blake3 = hash_to_hex(&hasher.finalize());

            views.push(I18nFontFallbackDeltaBatchView {
                patch_id: batch.patch_id.clone(),
                seq: batch.seq,
                logical_tick: batch.logical_tick,
                author: batch.author.clone(),
                base_baseline_id: batch.base_baseline_id.clone(),
                base_baseline_sequence: batch.base_baseline_sequence,
                target_baseline_sequence: batch.target_baseline_sequence,
                is_rollback: batch.rollback_of_seq.is_some()
                    || batch.rollback_of_patch_id.is_some(),
                has_approval_token: batch.approval_token_id.is_some(),
                approval_required: batch.approval_required,
                dual_digest_valid,
                base_baseline_drifted,
                entry_count,
                blocking_entry_count,
                warning_entry_count,
                verdict,
                batch_digest_blake3,
            });
        }
        views.sort_by(|a, b| b.seq.cmp(&a.seq).then_with(|| a.patch_id.cmp(&b.patch_id)));
        views
    }

    fn matches_filter(
        &self,
        item: &I18nFontFallbackDeltaItemView,
        filter: &I18nFontFallbackDeltaFilter,
    ) -> bool {
        if let Some(ref patch_id) = filter.patch_id
            && &item.patch_id != patch_id
        {
            return false;
        }
        if let Some(target_kind) = filter.target_kind
            && item.target_kind != target_kind
        {
            return false;
        }
        if let Some(op) = filter.op
            && item.op != op
        {
            return false;
        }
        if let Some(script) = filter.script {
            let direct_match = item.script == Some(script);
            let font_match = self.entries.get(&item.entry_id).is_some_and(|e| {
                e.after_font
                    .as_ref()
                    .is_some_and(|f| f.scripts.contains(&script))
                    || e.before_font
                        .as_ref()
                        .is_some_and(|f| f.scripts.contains(&script))
            });
            if !direct_match && !font_match {
                return false;
            }
        }
        if let Some(ref locale_filter) = filter.locale_tag {
            let direct_match = item
                .locale_tag
                .as_deref()
                .is_some_and(|l| contains_ascii_ci(l, locale_filter));
            let font_match = self.entries.get(&item.entry_id).is_some_and(|e| {
                e.after_font.as_ref().is_some_and(|f| {
                    f.locales
                        .iter()
                        .any(|l| contains_ascii_ci(l, locale_filter))
                }) || e.before_font.as_ref().is_some_and(|f| {
                    f.locales
                        .iter()
                        .any(|l| contains_ascii_ci(l, locale_filter))
                })
            });
            if !direct_match && !font_match {
                return false;
            }
        }
        if let Some(role) = filter.role
            && item.effective_role != Some(role)
        {
            return false;
        }
        if let Some(min_sev) = filter.min_severity {
            match item.max_severity {
                Some(sev) if sev >= min_sev => {}
                _ => return false,
            }
        }
        if let Some(verdict) = filter.verdict
            && item.verdict != verdict
        {
            return false;
        }
        if filter.only_blocking && item.verdict != I18nFontFallbackDeltaReviewVerdict::Blocked {
            return false;
        }
        if filter.only_low_coverage {
            let low = item.risk_flags.iter().any(|f| {
                matches!(
                    f.kind,
                    I18nFontFallbackDeltaRiskKind::LowCoverageThreshold
                        | I18nFontFallbackDeltaRiskKind::CoverageRegression
                )
            });
            if !low {
                return false;
            }
        }
        if filter.only_unreviewed
            && item.review_state.phase == I18nFontFallbackDeltaReviewPhase::Committed
        {
            return false;
        }
        if let Some(ref query) = filter.search_query
            && !query.trim().is_empty()
        {
            let matched = contains_ascii_ci(&item.entry_id, query)
                || contains_ascii_ci(&item.patch_id, query)
                || contains_ascii_ci(&item.target_key, query)
                || contains_ascii_ci(&item.reason, query)
                || item
                    .locale_tag
                    .as_deref()
                    .is_some_and(|l| contains_ascii_ci(l, query))
                || item
                    .script
                    .map(I18nFontFallbackDeltaScript::as_str)
                    .is_some_and(|s| contains_ascii_ci(s, query))
                || item
                    .risk_flags
                    .iter()
                    .any(|f| contains_ascii_ci(&f.message, query));
            if !matched {
                return false;
            }
        }
        true
    }
}

/// 计算单条两阶段审查 BLAKE3 确认令牌。
#[must_use]
pub fn compute_i18n_font_fallback_delta_confirmation_token(
    patch_id: &str,
    entry_id: &str,
    target: I18nFontFallbackDeltaDisposition,
    item_digest_blake3: &str,
    view_revision: u64,
) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(I18N_FONT_FALLBACK_DELTA_PATCH_TOKEN_DOMAIN);
    hash_str(&mut hasher, patch_id);
    hash_str(&mut hasher, entry_id);
    hash_str(&mut hasher, target.as_str());
    hash_str(&mut hasher, item_digest_blake3);
    hasher.write_bytes(&view_revision.to_le_bytes());
    hash_to_hex(&hasher.finalize())
}

/// 计算批量两阶段审查 BLAKE3 确认令牌。
#[must_use]
pub fn compute_i18n_font_fallback_delta_batch_confirmation_token(
    ordered_entry_ids: &[String],
    target: I18nFontFallbackDeltaDisposition,
    item_digests: &[String],
    view_revision: u64,
) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(I18N_FONT_FALLBACK_DELTA_PATCH_BATCH_TOKEN_DOMAIN);
    hash_str(&mut hasher, target.as_str());
    hash_usize(&mut hasher, ordered_entry_ids.len());
    for id in ordered_entry_ids {
        hash_str(&mut hasher, id);
    }
    hash_usize(&mut hasher, item_digests.len());
    for digest in item_digests {
        hash_str(&mut hasher, digest);
    }
    hasher.write_bytes(&view_revision.to_le_bytes());
    hash_to_hex(&hasher.finalize())
}

fn canonicalize_font_spec(font: &mut I18nFontFallbackDeltaFontSpec) {
    font.scripts.sort();
    font.scripts.dedup();
    font.locales.sort();
    font.locales.dedup();
}

fn is_valid_digest_hex(hex: &str) -> bool {
    hex.len() == DIGEST_HEX_LEN
        && hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn contains_ascii_ci(haystack: &str, needle: &str) -> bool {
    let h = haystack.to_ascii_lowercase();
    let n = needle.to_ascii_lowercase();
    h.contains(&n)
}

fn evaluate_entry_risks(
    entry: &I18nFontFallbackDeltaEntryInput,
    batch: Option<&I18nFontFallbackDeltaBatchInput>,
    warn_coverage_bps: u16,
) -> Vec<I18nFontFallbackDeltaRiskFlagView> {
    let mut flags = Vec::new();

    if let Some(b) = batch {
        if !is_valid_digest_hex(&b.base_baseline_blake3_hex)
            || !is_valid_digest_hex(&b.parent_state_chain_blake3_hex)
            || !is_valid_digest_hex(&b.content_blake3_hex)
            || !is_valid_digest_hex(&b.state_chain_blake3_hex)
        {
            flags.push(I18nFontFallbackDeltaRiskFlagView {
                kind: I18nFontFallbackDeltaRiskKind::InvalidDigestFormat,
                severity: I18nFontFallbackDeltaRiskSeverity::Blocking,
                message: format!(
                    "patch {} contains malformed 64-hex BLAKE3 digest",
                    b.patch_id
                ),
            });
        }
        let content_mismatch = b
            .expected_content_blake3_hex
            .as_deref()
            .is_some_and(|exp| exp != b.content_blake3_hex);
        let chain_mismatch = b
            .expected_state_chain_blake3_hex
            .as_deref()
            .is_some_and(|exp| exp != b.state_chain_blake3_hex);
        if content_mismatch || chain_mismatch {
            flags.push(I18nFontFallbackDeltaRiskFlagView {
                kind: I18nFontFallbackDeltaRiskKind::DualDigestMismatch,
                severity: I18nFontFallbackDeltaRiskSeverity::Blocking,
                message: format!("patch {} dual-layer BLAKE3 digest mismatch", b.patch_id),
            });
        }
        if b.current_baseline_blake3_hex
            .as_deref()
            .is_some_and(|cur| cur != b.base_baseline_blake3_hex)
        {
            flags.push(I18nFontFallbackDeltaRiskFlagView {
                kind: I18nFontFallbackDeltaRiskKind::BaseBaselineDrift,
                severity: I18nFontFallbackDeltaRiskSeverity::Blocking,
                message: format!(
                    "patch {} base_baseline_blake3_hex drifted from active baseline",
                    b.patch_id
                ),
            });
        }
        if b.approval_required && b.approval_token_id.is_none() {
            flags.push(I18nFontFallbackDeltaRiskFlagView {
                kind: I18nFontFallbackDeltaRiskKind::MissingApprovalToken,
                severity: I18nFontFallbackDeltaRiskSeverity::Blocking,
                message: format!("patch {} requires approval token", b.patch_id),
            });
        }
        if b.rollback_of_seq.is_some() || b.rollback_of_patch_id.is_some() {
            flags.push(I18nFontFallbackDeltaRiskFlagView {
                kind: I18nFontFallbackDeltaRiskKind::RollbackPatchNotice,
                severity: I18nFontFallbackDeltaRiskSeverity::Info,
                message: format!("patch {} is a rollback delta patch", b.patch_id),
            });
        }
    }

    match entry.target_kind {
        I18nFontFallbackDeltaTargetKind::FontEntry => {
            let payload_valid = match entry.op {
                I18nFontFallbackDeltaOpKind::Add => {
                    entry.before_font.is_none() && entry.after_font.is_some()
                }
                I18nFontFallbackDeltaOpKind::Modify => {
                    entry.before_font.is_some() && entry.after_font.is_some()
                }
                I18nFontFallbackDeltaOpKind::Remove => {
                    entry.before_font.is_some() && entry.after_font.is_none()
                }
            };
            if !payload_valid {
                flags.push(I18nFontFallbackDeltaRiskFlagView {
                    kind: I18nFontFallbackDeltaRiskKind::OpPayloadMismatch,
                    severity: I18nFontFallbackDeltaRiskSeverity::Blocking,
                    message: format!(
                        "font delta {} op `{}` does not match before/after payload",
                        entry.entry_id,
                        entry.op.as_str()
                    ),
                });
            }
            if let Some(ref font) = entry.after_font {
                validate_font_spec_risks(font, &entry.entry_id, warn_coverage_bps, &mut flags);
            }
            if let (Some(before), Some(after)) = (&entry.before_font, &entry.after_font)
                && after.min_coverage_bps < before.min_coverage_bps
            {
                flags.push(I18nFontFallbackDeltaRiskFlagView {
                    kind: I18nFontFallbackDeltaRiskKind::CoverageRegression,
                    severity: I18nFontFallbackDeltaRiskSeverity::Warning,
                    message: format!(
                        "font {} coverage regressed from {} bps to {} bps",
                        entry.target_key, before.min_coverage_bps, after.min_coverage_bps
                    ),
                });
            }
            if let Some(ref before) = entry.before_font
                && before.role == I18nFontFallbackDeltaRole::LastResort
                && entry
                    .after_font
                    .as_ref()
                    .is_none_or(|a| a.role != I18nFontFallbackDeltaRole::LastResort)
            {
                flags.push(I18nFontFallbackDeltaRiskFlagView {
                    kind: I18nFontFallbackDeltaRiskKind::LastResortRoleRemoved,
                    severity: I18nFontFallbackDeltaRiskSeverity::Warning,
                    message: format!(
                        "font {} removed or downgraded LastResort fallback role",
                        entry.target_key
                    ),
                });
            }
        }
        I18nFontFallbackDeltaTargetKind::LocaleChain
        | I18nFontFallbackDeltaTargetKind::ScriptChain
        | I18nFontFallbackDeltaTargetKind::LocaleFallbackChain => {
            let payload_valid = match entry.op {
                I18nFontFallbackDeltaOpKind::Add => {
                    entry.before_chain.is_empty() && !entry.after_chain.is_empty()
                }
                I18nFontFallbackDeltaOpKind::Modify => {
                    !entry.before_chain.is_empty() && !entry.after_chain.is_empty()
                }
                I18nFontFallbackDeltaOpKind::Remove => {
                    !entry.before_chain.is_empty() && entry.after_chain.is_empty()
                }
            };
            if !payload_valid {
                flags.push(I18nFontFallbackDeltaRiskFlagView {
                    kind: I18nFontFallbackDeltaRiskKind::OpPayloadMismatch,
                    severity: I18nFontFallbackDeltaRiskSeverity::Blocking,
                    message: format!(
                        "chain delta {} op `{}` does not match before/after chain",
                        entry.entry_id,
                        entry.op.as_str()
                    ),
                });
            }
            if entry.op != I18nFontFallbackDeltaOpKind::Remove {
                if entry.after_chain.is_empty()
                    || entry.after_chain.len() > I18N_FONT_FALLBACK_DELTA_PATCH_MAX_CHAIN_LEN
                {
                    flags.push(I18nFontFallbackDeltaRiskFlagView {
                        kind: I18nFontFallbackDeltaRiskKind::EmptyOrOversizedChain,
                        severity: I18nFontFallbackDeltaRiskSeverity::Blocking,
                        message: format!(
                            "chain {} length {} outside 1..={I18N_FONT_FALLBACK_DELTA_PATCH_MAX_CHAIN_LEN}",
                            entry.target_key,
                            entry.after_chain.len()
                        ),
                    });
                }
                let unique: BTreeSet<&str> = entry.after_chain.iter().map(String::as_str).collect();
                if unique.len() != entry.after_chain.len() {
                    flags.push(I18nFontFallbackDeltaRiskFlagView {
                        kind: I18nFontFallbackDeltaRiskKind::DuplicateChainElement,
                        severity: I18nFontFallbackDeltaRiskSeverity::Blocking,
                        message: format!("chain {} contains duplicate entries", entry.target_key),
                    });
                }
                if entry.target_kind == I18nFontFallbackDeltaTargetKind::LocaleFallbackChain
                    && entry
                        .after_chain
                        .iter()
                        .any(|loc| loc.eq_ignore_ascii_case(&entry.target_key))
                {
                    flags.push(I18nFontFallbackDeltaRiskFlagView {
                        kind: I18nFontFallbackDeltaRiskKind::LocaleFallbackSelfCycle,
                        severity: I18nFontFallbackDeltaRiskSeverity::Blocking,
                        message: format!(
                            "locale fallback chain {} references itself",
                            entry.target_key
                        ),
                    });
                }
            }
            if entry.op == I18nFontFallbackDeltaOpKind::Modify
                && entry.after_chain.len() < entry.before_chain.len()
            {
                flags.push(I18nFontFallbackDeltaRiskFlagView {
                    kind: I18nFontFallbackDeltaRiskKind::ChainShortened,
                    severity: I18nFontFallbackDeltaRiskSeverity::Warning,
                    message: format!(
                        "chain {} shortened from {} to {} hops",
                        entry.target_key,
                        entry.before_chain.len(),
                        entry.after_chain.len()
                    ),
                });
            }
        }
    }

    if entry.is_protected_target {
        flags.push(I18nFontFallbackDeltaRiskFlagView {
            kind: I18nFontFallbackDeltaRiskKind::ProtectedTargetMutation,
            severity: I18nFontFallbackDeltaRiskSeverity::Warning,
            message: format!(
                "entry {} mutates protected target {}",
                entry.entry_id, entry.target_key
            ),
        });
    }

    flags.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.kind.cmp(&b.kind))
            .then_with(|| a.message.cmp(&b.message))
    });
    flags
}

fn validate_font_spec_risks(
    font: &I18nFontFallbackDeltaFontSpec,
    entry_id: &str,
    warn_coverage_bps: u16,
    flags: &mut Vec<I18nFontFallbackDeltaRiskFlagView>,
) {
    if !(I18N_FONT_FALLBACK_DELTA_PATCH_MIN_WEIGHT_CLASS
        ..=I18N_FONT_FALLBACK_DELTA_PATCH_MAX_WEIGHT_CLASS)
        .contains(&font.weight_class)
    {
        flags.push(I18nFontFallbackDeltaRiskFlagView {
            kind: I18nFontFallbackDeltaRiskKind::InvalidFontWeightClass,
            severity: I18nFontFallbackDeltaRiskSeverity::Blocking,
            message: format!(
                "font {entry_id} weight_class {} outside {I18N_FONT_FALLBACK_DELTA_PATCH_MIN_WEIGHT_CLASS}..={I18N_FONT_FALLBACK_DELTA_PATCH_MAX_WEIGHT_CLASS}",
                font.weight_class
            ),
        });
    }
    if !(I18N_FONT_FALLBACK_DELTA_PATCH_MIN_SIZE_ADJUST_BPS
        ..=I18N_FONT_FALLBACK_DELTA_PATCH_MAX_SIZE_ADJUST_BPS)
        .contains(&font.size_adjust_bps)
    {
        flags.push(I18nFontFallbackDeltaRiskFlagView {
            kind: I18nFontFallbackDeltaRiskKind::InvalidSizeAdjustBps,
            severity: I18nFontFallbackDeltaRiskSeverity::Blocking,
            message: format!(
                "font {entry_id} size_adjust_bps {} outside {I18N_FONT_FALLBACK_DELTA_PATCH_MIN_SIZE_ADJUST_BPS}..={I18N_FONT_FALLBACK_DELTA_PATCH_MAX_SIZE_ADJUST_BPS}",
                font.size_adjust_bps
            ),
        });
    }
    if font.min_coverage_bps > I18N_FONT_FALLBACK_DELTA_PATCH_BPS_SCALE {
        flags.push(I18nFontFallbackDeltaRiskFlagView {
            kind: I18nFontFallbackDeltaRiskKind::InvalidCoverageBps,
            severity: I18nFontFallbackDeltaRiskSeverity::Blocking,
            message: format!(
                "font {entry_id} min_coverage_bps {} exceeds {I18N_FONT_FALLBACK_DELTA_PATCH_BPS_SCALE}",
                font.min_coverage_bps
            ),
        });
    } else if font.min_coverage_bps < warn_coverage_bps {
        flags.push(I18nFontFallbackDeltaRiskFlagView {
            kind: I18nFontFallbackDeltaRiskKind::LowCoverageThreshold,
            severity: I18nFontFallbackDeltaRiskSeverity::Warning,
            message: format!(
                "font {entry_id} min_coverage_bps {} below warn threshold {warn_coverage_bps}",
                font.min_coverage_bps
            ),
        });
    }
    if font.scripts.is_empty() {
        flags.push(I18nFontFallbackDeltaRiskFlagView {
            kind: I18nFontFallbackDeltaRiskKind::EmptyScriptCoverage,
            severity: I18nFontFallbackDeltaRiskSeverity::Blocking,
            message: format!("font {entry_id} declares zero supported scripts"),
        });
    }
    if !is_valid_digest_hex(&font.font_blake3_hex) {
        flags.push(I18nFontFallbackDeltaRiskFlagView {
            kind: I18nFontFallbackDeltaRiskKind::InvalidDigestFormat,
            severity: I18nFontFallbackDeltaRiskSeverity::Blocking,
            message: format!("font {entry_id} font_blake3_hex is not 64-char lowercase hex"),
        });
    }
}

fn build_forward_diff(
    entry: &I18nFontFallbackDeltaEntryInput,
) -> Vec<I18nFontFallbackDeltaDiffLineView> {
    let mut lines = Vec::new();
    match entry.target_kind {
        I18nFontFallbackDeltaTargetKind::FontEntry => {
            push_opt_diff(
                &mut lines,
                "family_name",
                entry.before_font.as_ref().map(|f| f.family_name.clone()),
                entry.after_font.as_ref().map(|f| f.family_name.clone()),
            );
            push_opt_diff(
                &mut lines,
                "asset_virtual_path",
                entry
                    .before_font
                    .as_ref()
                    .map(|f| f.asset_virtual_path.clone()),
                entry
                    .after_font
                    .as_ref()
                    .map(|f| f.asset_virtual_path.clone()),
            );
            push_opt_diff(
                &mut lines,
                "role",
                entry
                    .before_font
                    .as_ref()
                    .map(|f| f.role.as_str().to_string()),
                entry
                    .after_font
                    .as_ref()
                    .map(|f| f.role.as_str().to_string()),
            );
            push_opt_diff(
                &mut lines,
                "weight_class",
                entry
                    .before_font
                    .as_ref()
                    .map(|f| f.weight_class.to_string()),
                entry
                    .after_font
                    .as_ref()
                    .map(|f| f.weight_class.to_string()),
            );
            push_opt_diff(
                &mut lines,
                "italic",
                entry.before_font.as_ref().map(|f| f.italic.to_string()),
                entry.after_font.as_ref().map(|f| f.italic.to_string()),
            );
            push_opt_diff(
                &mut lines,
                "size_adjust_bps",
                entry
                    .before_font
                    .as_ref()
                    .map(|f| f.size_adjust_bps.to_string()),
                entry
                    .after_font
                    .as_ref()
                    .map(|f| f.size_adjust_bps.to_string()),
            );
            push_opt_diff(
                &mut lines,
                "scripts",
                entry.before_font.as_ref().map(|f| join_scripts(&f.scripts)),
                entry.after_font.as_ref().map(|f| join_scripts(&f.scripts)),
            );
            push_opt_diff(
                &mut lines,
                "locales",
                entry.before_font.as_ref().map(|f| f.locales.join(",")),
                entry.after_font.as_ref().map(|f| f.locales.join(",")),
            );
            push_opt_diff(
                &mut lines,
                "min_coverage_bps",
                entry
                    .before_font
                    .as_ref()
                    .map(|f| f.min_coverage_bps.to_string()),
                entry
                    .after_font
                    .as_ref()
                    .map(|f| f.min_coverage_bps.to_string()),
            );
            push_opt_diff(
                &mut lines,
                "font_blake3_hex",
                entry
                    .before_font
                    .as_ref()
                    .map(|f| f.font_blake3_hex.clone()),
                entry.after_font.as_ref().map(|f| f.font_blake3_hex.clone()),
            );
        }
        I18nFontFallbackDeltaTargetKind::LocaleChain
        | I18nFontFallbackDeltaTargetKind::ScriptChain
        | I18nFontFallbackDeltaTargetKind::LocaleFallbackChain => {
            let before = if entry.before_chain.is_empty() {
                None
            } else {
                Some(entry.before_chain.join(" -> "))
            };
            let after = if entry.after_chain.is_empty() {
                None
            } else {
                Some(entry.after_chain.join(" -> "))
            };
            push_opt_diff(&mut lines, "chain", before, after);
        }
    }
    lines
}

fn push_opt_diff(
    lines: &mut Vec<I18nFontFallbackDeltaDiffLineView>,
    field: &str,
    before: Option<String>,
    after: Option<String>,
) {
    if before != after {
        lines.push(I18nFontFallbackDeltaDiffLineView {
            field: field.to_string(),
            before,
            after,
        });
    }
}

fn join_scripts(scripts: &[I18nFontFallbackDeltaScript]) -> String {
    let mut out = String::new();
    for (idx, s) in scripts.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(s.as_str());
    }
    out
}

fn build_rollback_preview(
    entry: &I18nFontFallbackDeltaEntryInput,
    forward_diff: &[I18nFontFallbackDeltaDiffLineView],
) -> I18nFontFallbackDeltaRollbackPreviewView {
    let inverse_op = entry.op.inverse();
    let diff_lines: Vec<I18nFontFallbackDeltaDiffLineView> = forward_diff
        .iter()
        .map(|line| I18nFontFallbackDeltaDiffLineView {
            field: line.field.clone(),
            before: line.after.clone(),
            after: line.before.clone(),
        })
        .collect();
    let restore_summary = format!(
        "{} {} `{}` ({} field(s))",
        inverse_op.as_str(),
        entry.target_kind.as_str(),
        entry.target_key,
        diff_lines.len()
    );

    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(I18N_FONT_FALLBACK_DELTA_PATCH_DIFF_DIGEST_DOMAIN);
    hash_str(&mut hasher, inverse_op.as_str());
    hash_str(&mut hasher, &restore_summary);
    hash_usize(&mut hasher, diff_lines.len());
    for line in &diff_lines {
        hash_str(&mut hasher, &line.field);
        hash_opt_str(&mut hasher, line.before.as_deref());
        hash_opt_str(&mut hasher, line.after.as_deref());
    }
    let diff_digest_blake3 = hash_to_hex(&hasher.finalize());

    I18nFontFallbackDeltaRollbackPreviewView {
        inverse_op,
        restore_summary,
        diff_lines,
        diff_digest_blake3,
    }
}

fn compute_item_digest(
    entry: &I18nFontFallbackDeltaEntryInput,
    patch_seq: u64,
    verdict: I18nFontFallbackDeltaReviewVerdict,
    risk_flags: &[I18nFontFallbackDeltaRiskFlagView],
    forward_diff: &[I18nFontFallbackDeltaDiffLineView],
    rollback_digest: &str,
) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(I18N_FONT_FALLBACK_DELTA_PATCH_ITEM_DIGEST_DOMAIN);
    hash_str(&mut hasher, &entry.patch_id);
    hasher.write_bytes(&patch_seq.to_le_bytes());
    hash_str(&mut hasher, &entry.entry_id);
    hash_str(&mut hasher, entry.target_kind.as_str());
    hash_str(&mut hasher, entry.op.as_str());
    hash_str(&mut hasher, &entry.target_key);
    hash_opt_str(
        &mut hasher,
        entry.script.map(I18nFontFallbackDeltaScript::as_str),
    );
    hash_opt_str(&mut hasher, entry.locale_tag.as_deref());
    hasher.write_bytes(&[u8::from(entry.is_protected_target)]);
    hash_str(&mut hasher, &entry.reason);
    hash_str(&mut hasher, verdict.as_str());
    hash_usize(&mut hasher, risk_flags.len());
    for flag in risk_flags {
        hash_str(&mut hasher, flag.kind.as_str());
        hash_str(&mut hasher, flag.severity.as_str());
        hash_str(&mut hasher, &flag.message);
    }
    hash_usize(&mut hasher, forward_diff.len());
    for line in forward_diff {
        hash_str(&mut hasher, &line.field);
        hash_opt_str(&mut hasher, line.before.as_deref());
        hash_opt_str(&mut hasher, line.after.as_deref());
    }
    hash_str(&mut hasher, rollback_digest);
    hash_to_hex(&hasher.finalize())
}

fn sort_items(items: &mut [I18nFontFallbackDeltaItemView], sort: I18nFontFallbackDeltaSortOrder) {
    items.sort_by(|a, b| match sort {
        I18nFontFallbackDeltaSortOrder::SeverityDescEntryAsc => b
            .max_severity
            .cmp(&a.max_severity)
            .then_with(|| a.entry_id.cmp(&b.entry_id)),
        I18nFontFallbackDeltaSortOrder::EntryIdAsc => a.entry_id.cmp(&b.entry_id),
        I18nFontFallbackDeltaSortOrder::PatchSeqDescEntryAsc => b
            .patch_seq
            .cmp(&a.patch_seq)
            .then_with(|| a.entry_id.cmp(&b.entry_id)),
        I18nFontFallbackDeltaSortOrder::TargetKindAscEntryAsc => a
            .target_kind
            .cmp(&b.target_kind)
            .then_with(|| a.entry_id.cmp(&b.entry_id)),
        I18nFontFallbackDeltaSortOrder::CoverageAscEntryAsc => {
            let a_cov = a.after_coverage_bps.unwrap_or(u16::MAX);
            let b_cov = b.after_coverage_bps.unwrap_or(u16::MAX);
            a_cov.cmp(&b_cov).then_with(|| a.entry_id.cmp(&b.entry_id))
        }
        I18nFontFallbackDeltaSortOrder::OpKindAscEntryAsc => {
            a.op.cmp(&b.op).then_with(|| a.entry_id.cmp(&b.entry_id))
        }
    });
}

fn compute_view_digest_blake3(view: &I18nFontFallbackDeltaPatchView) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(I18N_FONT_FALLBACK_DELTA_PATCH_VIEW_DIGEST_DOMAIN);
    hasher.write_bytes(&view.schema_version.to_le_bytes());
    hasher.write_bytes(&view.view_revision.to_le_bytes());
    hash_str(&mut hasher, &view.state_digest_blake3);

    hash_usize(&mut hasher, view.summary.total_batches);
    hash_usize(&mut hasher, view.summary.total_entries);
    hash_usize(&mut hasher, view.summary.font_entry_count);
    hash_usize(&mut hasher, view.summary.locale_chain_count);
    hash_usize(&mut hasher, view.summary.script_chain_count);
    hash_usize(&mut hasher, view.summary.locale_fallback_chain_count);
    hash_usize(&mut hasher, view.summary.add_count);
    hash_usize(&mut hasher, view.summary.modify_count);
    hash_usize(&mut hasher, view.summary.remove_count);
    hash_usize(&mut hasher, view.summary.ready_count);
    hash_usize(&mut hasher, view.summary.needs_review_count);
    hash_usize(&mut hasher, view.summary.blocked_count);
    hash_usize(&mut hasher, view.summary.total_blocking_flags);
    hash_usize(&mut hasher, view.summary.total_warning_flags);
    hash_usize(&mut hasher, view.summary.total_info_flags);
    hash_usize(&mut hasher, view.summary.committed_count);
    hash_usize(&mut hasher, view.summary.awaiting_confirmation_count);
    hash_usize(&mut hasher, view.summary.pending_count);
    hash_usize(&mut hasher, view.summary.annotation_count);
    hash_usize(&mut hasher, view.summary.pending_intent_count);

    hasher.write_bytes(&view.coverage.warn_coverage_bps.to_le_bytes());
    hash_usize(&mut hasher, view.coverage.evaluated_font_count);
    hasher.write_bytes(&view.coverage.min_coverage_bps.to_le_bytes());
    hasher.write_bytes(&view.coverage.avg_coverage_bps.to_le_bytes());
    hash_usize(&mut hasher, view.coverage.low_coverage_font_count);
    hash_usize(&mut hasher, view.coverage.regression_font_count);
    hasher.write_bytes(&view.coverage.script_coverage_bps.to_le_bytes());
    hash_usize(&mut hasher, view.coverage.covered_scripts.len());
    for s in &view.coverage.covered_scripts {
        hash_str(&mut hasher, s.as_str());
    }
    hash_usize(&mut hasher, view.coverage.uncovered_scripts.len());
    for s in &view.coverage.uncovered_scripts {
        hash_str(&mut hasher, s.as_str());
    }
    hash_usize(&mut hasher, view.coverage.per_script.len());
    for ps in &view.coverage.per_script {
        hash_str(&mut hasher, ps.script.as_str());
        hash_usize(&mut hasher, ps.font_delta_count);
        hash_usize(&mut hasher, ps.script_chain_delta_count);
        hasher.write_bytes(&ps.min_coverage_bps.to_le_bytes());
        hasher.write_bytes(&ps.avg_coverage_bps.to_le_bytes());
        hash_usize(&mut hasher, ps.low_coverage_count);
        hash_usize(&mut hasher, ps.blocking_count);
        hash_usize(&mut hasher, ps.warning_count);
    }

    hash_usize(&mut hasher, view.batches.len());
    for b in &view.batches {
        hash_str(&mut hasher, &b.patch_id);
        hasher.write_bytes(&b.seq.to_le_bytes());
        hasher.write_bytes(&b.logical_tick.to_le_bytes());
        hash_str(&mut hasher, &b.author);
        hash_str(&mut hasher, &b.base_baseline_id);
        hasher.write_bytes(&b.base_baseline_sequence.to_le_bytes());
        hasher.write_bytes(&b.target_baseline_sequence.to_le_bytes());
        hasher.write_bytes(&[
            u8::from(b.is_rollback),
            u8::from(b.has_approval_token),
            u8::from(b.approval_required),
            u8::from(b.dual_digest_valid),
            u8::from(b.base_baseline_drifted),
        ]);
        hash_usize(&mut hasher, b.entry_count);
        hash_usize(&mut hasher, b.blocking_entry_count);
        hash_usize(&mut hasher, b.warning_entry_count);
        hash_str(&mut hasher, b.verdict.as_str());
        hash_str(&mut hasher, &b.batch_digest_blake3);
    }

    hash_usize(&mut hasher, view.total_filtered_items);
    hash_usize(&mut hasher, view.page_index);
    hash_usize(&mut hasher, view.page_size);
    hash_usize(&mut hasher, view.total_pages);
    hash_usize(&mut hasher, view.items.len());
    for item in &view.items {
        hash_str(&mut hasher, &item.patch_id);
        hasher.write_bytes(&item.patch_seq.to_le_bytes());
        hash_str(&mut hasher, &item.entry_id);
        hash_str(&mut hasher, item.target_kind.as_str());
        hash_str(&mut hasher, item.op.as_str());
        hash_str(&mut hasher, &item.target_key);
        hash_opt_str(
            &mut hasher,
            item.script.map(I18nFontFallbackDeltaScript::as_str),
        );
        hash_opt_str(&mut hasher, item.locale_tag.as_deref());
        hash_opt_str(
            &mut hasher,
            item.effective_role.map(I18nFontFallbackDeltaRole::as_str),
        );
        hash_opt_u16(&mut hasher, item.before_coverage_bps);
        hash_opt_u16(&mut hasher, item.after_coverage_bps);
        hash_opt_i32(&mut hasher, item.coverage_delta_bps);
        hash_usize(&mut hasher, item.before_chain_len);
        hash_usize(&mut hasher, item.after_chain_len);
        hasher.write_bytes(&[u8::from(item.is_protected_target)]);
        hash_str(&mut hasher, &item.reason);
        hash_opt_str(
            &mut hasher,
            item.max_severity
                .map(I18nFontFallbackDeltaRiskSeverity::as_str),
        );
        hash_str(&mut hasher, item.verdict.as_str());
        hash_usize(&mut hasher, item.risk_flags.len());
        for rf in &item.risk_flags {
            hash_str(&mut hasher, rf.kind.as_str());
            hash_str(&mut hasher, rf.severity.as_str());
            hash_str(&mut hasher, &rf.message);
        }
        hash_usize(&mut hasher, item.forward_diff.len());
        for fd in &item.forward_diff {
            hash_str(&mut hasher, &fd.field);
            hash_opt_str(&mut hasher, fd.before.as_deref());
            hash_opt_str(&mut hasher, fd.after.as_deref());
        }
        hash_str(&mut hasher, item.rollback_preview.inverse_op.as_str());
        hash_str(&mut hasher, &item.rollback_preview.restore_summary);
        hash_usize(&mut hasher, item.rollback_preview.diff_lines.len());
        for rd in &item.rollback_preview.diff_lines {
            hash_str(&mut hasher, &rd.field);
            hash_opt_str(&mut hasher, rd.before.as_deref());
            hash_opt_str(&mut hasher, rd.after.as_deref());
        }
        hash_str(&mut hasher, &item.rollback_preview.diff_digest_blake3);
        hash_str(&mut hasher, item.review_state.phase.as_str());
        hash_opt_str(
            &mut hasher,
            item.review_state
                .committed_target
                .map(I18nFontFallbackDeltaDisposition::as_str),
        );
        hash_opt_str(
            &mut hasher,
            item.review_state
                .pending_target
                .map(I18nFontFallbackDeltaDisposition::as_str),
        );
        hash_opt_str(&mut hasher, item.review_state.confirmation_token.as_deref());
        hash_opt_str(&mut hasher, item.review_state.reason.as_deref());
        hash_usize(&mut hasher, item.annotation_count);
        hash_str(&mut hasher, &item.item_digest_blake3);
    }

    hasher.write_bytes(&[u8::from(view.batch_review.active)]);
    hash_opt_str(
        &mut hasher,
        view.batch_review
            .target
            .map(I18nFontFallbackDeltaDisposition::as_str),
    );
    hash_usize(&mut hasher, view.batch_review.entry_ids.len());
    for id in &view.batch_review.entry_ids {
        hash_str(&mut hasher, id);
    }
    hash_opt_str(&mut hasher, view.batch_review.confirmation_token.as_deref());
    hash_opt_str(&mut hasher, view.batch_review.reason.as_deref());

    hash_usize(&mut hasher, view.annotations.len());
    for ann in &view.annotations {
        hash_str(&mut hasher, &ann.annotation_id);
        hash_str(&mut hasher, &ann.entry_id);
        hash_str(&mut hasher, &ann.author);
        hash_str(&mut hasher, &ann.body);
        hasher.write_bytes(&ann.logical_tick.to_le_bytes());
    }

    hash_to_hex(&hasher.finalize())
}

fn hash_usize(hasher: &mut Blake3Hasher, v: usize) {
    hasher.write_bytes(&(v as u64).to_le_bytes());
}

fn hash_str(hasher: &mut Blake3Hasher, s: &str) {
    hash_usize(hasher, s.len());
    hasher.write_bytes(s.as_bytes());
}

fn hash_opt_str(hasher: &mut Blake3Hasher, s: Option<&str>) {
    match s {
        Some(v) => {
            hasher.write_bytes(&[1]);
            hash_str(hasher, v);
        }
        None => hasher.write_bytes(&[0]),
    }
}

fn hash_opt_u16(hasher: &mut Blake3Hasher, v: Option<u16>) {
    match v {
        Some(n) => {
            hasher.write_bytes(&[1]);
            hasher.write_bytes(&n.to_le_bytes());
        }
        None => hasher.write_bytes(&[0]),
    }
}

fn hash_opt_i32(hasher: &mut Blake3Hasher, v: Option<i32>) {
    match v {
        Some(n) => {
            hasher.write_bytes(&[1]);
            hasher.write_bytes(&n.to_le_bytes());
        }
        None => hasher.write_bytes(&[0]),
    }
}

/// 格式化确定性 LF 文本摘要（复用到指定缓冲区）。
pub fn format_i18n_font_fallback_delta_patch_summary_into(
    view: &I18nFontFallbackDeltaPatchView,
    out: &mut String,
) {
    out.clear();
    let _ = writeln!(
        out,
        "I18nFontFallbackDeltaPatchView v{} rev={} state={} view={}",
        view.schema_version,
        view.view_revision,
        &view.state_digest_blake3[..view.state_digest_blake3.len().min(12)],
        &view.view_digest_blake3[..view.view_digest_blake3.len().min(12)],
    );
    let _ = writeln!(
        out,
        "batches={} entries={} (font={}, locale_chain={}, script_chain={}, locale_fallback={})",
        view.summary.total_batches,
        view.summary.total_entries,
        view.summary.font_entry_count,
        view.summary.locale_chain_count,
        view.summary.script_chain_count,
        view.summary.locale_fallback_chain_count,
    );
    let _ = writeln!(
        out,
        "verdicts: ready={} needs_review={} blocked={} | flags: blocking={} warning={} info={}",
        view.summary.ready_count,
        view.summary.needs_review_count,
        view.summary.blocked_count,
        view.summary.total_blocking_flags,
        view.summary.total_warning_flags,
        view.summary.total_info_flags,
    );
    let _ = writeln!(
        out,
        "coverage: evaluated_fonts={} min_bps={} avg_bps={} warn_bps={} low_cov={} regressions={} script_cov_bps={}",
        view.coverage.evaluated_font_count,
        view.coverage.min_coverage_bps,
        view.coverage.avg_coverage_bps,
        view.coverage.warn_coverage_bps,
        view.coverage.low_coverage_font_count,
        view.coverage.regression_font_count,
        view.coverage.script_coverage_bps,
    );
    let _ = writeln!(
        out,
        "page={}/{} (page_size={}, filtered={}) | review: committed={} awaiting={} pending={} annotations={}",
        view.page_index + 1,
        view.total_pages,
        view.page_size,
        view.total_filtered_items,
        view.summary.committed_count,
        view.summary.awaiting_confirmation_count,
        view.summary.pending_count,
        view.summary.annotation_count,
    );
    for item in &view.items {
        let _ = writeln!(
            out,
            "- [{}] {} {} {} verdict={} flags={} phase={}",
            item.patch_id,
            item.entry_id,
            item.target_kind.as_str(),
            item.op.as_str(),
            item.verdict.as_str(),
            item.risk_flags.len(),
            item.review_state.phase.as_str(),
        );
    }
}

/// 格式化确定性 LF 文本摘要。
#[must_use]
pub fn format_i18n_font_fallback_delta_patch_summary(
    view: &I18nFontFallbackDeltaPatchView,
) -> String {
    let mut out = String::new();
    format_i18n_font_fallback_delta_patch_summary_into(view, &mut out);
    out
}

/// 导出严格确定性 JSON 到指定缓冲区。
pub fn format_i18n_font_fallback_delta_patch_view_json_into(
    view: &I18nFontFallbackDeltaPatchView,
    out: &mut String,
) {
    out.clear();
    write_view_json(view, out);
}

/// 导出严格确定性 JSON 字符串。
#[must_use]
pub fn format_i18n_font_fallback_delta_patch_view_json(
    view: &I18nFontFallbackDeltaPatchView,
) -> String {
    let mut out = String::new();
    format_i18n_font_fallback_delta_patch_view_json_into(view, &mut out);
    out
}

/// 导出严格确定性 RON 到指定缓冲区。
pub fn format_i18n_font_fallback_delta_patch_view_ron_into(
    view: &I18nFontFallbackDeltaPatchView,
    out: &mut String,
) {
    out.clear();
    write_view_ron(view, out);
}

/// 导出严格确定性 RON 字符串。
#[must_use]
pub fn format_i18n_font_fallback_delta_patch_view_ron(
    view: &I18nFontFallbackDeltaPatchView,
) -> String {
    let mut out = String::new();
    format_i18n_font_fallback_delta_patch_view_ron_into(view, &mut out);
    out
}

/// 严格解析 JSON 视图快照（拒绝浮点、未知/重复/缺失字段、协议版本不匹配与摘要篡改）。
pub fn parse_i18n_font_fallback_delta_patch_view_json_strict(
    input: &str,
) -> Result<I18nFontFallbackDeltaPatchView, I18nFontFallbackDeltaCodecError> {
    let mut parser = StrictParser::new(input, CodecFormat::Json);
    let view = parser.parse_view()?;
    parser.expect_eof()?;
    verify_parsed_view(&view)?;
    Ok(view)
}

/// 严格解析 RON 视图快照（拒绝浮点、未知/重复/缺失字段、协议版本不匹配与摘要篡改）。
pub fn parse_i18n_font_fallback_delta_patch_view_ron_strict(
    input: &str,
) -> Result<I18nFontFallbackDeltaPatchView, I18nFontFallbackDeltaCodecError> {
    let mut parser = StrictParser::new(input, CodecFormat::Ron);
    let view = parser.parse_view()?;
    parser.expect_eof()?;
    verify_parsed_view(&view)?;
    Ok(view)
}

fn verify_parsed_view(
    view: &I18nFontFallbackDeltaPatchView,
) -> Result<(), I18nFontFallbackDeltaCodecError> {
    if view.schema_version != I18N_FONT_FALLBACK_DELTA_PATCH_VIEW_SCHEMA_VERSION {
        return Err(I18nFontFallbackDeltaCodecError::SchemaVersionMismatch {
            expected: I18N_FONT_FALLBACK_DELTA_PATCH_VIEW_SCHEMA_VERSION,
            actual: view.schema_version,
        });
    }
    let expected = compute_view_digest_blake3(view);
    if view.view_digest_blake3 != expected {
        return Err(I18nFontFallbackDeltaCodecError::ViewDigestMismatch {
            expected,
            actual: view.view_digest_blake3.clone(),
        });
    }
    Ok(())
}

// ============================================================================
// Deterministic JSON & RON Writers (Zero External Dependencies)
// ============================================================================

fn write_escaped_str(out: &mut String, s: &str) {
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

fn write_opt_str_json(out: &mut String, v: Option<&str>) {
    match v {
        Some(s) => write_escaped_str(out, s),
        None => out.push_str("null"),
    }
}

fn write_opt_str_ron(out: &mut String, v: Option<&str>) {
    match v {
        Some(s) => {
            out.push_str("Some(");
            write_escaped_str(out, s);
            out.push(')');
        }
        None => out.push_str("None"),
    }
}

fn write_opt_u16_json(out: &mut String, v: Option<u16>) {
    match v {
        Some(n) => {
            let _ = write!(out, "{n}");
        }
        None => out.push_str("null"),
    }
}

fn write_opt_u16_ron(out: &mut String, v: Option<u16>) {
    match v {
        Some(n) => {
            let _ = write!(out, "Some({n})");
        }
        None => out.push_str("None"),
    }
}

fn write_opt_i32_json(out: &mut String, v: Option<i32>) {
    match v {
        Some(n) => {
            let _ = write!(out, "{n}");
        }
        None => out.push_str("null"),
    }
}

fn write_opt_i32_ron(out: &mut String, v: Option<i32>) {
    match v {
        Some(n) => {
            let _ = write!(out, "Some({n})");
        }
        None => out.push_str("None"),
    }
}

fn write_view_json(v: &I18nFontFallbackDeltaPatchView, out: &mut String) {
    out.push_str("{\"schema_version\":");
    let _ = write!(out, "{}", v.schema_version);
    out.push_str(",\"view_revision\":");
    let _ = write!(out, "{}", v.view_revision);
    out.push_str(",\"state_digest_blake3\":");
    write_escaped_str(out, &v.state_digest_blake3);
    out.push_str(",\"view_digest_blake3\":");
    write_escaped_str(out, &v.view_digest_blake3);

    out.push_str(",\"summary\":{");
    let _ = write!(
        out,
        "\"total_batches\":{},\"total_entries\":{},\"font_entry_count\":{},\"locale_chain_count\":{},\"script_chain_count\":{},\"locale_fallback_chain_count\":{},\"add_count\":{},\"modify_count\":{},\"remove_count\":{},\"ready_count\":{},\"needs_review_count\":{},\"blocked_count\":{},\"total_blocking_flags\":{},\"total_warning_flags\":{},\"total_info_flags\":{},\"committed_count\":{},\"awaiting_confirmation_count\":{},\"pending_count\":{},\"annotation_count\":{},\"pending_intent_count\":{}",
        v.summary.total_batches,
        v.summary.total_entries,
        v.summary.font_entry_count,
        v.summary.locale_chain_count,
        v.summary.script_chain_count,
        v.summary.locale_fallback_chain_count,
        v.summary.add_count,
        v.summary.modify_count,
        v.summary.remove_count,
        v.summary.ready_count,
        v.summary.needs_review_count,
        v.summary.blocked_count,
        v.summary.total_blocking_flags,
        v.summary.total_warning_flags,
        v.summary.total_info_flags,
        v.summary.committed_count,
        v.summary.awaiting_confirmation_count,
        v.summary.pending_count,
        v.summary.annotation_count,
        v.summary.pending_intent_count,
    );
    out.push('}');

    out.push_str(",\"coverage\":{");
    let _ = write!(
        out,
        "\"warn_coverage_bps\":{},\"evaluated_font_count\":{},\"min_coverage_bps\":{},\"avg_coverage_bps\":{},\"low_coverage_font_count\":{},\"regression_font_count\":{},\"covered_scripts\":[",
        v.coverage.warn_coverage_bps,
        v.coverage.evaluated_font_count,
        v.coverage.min_coverage_bps,
        v.coverage.avg_coverage_bps,
        v.coverage.low_coverage_font_count,
        v.coverage.regression_font_count,
    );
    for (i, s) in v.coverage.covered_scripts.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        write_escaped_str(out, s.as_str());
    }
    out.push_str("],\"uncovered_scripts\":[");
    for (i, s) in v.coverage.uncovered_scripts.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        write_escaped_str(out, s.as_str());
    }
    let _ = write!(
        out,
        "],\"script_coverage_bps\":{},\"per_script\":[",
        v.coverage.script_coverage_bps
    );
    for (i, ps) in v.coverage.per_script.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str("{\"script\":");
        write_escaped_str(out, ps.script.as_str());
        let _ = write!(
            out,
            ",\"font_delta_count\":{},\"script_chain_delta_count\":{},\"min_coverage_bps\":{},\"avg_coverage_bps\":{},\"low_coverage_count\":{},\"blocking_count\":{},\"warning_count\":{}}}",
            ps.font_delta_count,
            ps.script_chain_delta_count,
            ps.min_coverage_bps,
            ps.avg_coverage_bps,
            ps.low_coverage_count,
            ps.blocking_count,
            ps.warning_count,
        );
    }
    out.push_str("]}");

    out.push_str(",\"batches\":[");
    for (i, b) in v.batches.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str("{\"patch_id\":");
        write_escaped_str(out, &b.patch_id);
        let _ = write!(
            out,
            ",\"seq\":{},\"logical_tick\":{},\"author\":",
            b.seq, b.logical_tick
        );
        write_escaped_str(out, &b.author);
        out.push_str(",\"base_baseline_id\":");
        write_escaped_str(out, &b.base_baseline_id);
        let _ = write!(
            out,
            ",\"base_baseline_sequence\":{},\"target_baseline_sequence\":{},\"is_rollback\":{},\"has_approval_token\":{},\"approval_required\":{},\"dual_digest_valid\":{},\"base_baseline_drifted\":{},\"entry_count\":{},\"blocking_entry_count\":{},\"warning_entry_count\":{},\"verdict\":",
            b.base_baseline_sequence,
            b.target_baseline_sequence,
            b.is_rollback,
            b.has_approval_token,
            b.approval_required,
            b.dual_digest_valid,
            b.base_baseline_drifted,
            b.entry_count,
            b.blocking_entry_count,
            b.warning_entry_count,
        );
        write_escaped_str(out, b.verdict.as_str());
        out.push_str(",\"batch_digest_blake3\":");
        write_escaped_str(out, &b.batch_digest_blake3);
        out.push('}');
    }
    out.push(']');

    let _ = write!(
        out,
        ",\"total_filtered_items\":{},\"page_index\":{},\"page_size\":{},\"total_pages\":{},\"items\":[",
        v.total_filtered_items, v.page_index, v.page_size, v.total_pages
    );
    for (i, item) in v.items.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        write_item_json(item, out);
    }
    out.push(']');

    out.push_str(",\"batch_review\":{\"active\":");
    let _ = write!(out, "{}", v.batch_review.active);
    out.push_str(",\"target\":");
    write_opt_str_json(
        out,
        v.batch_review
            .target
            .map(I18nFontFallbackDeltaDisposition::as_str),
    );
    out.push_str(",\"entry_ids\":[");
    for (i, id) in v.batch_review.entry_ids.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        write_escaped_str(out, id);
    }
    out.push_str("],\"confirmation_token\":");
    write_opt_str_json(out, v.batch_review.confirmation_token.as_deref());
    out.push_str(",\"reason\":");
    write_opt_str_json(out, v.batch_review.reason.as_deref());
    out.push('}');

    out.push_str(",\"annotations\":[");
    for (i, ann) in v.annotations.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str("{\"annotation_id\":");
        write_escaped_str(out, &ann.annotation_id);
        out.push_str(",\"entry_id\":");
        write_escaped_str(out, &ann.entry_id);
        out.push_str(",\"author\":");
        write_escaped_str(out, &ann.author);
        out.push_str(",\"body\":");
        write_escaped_str(out, &ann.body);
        let _ = write!(out, ",\"logical_tick\":{}}}", ann.logical_tick);
    }
    out.push_str("]}\n");
}

fn write_item_json(item: &I18nFontFallbackDeltaItemView, out: &mut String) {
    out.push_str("{\"patch_id\":");
    write_escaped_str(out, &item.patch_id);
    let _ = write!(out, ",\"patch_seq\":{},\"entry_id\":", item.patch_seq);
    write_escaped_str(out, &item.entry_id);
    out.push_str(",\"target_kind\":");
    write_escaped_str(out, item.target_kind.as_str());
    out.push_str(",\"op\":");
    write_escaped_str(out, item.op.as_str());
    out.push_str(",\"target_key\":");
    write_escaped_str(out, &item.target_key);
    out.push_str(",\"script\":");
    write_opt_str_json(out, item.script.map(I18nFontFallbackDeltaScript::as_str));
    out.push_str(",\"locale_tag\":");
    write_opt_str_json(out, item.locale_tag.as_deref());
    out.push_str(",\"effective_role\":");
    write_opt_str_json(
        out,
        item.effective_role.map(I18nFontFallbackDeltaRole::as_str),
    );
    out.push_str(",\"before_coverage_bps\":");
    write_opt_u16_json(out, item.before_coverage_bps);
    out.push_str(",\"after_coverage_bps\":");
    write_opt_u16_json(out, item.after_coverage_bps);
    out.push_str(",\"coverage_delta_bps\":");
    write_opt_i32_json(out, item.coverage_delta_bps);
    let _ = write!(
        out,
        ",\"before_chain_len\":{},\"after_chain_len\":{},\"is_protected_target\":{},\"reason\":",
        item.before_chain_len, item.after_chain_len, item.is_protected_target
    );
    write_escaped_str(out, &item.reason);
    out.push_str(",\"max_severity\":");
    write_opt_str_json(
        out,
        item.max_severity
            .map(I18nFontFallbackDeltaRiskSeverity::as_str),
    );
    out.push_str(",\"verdict\":");
    write_escaped_str(out, item.verdict.as_str());

    out.push_str(",\"risk_flags\":[");
    for (i, rf) in item.risk_flags.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str("{\"kind\":");
        write_escaped_str(out, rf.kind.as_str());
        out.push_str(",\"severity\":");
        write_escaped_str(out, rf.severity.as_str());
        out.push_str(",\"message\":");
        write_escaped_str(out, &rf.message);
        out.push('}');
    }
    out.push_str("],\"forward_diff\":[");
    for (i, fd) in item.forward_diff.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        write_diff_line_json(fd, out);
    }
    out.push_str("],\"rollback_preview\":{\"inverse_op\":");
    write_escaped_str(out, item.rollback_preview.inverse_op.as_str());
    out.push_str(",\"restore_summary\":");
    write_escaped_str(out, &item.rollback_preview.restore_summary);
    out.push_str(",\"diff_lines\":[");
    for (i, rd) in item.rollback_preview.diff_lines.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        write_diff_line_json(rd, out);
    }
    out.push_str("],\"diff_digest_blake3\":");
    write_escaped_str(out, &item.rollback_preview.diff_digest_blake3);
    out.push_str("},\"review_state\":{\"phase\":");
    write_escaped_str(out, item.review_state.phase.as_str());
    out.push_str(",\"committed_target\":");
    write_opt_str_json(
        out,
        item.review_state
            .committed_target
            .map(I18nFontFallbackDeltaDisposition::as_str),
    );
    out.push_str(",\"pending_target\":");
    write_opt_str_json(
        out,
        item.review_state
            .pending_target
            .map(I18nFontFallbackDeltaDisposition::as_str),
    );
    out.push_str(",\"confirmation_token\":");
    write_opt_str_json(out, item.review_state.confirmation_token.as_deref());
    out.push_str(",\"reason\":");
    write_opt_str_json(out, item.review_state.reason.as_deref());
    let _ = write!(
        out,
        "}},\"annotation_count\":{},\"item_digest_blake3\":",
        item.annotation_count
    );
    write_escaped_str(out, &item.item_digest_blake3);
    out.push('}');
}

fn write_diff_line_json(d: &I18nFontFallbackDeltaDiffLineView, out: &mut String) {
    out.push_str("{\"field\":");
    write_escaped_str(out, &d.field);
    out.push_str(",\"before\":");
    write_opt_str_json(out, d.before.as_deref());
    out.push_str(",\"after\":");
    write_opt_str_json(out, d.after.as_deref());
    out.push('}');
}

fn write_view_ron(v: &I18nFontFallbackDeltaPatchView, out: &mut String) {
    out.push_str("(schema_version:");
    let _ = write!(out, "{}", v.schema_version);
    out.push_str(",view_revision:");
    let _ = write!(out, "{}", v.view_revision);
    out.push_str(",state_digest_blake3:");
    write_escaped_str(out, &v.state_digest_blake3);
    out.push_str(",view_digest_blake3:");
    write_escaped_str(out, &v.view_digest_blake3);

    out.push_str(",summary:(");
    let _ = write!(
        out,
        "total_batches:{},total_entries:{},font_entry_count:{},locale_chain_count:{},script_chain_count:{},locale_fallback_chain_count:{},add_count:{},modify_count:{},remove_count:{},ready_count:{},needs_review_count:{},blocked_count:{},total_blocking_flags:{},total_warning_flags:{},total_info_flags:{},committed_count:{},awaiting_confirmation_count:{},pending_count:{},annotation_count:{},pending_intent_count:{}",
        v.summary.total_batches,
        v.summary.total_entries,
        v.summary.font_entry_count,
        v.summary.locale_chain_count,
        v.summary.script_chain_count,
        v.summary.locale_fallback_chain_count,
        v.summary.add_count,
        v.summary.modify_count,
        v.summary.remove_count,
        v.summary.ready_count,
        v.summary.needs_review_count,
        v.summary.blocked_count,
        v.summary.total_blocking_flags,
        v.summary.total_warning_flags,
        v.summary.total_info_flags,
        v.summary.committed_count,
        v.summary.awaiting_confirmation_count,
        v.summary.pending_count,
        v.summary.annotation_count,
        v.summary.pending_intent_count,
    );
    out.push(')');

    out.push_str(",coverage:(");
    let _ = write!(
        out,
        "warn_coverage_bps:{},evaluated_font_count:{},min_coverage_bps:{},avg_coverage_bps:{},low_coverage_font_count:{},regression_font_count:{},covered_scripts:[",
        v.coverage.warn_coverage_bps,
        v.coverage.evaluated_font_count,
        v.coverage.min_coverage_bps,
        v.coverage.avg_coverage_bps,
        v.coverage.low_coverage_font_count,
        v.coverage.regression_font_count,
    );
    for (i, s) in v.coverage.covered_scripts.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        write_escaped_str(out, s.as_str());
    }
    out.push_str("],uncovered_scripts:[");
    for (i, s) in v.coverage.uncovered_scripts.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        write_escaped_str(out, s.as_str());
    }
    let _ = write!(
        out,
        "],script_coverage_bps:{},per_script:[",
        v.coverage.script_coverage_bps
    );
    for (i, ps) in v.coverage.per_script.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str("(script:");
        write_escaped_str(out, ps.script.as_str());
        let _ = write!(
            out,
            ",font_delta_count:{},script_chain_delta_count:{},min_coverage_bps:{},avg_coverage_bps:{},low_coverage_count:{},blocking_count:{},warning_count:{})",
            ps.font_delta_count,
            ps.script_chain_delta_count,
            ps.min_coverage_bps,
            ps.avg_coverage_bps,
            ps.low_coverage_count,
            ps.blocking_count,
            ps.warning_count,
        );
    }
    out.push_str("])");

    out.push_str(",batches:[");
    for (i, b) in v.batches.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str("(patch_id:");
        write_escaped_str(out, &b.patch_id);
        let _ = write!(
            out,
            ",seq:{},logical_tick:{},author:",
            b.seq, b.logical_tick
        );
        write_escaped_str(out, &b.author);
        out.push_str(",base_baseline_id:");
        write_escaped_str(out, &b.base_baseline_id);
        let _ = write!(
            out,
            ",base_baseline_sequence:{},target_baseline_sequence:{},is_rollback:{},has_approval_token:{},approval_required:{},dual_digest_valid:{},base_baseline_drifted:{},entry_count:{},blocking_entry_count:{},warning_entry_count:{},verdict:",
            b.base_baseline_sequence,
            b.target_baseline_sequence,
            b.is_rollback,
            b.has_approval_token,
            b.approval_required,
            b.dual_digest_valid,
            b.base_baseline_drifted,
            b.entry_count,
            b.blocking_entry_count,
            b.warning_entry_count,
        );
        write_escaped_str(out, b.verdict.as_str());
        out.push_str(",batch_digest_blake3:");
        write_escaped_str(out, &b.batch_digest_blake3);
        out.push(')');
    }
    out.push(']');

    let _ = write!(
        out,
        ",total_filtered_items:{},page_index:{},page_size:{},total_pages:{},items:[",
        v.total_filtered_items, v.page_index, v.page_size, v.total_pages
    );
    for (i, item) in v.items.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        write_item_ron(item, out);
    }
    out.push(']');

    out.push_str(",batch_review:(active:");
    let _ = write!(out, "{}", v.batch_review.active);
    out.push_str(",target:");
    write_opt_str_ron(
        out,
        v.batch_review
            .target
            .map(I18nFontFallbackDeltaDisposition::as_str),
    );
    out.push_str(",entry_ids:[");
    for (i, id) in v.batch_review.entry_ids.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        write_escaped_str(out, id);
    }
    out.push_str("],confirmation_token:");
    write_opt_str_ron(out, v.batch_review.confirmation_token.as_deref());
    out.push_str(",reason:");
    write_opt_str_ron(out, v.batch_review.reason.as_deref());
    out.push(')');

    out.push_str(",annotations:[");
    for (i, ann) in v.annotations.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str("(annotation_id:");
        write_escaped_str(out, &ann.annotation_id);
        out.push_str(",entry_id:");
        write_escaped_str(out, &ann.entry_id);
        out.push_str(",author:");
        write_escaped_str(out, &ann.author);
        out.push_str(",body:");
        write_escaped_str(out, &ann.body);
        let _ = write!(out, ",logical_tick:{})", ann.logical_tick);
    }
    out.push_str("])\n");
}

fn write_item_ron(item: &I18nFontFallbackDeltaItemView, out: &mut String) {
    out.push_str("(patch_id:");
    write_escaped_str(out, &item.patch_id);
    let _ = write!(out, ",patch_seq:{},entry_id:", item.patch_seq);
    write_escaped_str(out, &item.entry_id);
    out.push_str(",target_kind:");
    write_escaped_str(out, item.target_kind.as_str());
    out.push_str(",op:");
    write_escaped_str(out, item.op.as_str());
    out.push_str(",target_key:");
    write_escaped_str(out, &item.target_key);
    out.push_str(",script:");
    write_opt_str_ron(out, item.script.map(I18nFontFallbackDeltaScript::as_str));
    out.push_str(",locale_tag:");
    write_opt_str_ron(out, item.locale_tag.as_deref());
    out.push_str(",effective_role:");
    write_opt_str_ron(
        out,
        item.effective_role.map(I18nFontFallbackDeltaRole::as_str),
    );
    out.push_str(",before_coverage_bps:");
    write_opt_u16_ron(out, item.before_coverage_bps);
    out.push_str(",after_coverage_bps:");
    write_opt_u16_ron(out, item.after_coverage_bps);
    out.push_str(",coverage_delta_bps:");
    write_opt_i32_ron(out, item.coverage_delta_bps);
    let _ = write!(
        out,
        ",before_chain_len:{},after_chain_len:{},is_protected_target:{},reason:",
        item.before_chain_len, item.after_chain_len, item.is_protected_target
    );
    write_escaped_str(out, &item.reason);
    out.push_str(",max_severity:");
    write_opt_str_ron(
        out,
        item.max_severity
            .map(I18nFontFallbackDeltaRiskSeverity::as_str),
    );
    out.push_str(",verdict:");
    write_escaped_str(out, item.verdict.as_str());

    out.push_str(",risk_flags:[");
    for (i, rf) in item.risk_flags.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str("(kind:");
        write_escaped_str(out, rf.kind.as_str());
        out.push_str(",severity:");
        write_escaped_str(out, rf.severity.as_str());
        out.push_str(",message:");
        write_escaped_str(out, &rf.message);
        out.push(')');
    }
    out.push_str("],forward_diff:[");
    for (i, fd) in item.forward_diff.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        write_diff_line_ron(fd, out);
    }
    out.push_str("],rollback_preview:(inverse_op:");
    write_escaped_str(out, item.rollback_preview.inverse_op.as_str());
    out.push_str(",restore_summary:");
    write_escaped_str(out, &item.rollback_preview.restore_summary);
    out.push_str(",diff_lines:[");
    for (i, rd) in item.rollback_preview.diff_lines.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        write_diff_line_ron(rd, out);
    }
    out.push_str("],diff_digest_blake3:");
    write_escaped_str(out, &item.rollback_preview.diff_digest_blake3);
    out.push_str("),review_state:(phase:");
    write_escaped_str(out, item.review_state.phase.as_str());
    out.push_str(",committed_target:");
    write_opt_str_ron(
        out,
        item.review_state
            .committed_target
            .map(I18nFontFallbackDeltaDisposition::as_str),
    );
    out.push_str(",pending_target:");
    write_opt_str_ron(
        out,
        item.review_state
            .pending_target
            .map(I18nFontFallbackDeltaDisposition::as_str),
    );
    out.push_str(",confirmation_token:");
    write_opt_str_ron(out, item.review_state.confirmation_token.as_deref());
    out.push_str(",reason:");
    write_opt_str_ron(out, item.review_state.reason.as_deref());
    let _ = write!(
        out,
        "),annotation_count:{},item_digest_blake3:",
        item.annotation_count
    );
    write_escaped_str(out, &item.item_digest_blake3);
    out.push(')');
}

fn write_diff_line_ron(d: &I18nFontFallbackDeltaDiffLineView, out: &mut String) {
    out.push_str("(field:");
    write_escaped_str(out, &d.field);
    out.push_str(",before:");
    write_opt_str_ron(out, d.before.as_deref());
    out.push_str(",after:");
    write_opt_str_ron(out, d.after.as_deref());
    out.push(')');
}

// ============================================================================
// Strict JSON & RON Parser (Rejects Floats, Unknown/Duplicate/Missing Fields)
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CodecFormat {
    Json,
    Ron,
}

struct StrictParser<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
    format: CodecFormat,
}

impl<'a> StrictParser<'a> {
    fn new(src: &'a str, format: CodecFormat) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
            format,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn peek(&mut self) -> Option<u8> {
        self.skip_ws();
        self.bytes.get(self.pos).copied()
    }

    fn expect_byte(&mut self, expected: u8) -> Result<(), I18nFontFallbackDeltaCodecError> {
        self.skip_ws();
        match self.bytes.get(self.pos).copied() {
            Some(b) if b == expected => {
                self.pos += 1;
                Ok(())
            }
            other => Err(I18nFontFallbackDeltaCodecError::Syntax {
                offset: self.pos,
                message: format!(
                    "expected `{}` but found {:?}",
                    expected as char,
                    other.map(|c| c as char)
                ),
            }),
        }
    }

    fn expect_eof(&mut self) -> Result<(), I18nFontFallbackDeltaCodecError> {
        self.skip_ws();
        if self.pos == self.bytes.len() {
            Ok(())
        } else {
            Err(I18nFontFallbackDeltaCodecError::Syntax {
                offset: self.pos,
                message: "unexpected trailing tokens".to_string(),
            })
        }
    }

    fn parse_struct<F>(
        &mut self,
        context: &str,
        mut on_field: F,
    ) -> Result<(), I18nFontFallbackDeltaCodecError>
    where
        F: FnMut(&mut Self, &str) -> Result<(), I18nFontFallbackDeltaCodecError>,
    {
        let (open, close) = match self.format {
            CodecFormat::Json => (b'{', b'}'),
            CodecFormat::Ron => (b'(', b')'),
        };
        self.expect_byte(open)?;
        let mut seen = BTreeSet::new();
        if self.peek() == Some(close) {
            self.pos += 1;
            return Ok(());
        }
        loop {
            let field = match self.format {
                CodecFormat::Json => self.parse_string()?,
                CodecFormat::Ron => self.parse_ident()?,
            };
            if !seen.insert(field.clone()) {
                return Err(I18nFontFallbackDeltaCodecError::DuplicateField {
                    context: context.to_string(),
                    field,
                });
            }
            self.expect_byte(b':')?;
            on_field(self, &field)?;
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                    if self.format == CodecFormat::Ron && self.peek() == Some(close) {
                        self.pos += 1;
                        return Ok(());
                    }
                }
                Some(b) if b == close => {
                    self.pos += 1;
                    return Ok(());
                }
                _ => {
                    return Err(I18nFontFallbackDeltaCodecError::Syntax {
                        offset: self.pos,
                        message: format!("expected `,` or `{}` in {context}", close as char),
                    });
                }
            }
        }
    }

    fn parse_array<T, F>(
        &mut self,
        mut parse_elem: F,
    ) -> Result<Vec<T>, I18nFontFallbackDeltaCodecError>
    where
        F: FnMut(&mut Self) -> Result<T, I18nFontFallbackDeltaCodecError>,
    {
        self.expect_byte(b'[')?;
        let mut out = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(out);
        }
        loop {
            out.push(parse_elem(self)?);
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                    if self.format == CodecFormat::Ron && self.peek() == Some(b']') {
                        self.pos += 1;
                        return Ok(out);
                    }
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(out);
                }
                _ => {
                    return Err(I18nFontFallbackDeltaCodecError::Syntax {
                        offset: self.pos,
                        message: "expected `,` or `]` in array".to_string(),
                    });
                }
            }
        }
    }

    fn parse_ident(&mut self) -> Result<String, I18nFontFallbackDeltaCodecError> {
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
            return Err(I18nFontFallbackDeltaCodecError::Syntax {
                offset: self.pos,
                message: "expected identifier".to_string(),
            });
        }
        Ok(self.src[start..self.pos].to_string())
    }

    fn parse_string(&mut self) -> Result<String, I18nFontFallbackDeltaCodecError> {
        self.expect_byte(b'"')?;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                self.pos += 1;
                let esc = *self.bytes.get(self.pos).ok_or_else(|| {
                    I18nFontFallbackDeltaCodecError::Syntax {
                        offset: self.pos,
                        message: "unterminated escape".to_string(),
                    }
                })?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        if self.pos + 4 > self.bytes.len() {
                            return Err(I18nFontFallbackDeltaCodecError::Syntax {
                                offset: self.pos,
                                message: "incomplete \\u escape".to_string(),
                            });
                        }
                        let hex = &self.src[self.pos..self.pos + 4];
                        let code = u32::from_str_radix(hex, 16).map_err(|_| {
                            I18nFontFallbackDeltaCodecError::Syntax {
                                offset: self.pos,
                                message: "invalid \\u hex escape".to_string(),
                            }
                        })?;
                        let ch = char::from_u32(code).ok_or_else(|| {
                            I18nFontFallbackDeltaCodecError::Syntax {
                                offset: self.pos,
                                message: "invalid unicode scalar".to_string(),
                            }
                        })?;
                        out.push(ch);
                        self.pos += 4;
                    }
                    _ => {
                        return Err(I18nFontFallbackDeltaCodecError::Syntax {
                            offset: self.pos,
                            message: "unsupported escape sequence".to_string(),
                        });
                    }
                }
            } else {
                let ch = self.src[self.pos..].chars().next().ok_or_else(|| {
                    I18nFontFallbackDeltaCodecError::Syntax {
                        offset: self.pos,
                        message: "unexpected EOF in string".to_string(),
                    }
                })?;
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err(I18nFontFallbackDeltaCodecError::Syntax {
            offset: self.pos,
            message: "unterminated string literal".to_string(),
        })
    }

    fn parse_bool(&mut self) -> Result<bool, I18nFontFallbackDeltaCodecError> {
        self.skip_ws();
        if self.src[self.pos..].starts_with("true") {
            self.pos += 4;
            Ok(true)
        } else if self.src[self.pos..].starts_with("false") {
            self.pos += 5;
            Ok(false)
        } else {
            Err(I18nFontFallbackDeltaCodecError::Syntax {
                offset: self.pos,
                message: "expected boolean".to_string(),
            })
        }
    }

    fn parse_int_token(
        &mut self,
        allow_negative: bool,
    ) -> Result<&'a str, I18nFontFallbackDeltaCodecError> {
        self.skip_ws();
        let start = self.pos;
        if allow_negative && self.bytes.get(self.pos) == Some(&b'-') {
            self.pos += 1;
        }
        let digits_start = self.pos;
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
            self.pos += 1;
        }
        if self.pos == digits_start {
            return Err(I18nFontFallbackDeltaCodecError::Syntax {
                offset: start,
                message: "expected integer literal".to_string(),
            });
        }
        if matches!(self.bytes.get(self.pos), Some(b'.' | b'e' | b'E')) {
            return Err(I18nFontFallbackDeltaCodecError::FloatNotAllowed { offset: start });
        }
        Ok(&self.src[start..self.pos])
    }

    fn parse_u64(&mut self) -> Result<u64, I18nFontFallbackDeltaCodecError> {
        let start = self.pos;
        let tok = self.parse_int_token(false)?;
        tok.parse::<u64>()
            .map_err(|_| I18nFontFallbackDeltaCodecError::Syntax {
                offset: start,
                message: format!("invalid u64 `{tok}`"),
            })
    }

    fn parse_u32(&mut self) -> Result<u32, I18nFontFallbackDeltaCodecError> {
        let start = self.pos;
        let tok = self.parse_int_token(false)?;
        tok.parse::<u32>()
            .map_err(|_| I18nFontFallbackDeltaCodecError::Syntax {
                offset: start,
                message: format!("invalid u32 `{tok}`"),
            })
    }

    fn parse_u16(&mut self) -> Result<u16, I18nFontFallbackDeltaCodecError> {
        let start = self.pos;
        let tok = self.parse_int_token(false)?;
        tok.parse::<u16>()
            .map_err(|_| I18nFontFallbackDeltaCodecError::Syntax {
                offset: start,
                message: format!("invalid u16 `{tok}`"),
            })
    }

    fn parse_usize(&mut self) -> Result<usize, I18nFontFallbackDeltaCodecError> {
        let start = self.pos;
        let tok = self.parse_int_token(false)?;
        tok.parse::<usize>()
            .map_err(|_| I18nFontFallbackDeltaCodecError::Syntax {
                offset: start,
                message: format!("invalid usize `{tok}`"),
            })
    }

    fn parse_i32(&mut self) -> Result<i32, I18nFontFallbackDeltaCodecError> {
        let start = self.pos;
        let tok = self.parse_int_token(true)?;
        tok.parse::<i32>()
            .map_err(|_| I18nFontFallbackDeltaCodecError::Syntax {
                offset: start,
                message: format!("invalid i32 `{tok}`"),
            })
    }

    fn parse_opt<T, F>(
        &mut self,
        mut parse_inner: F,
    ) -> Result<Option<T>, I18nFontFallbackDeltaCodecError>
    where
        F: FnMut(&mut Self) -> Result<T, I18nFontFallbackDeltaCodecError>,
    {
        self.skip_ws();
        match self.format {
            CodecFormat::Json => {
                if self.src[self.pos..].starts_with("null") {
                    self.pos += 4;
                    Ok(None)
                } else {
                    Ok(Some(parse_inner(self)?))
                }
            }
            CodecFormat::Ron => {
                if self.src[self.pos..].starts_with("None") {
                    self.pos += 4;
                    Ok(None)
                } else if self.src[self.pos..].starts_with("Some") {
                    self.pos += 4;
                    self.expect_byte(b'(')?;
                    let val = parse_inner(self)?;
                    self.expect_byte(b')')?;
                    Ok(Some(val))
                } else {
                    Err(I18nFontFallbackDeltaCodecError::Syntax {
                        offset: self.pos,
                        message: "expected `Some(...)` or `None`".to_string(),
                    })
                }
            }
        }
    }

    fn parse_view(
        &mut self,
    ) -> Result<I18nFontFallbackDeltaPatchView, I18nFontFallbackDeltaCodecError> {
        let ctx = "I18nFontFallbackDeltaPatchView";
        let mut schema_version = None;
        let mut view_revision = None;
        let mut state_digest_blake3 = None;
        let mut view_digest_blake3 = None;
        let mut summary = None;
        let mut coverage = None;
        let mut batches = None;
        let mut total_filtered_items = None;
        let mut page_index = None;
        let mut page_size = None;
        let mut total_pages = None;
        let mut items = None;
        let mut batch_review = None;
        let mut annotations = None;

        self.parse_struct(ctx, |p, field| {
            match field {
                "schema_version" => schema_version = Some(p.parse_u32()?),
                "view_revision" => view_revision = Some(p.parse_u64()?),
                "state_digest_blake3" => state_digest_blake3 = Some(p.parse_string()?),
                "view_digest_blake3" => view_digest_blake3 = Some(p.parse_string()?),
                "summary" => summary = Some(p.parse_summary()?),
                "coverage" => coverage = Some(p.parse_coverage()?),
                "batches" => batches = Some(p.parse_array(Self::parse_batch)?),
                "total_filtered_items" => total_filtered_items = Some(p.parse_usize()?),
                "page_index" => page_index = Some(p.parse_usize()?),
                "page_size" => page_size = Some(p.parse_usize()?),
                "total_pages" => total_pages = Some(p.parse_usize()?),
                "items" => items = Some(p.parse_array(Self::parse_item)?),
                "batch_review" => batch_review = Some(p.parse_batch_review()?),
                "annotations" => annotations = Some(p.parse_array(Self::parse_annotation)?),
                other => {
                    return Err(I18nFontFallbackDeltaCodecError::UnknownField {
                        context: ctx.to_string(),
                        field: other.to_string(),
                    });
                }
            }
            Ok(())
        })?;

        Ok(I18nFontFallbackDeltaPatchView {
            schema_version: req(ctx, "schema_version", schema_version)?,
            view_revision: req(ctx, "view_revision", view_revision)?,
            state_digest_blake3: req(ctx, "state_digest_blake3", state_digest_blake3)?,
            view_digest_blake3: req(ctx, "view_digest_blake3", view_digest_blake3)?,
            summary: req(ctx, "summary", summary)?,
            coverage: req(ctx, "coverage", coverage)?,
            batches: req(ctx, "batches", batches)?,
            total_filtered_items: req(ctx, "total_filtered_items", total_filtered_items)?,
            page_index: req(ctx, "page_index", page_index)?,
            page_size: req(ctx, "page_size", page_size)?,
            total_pages: req(ctx, "total_pages", total_pages)?,
            items: req(ctx, "items", items)?,
            batch_review: req(ctx, "batch_review", batch_review)?,
            annotations: req(ctx, "annotations", annotations)?,
        })
    }

    fn parse_summary(
        &mut self,
    ) -> Result<I18nFontFallbackDeltaPatchSummary, I18nFontFallbackDeltaCodecError> {
        let ctx = "I18nFontFallbackDeltaPatchSummary";
        let mut total_batches = None;
        let mut total_entries = None;
        let mut font_entry_count = None;
        let mut locale_chain_count = None;
        let mut script_chain_count = None;
        let mut locale_fallback_chain_count = None;
        let mut add_count = None;
        let mut modify_count = None;
        let mut remove_count = None;
        let mut ready_count = None;
        let mut needs_review_count = None;
        let mut blocked_count = None;
        let mut total_blocking_flags = None;
        let mut total_warning_flags = None;
        let mut total_info_flags = None;
        let mut committed_count = None;
        let mut awaiting_confirmation_count = None;
        let mut pending_count = None;
        let mut annotation_count = None;
        let mut pending_intent_count = None;

        self.parse_struct(ctx, |p, field| {
            match field {
                "total_batches" => total_batches = Some(p.parse_usize()?),
                "total_entries" => total_entries = Some(p.parse_usize()?),
                "font_entry_count" => font_entry_count = Some(p.parse_usize()?),
                "locale_chain_count" => locale_chain_count = Some(p.parse_usize()?),
                "script_chain_count" => script_chain_count = Some(p.parse_usize()?),
                "locale_fallback_chain_count" => {
                    locale_fallback_chain_count = Some(p.parse_usize()?)
                }
                "add_count" => add_count = Some(p.parse_usize()?),
                "modify_count" => modify_count = Some(p.parse_usize()?),
                "remove_count" => remove_count = Some(p.parse_usize()?),
                "ready_count" => ready_count = Some(p.parse_usize()?),
                "needs_review_count" => needs_review_count = Some(p.parse_usize()?),
                "blocked_count" => blocked_count = Some(p.parse_usize()?),
                "total_blocking_flags" => total_blocking_flags = Some(p.parse_usize()?),
                "total_warning_flags" => total_warning_flags = Some(p.parse_usize()?),
                "total_info_flags" => total_info_flags = Some(p.parse_usize()?),
                "committed_count" => committed_count = Some(p.parse_usize()?),
                "awaiting_confirmation_count" => {
                    awaiting_confirmation_count = Some(p.parse_usize()?)
                }
                "pending_count" => pending_count = Some(p.parse_usize()?),
                "annotation_count" => annotation_count = Some(p.parse_usize()?),
                "pending_intent_count" => pending_intent_count = Some(p.parse_usize()?),
                other => {
                    return Err(I18nFontFallbackDeltaCodecError::UnknownField {
                        context: ctx.to_string(),
                        field: other.to_string(),
                    });
                }
            }
            Ok(())
        })?;

        Ok(I18nFontFallbackDeltaPatchSummary {
            total_batches: req(ctx, "total_batches", total_batches)?,
            total_entries: req(ctx, "total_entries", total_entries)?,
            font_entry_count: req(ctx, "font_entry_count", font_entry_count)?,
            locale_chain_count: req(ctx, "locale_chain_count", locale_chain_count)?,
            script_chain_count: req(ctx, "script_chain_count", script_chain_count)?,
            locale_fallback_chain_count: req(
                ctx,
                "locale_fallback_chain_count",
                locale_fallback_chain_count,
            )?,
            add_count: req(ctx, "add_count", add_count)?,
            modify_count: req(ctx, "modify_count", modify_count)?,
            remove_count: req(ctx, "remove_count", remove_count)?,
            ready_count: req(ctx, "ready_count", ready_count)?,
            needs_review_count: req(ctx, "needs_review_count", needs_review_count)?,
            blocked_count: req(ctx, "blocked_count", blocked_count)?,
            total_blocking_flags: req(ctx, "total_blocking_flags", total_blocking_flags)?,
            total_warning_flags: req(ctx, "total_warning_flags", total_warning_flags)?,
            total_info_flags: req(ctx, "total_info_flags", total_info_flags)?,
            committed_count: req(ctx, "committed_count", committed_count)?,
            awaiting_confirmation_count: req(
                ctx,
                "awaiting_confirmation_count",
                awaiting_confirmation_count,
            )?,
            pending_count: req(ctx, "pending_count", pending_count)?,
            annotation_count: req(ctx, "annotation_count", annotation_count)?,
            pending_intent_count: req(ctx, "pending_intent_count", pending_intent_count)?,
        })
    }

    fn parse_coverage(
        &mut self,
    ) -> Result<I18nFontFallbackDeltaCoverageSummary, I18nFontFallbackDeltaCodecError> {
        let ctx = "I18nFontFallbackDeltaCoverageSummary";
        let mut warn_coverage_bps = None;
        let mut evaluated_font_count = None;
        let mut min_coverage_bps = None;
        let mut avg_coverage_bps = None;
        let mut low_coverage_font_count = None;
        let mut regression_font_count = None;
        let mut covered_scripts = None;
        let mut uncovered_scripts = None;
        let mut script_coverage_bps = None;
        let mut per_script = None;

        self.parse_struct(ctx, |p, field| {
            match field {
                "warn_coverage_bps" => warn_coverage_bps = Some(p.parse_u16()?),
                "evaluated_font_count" => evaluated_font_count = Some(p.parse_usize()?),
                "min_coverage_bps" => min_coverage_bps = Some(p.parse_u16()?),
                "avg_coverage_bps" => avg_coverage_bps = Some(p.parse_u16()?),
                "low_coverage_font_count" => low_coverage_font_count = Some(p.parse_usize()?),
                "regression_font_count" => regression_font_count = Some(p.parse_usize()?),
                "covered_scripts" => {
                    covered_scripts = Some(p.parse_array(|p| parse_script(p, "covered_scripts"))?);
                }
                "uncovered_scripts" => {
                    uncovered_scripts =
                        Some(p.parse_array(|p| parse_script(p, "uncovered_scripts"))?);
                }
                "script_coverage_bps" => script_coverage_bps = Some(p.parse_u16()?),
                "per_script" => per_script = Some(p.parse_array(Self::parse_script_coverage)?),
                other => {
                    return Err(I18nFontFallbackDeltaCodecError::UnknownField {
                        context: ctx.to_string(),
                        field: other.to_string(),
                    });
                }
            }
            Ok(())
        })?;

        Ok(I18nFontFallbackDeltaCoverageSummary {
            warn_coverage_bps: req(ctx, "warn_coverage_bps", warn_coverage_bps)?,
            evaluated_font_count: req(ctx, "evaluated_font_count", evaluated_font_count)?,
            min_coverage_bps: req(ctx, "min_coverage_bps", min_coverage_bps)?,
            avg_coverage_bps: req(ctx, "avg_coverage_bps", avg_coverage_bps)?,
            low_coverage_font_count: req(ctx, "low_coverage_font_count", low_coverage_font_count)?,
            regression_font_count: req(ctx, "regression_font_count", regression_font_count)?,
            covered_scripts: req(ctx, "covered_scripts", covered_scripts)?,
            uncovered_scripts: req(ctx, "uncovered_scripts", uncovered_scripts)?,
            script_coverage_bps: req(ctx, "script_coverage_bps", script_coverage_bps)?,
            per_script: req(ctx, "per_script", per_script)?,
        })
    }

    fn parse_script_coverage(
        &mut self,
    ) -> Result<I18nFontFallbackDeltaScriptCoverageView, I18nFontFallbackDeltaCodecError> {
        let ctx = "I18nFontFallbackDeltaScriptCoverageView";
        let mut script = None;
        let mut font_delta_count = None;
        let mut script_chain_delta_count = None;
        let mut min_coverage_bps = None;
        let mut avg_coverage_bps = None;
        let mut low_coverage_count = None;
        let mut blocking_count = None;
        let mut warning_count = None;

        self.parse_struct(ctx, |p, field| {
            match field {
                "script" => script = Some(parse_script(p, "script")?),
                "font_delta_count" => font_delta_count = Some(p.parse_usize()?),
                "script_chain_delta_count" => script_chain_delta_count = Some(p.parse_usize()?),
                "min_coverage_bps" => min_coverage_bps = Some(p.parse_u16()?),
                "avg_coverage_bps" => avg_coverage_bps = Some(p.parse_u16()?),
                "low_coverage_count" => low_coverage_count = Some(p.parse_usize()?),
                "blocking_count" => blocking_count = Some(p.parse_usize()?),
                "warning_count" => warning_count = Some(p.parse_usize()?),
                other => {
                    return Err(I18nFontFallbackDeltaCodecError::UnknownField {
                        context: ctx.to_string(),
                        field: other.to_string(),
                    });
                }
            }
            Ok(())
        })?;

        Ok(I18nFontFallbackDeltaScriptCoverageView {
            script: req(ctx, "script", script)?,
            font_delta_count: req(ctx, "font_delta_count", font_delta_count)?,
            script_chain_delta_count: req(
                ctx,
                "script_chain_delta_count",
                script_chain_delta_count,
            )?,
            min_coverage_bps: req(ctx, "min_coverage_bps", min_coverage_bps)?,
            avg_coverage_bps: req(ctx, "avg_coverage_bps", avg_coverage_bps)?,
            low_coverage_count: req(ctx, "low_coverage_count", low_coverage_count)?,
            blocking_count: req(ctx, "blocking_count", blocking_count)?,
            warning_count: req(ctx, "warning_count", warning_count)?,
        })
    }

    fn parse_batch(
        &mut self,
    ) -> Result<I18nFontFallbackDeltaBatchView, I18nFontFallbackDeltaCodecError> {
        let ctx = "I18nFontFallbackDeltaBatchView";
        let mut patch_id = None;
        let mut seq = None;
        let mut logical_tick = None;
        let mut author = None;
        let mut base_baseline_id = None;
        let mut base_baseline_sequence = None;
        let mut target_baseline_sequence = None;
        let mut is_rollback = None;
        let mut has_approval_token = None;
        let mut approval_required = None;
        let mut dual_digest_valid = None;
        let mut base_baseline_drifted = None;
        let mut entry_count = None;
        let mut blocking_entry_count = None;
        let mut warning_entry_count = None;
        let mut verdict = None;
        let mut batch_digest_blake3 = None;

        self.parse_struct(ctx, |p, field| {
            match field {
                "patch_id" => patch_id = Some(p.parse_string()?),
                "seq" => seq = Some(p.parse_u64()?),
                "logical_tick" => logical_tick = Some(p.parse_u64()?),
                "author" => author = Some(p.parse_string()?),
                "base_baseline_id" => base_baseline_id = Some(p.parse_string()?),
                "base_baseline_sequence" => base_baseline_sequence = Some(p.parse_u64()?),
                "target_baseline_sequence" => target_baseline_sequence = Some(p.parse_u64()?),
                "is_rollback" => is_rollback = Some(p.parse_bool()?),
                "has_approval_token" => has_approval_token = Some(p.parse_bool()?),
                "approval_required" => approval_required = Some(p.parse_bool()?),
                "dual_digest_valid" => dual_digest_valid = Some(p.parse_bool()?),
                "base_baseline_drifted" => base_baseline_drifted = Some(p.parse_bool()?),
                "entry_count" => entry_count = Some(p.parse_usize()?),
                "blocking_entry_count" => blocking_entry_count = Some(p.parse_usize()?),
                "warning_entry_count" => warning_entry_count = Some(p.parse_usize()?),
                "verdict" => {
                    let raw = p.parse_string()?;
                    verdict = Some(
                        I18nFontFallbackDeltaReviewVerdict::from_str_strict(&raw).ok_or_else(
                            || I18nFontFallbackDeltaCodecError::InvalidEnumValue {
                                field: "verdict".to_string(),
                                value: raw,
                            },
                        )?,
                    );
                }
                "batch_digest_blake3" => batch_digest_blake3 = Some(p.parse_string()?),
                other => {
                    return Err(I18nFontFallbackDeltaCodecError::UnknownField {
                        context: ctx.to_string(),
                        field: other.to_string(),
                    });
                }
            }
            Ok(())
        })?;

        Ok(I18nFontFallbackDeltaBatchView {
            patch_id: req(ctx, "patch_id", patch_id)?,
            seq: req(ctx, "seq", seq)?,
            logical_tick: req(ctx, "logical_tick", logical_tick)?,
            author: req(ctx, "author", author)?,
            base_baseline_id: req(ctx, "base_baseline_id", base_baseline_id)?,
            base_baseline_sequence: req(ctx, "base_baseline_sequence", base_baseline_sequence)?,
            target_baseline_sequence: req(
                ctx,
                "target_baseline_sequence",
                target_baseline_sequence,
            )?,
            is_rollback: req(ctx, "is_rollback", is_rollback)?,
            has_approval_token: req(ctx, "has_approval_token", has_approval_token)?,
            approval_required: req(ctx, "approval_required", approval_required)?,
            dual_digest_valid: req(ctx, "dual_digest_valid", dual_digest_valid)?,
            base_baseline_drifted: req(ctx, "base_baseline_drifted", base_baseline_drifted)?,
            entry_count: req(ctx, "entry_count", entry_count)?,
            blocking_entry_count: req(ctx, "blocking_entry_count", blocking_entry_count)?,
            warning_entry_count: req(ctx, "warning_entry_count", warning_entry_count)?,
            verdict: req(ctx, "verdict", verdict)?,
            batch_digest_blake3: req(ctx, "batch_digest_blake3", batch_digest_blake3)?,
        })
    }

    fn parse_item(
        &mut self,
    ) -> Result<I18nFontFallbackDeltaItemView, I18nFontFallbackDeltaCodecError> {
        let ctx = "I18nFontFallbackDeltaItemView";
        let mut patch_id = None;
        let mut patch_seq = None;
        let mut entry_id = None;
        let mut target_kind = None;
        let mut op = None;
        let mut target_key = None;
        let mut script = None;
        let mut locale_tag = None;
        let mut effective_role = None;
        let mut before_coverage_bps = None;
        let mut after_coverage_bps = None;
        let mut coverage_delta_bps = None;
        let mut before_chain_len = None;
        let mut after_chain_len = None;
        let mut is_protected_target = None;
        let mut reason = None;
        let mut max_severity = None;
        let mut verdict = None;
        let mut risk_flags = None;
        let mut forward_diff = None;
        let mut rollback_preview = None;
        let mut review_state = None;
        let mut annotation_count = None;
        let mut item_digest_blake3 = None;

        self.parse_struct(ctx, |p, field| {
            match field {
                "patch_id" => patch_id = Some(p.parse_string()?),
                "patch_seq" => patch_seq = Some(p.parse_u64()?),
                "entry_id" => entry_id = Some(p.parse_string()?),
                "target_kind" => {
                    let raw = p.parse_string()?;
                    target_kind = Some(
                        I18nFontFallbackDeltaTargetKind::from_str_strict(&raw).ok_or_else(
                            || I18nFontFallbackDeltaCodecError::InvalidEnumValue {
                                field: "target_kind".to_string(),
                                value: raw,
                            },
                        )?,
                    );
                }
                "op" => {
                    let raw = p.parse_string()?;
                    op = Some(
                        I18nFontFallbackDeltaOpKind::from_str_strict(&raw).ok_or_else(|| {
                            I18nFontFallbackDeltaCodecError::InvalidEnumValue {
                                field: "op".to_string(),
                                value: raw,
                            }
                        })?,
                    );
                }
                "target_key" => target_key = Some(p.parse_string()?),
                "script" => script = Some(p.parse_opt(|p| parse_script(p, "script"))?),
                "locale_tag" => locale_tag = Some(p.parse_opt(Self::parse_string)?),
                "effective_role" => {
                    effective_role = Some(p.parse_opt(|p| {
                        let raw = p.parse_string()?;
                        I18nFontFallbackDeltaRole::from_str_strict(&raw).ok_or_else(|| {
                            I18nFontFallbackDeltaCodecError::InvalidEnumValue {
                                field: "effective_role".to_string(),
                                value: raw,
                            }
                        })
                    })?);
                }
                "before_coverage_bps" => before_coverage_bps = Some(p.parse_opt(Self::parse_u16)?),
                "after_coverage_bps" => after_coverage_bps = Some(p.parse_opt(Self::parse_u16)?),
                "coverage_delta_bps" => coverage_delta_bps = Some(p.parse_opt(Self::parse_i32)?),
                "before_chain_len" => before_chain_len = Some(p.parse_usize()?),
                "after_chain_len" => after_chain_len = Some(p.parse_usize()?),
                "is_protected_target" => is_protected_target = Some(p.parse_bool()?),
                "reason" => reason = Some(p.parse_string()?),
                "max_severity" => {
                    max_severity = Some(p.parse_opt(|p| {
                        let raw = p.parse_string()?;
                        I18nFontFallbackDeltaRiskSeverity::from_str_strict(&raw).ok_or_else(|| {
                            I18nFontFallbackDeltaCodecError::InvalidEnumValue {
                                field: "max_severity".to_string(),
                                value: raw,
                            }
                        })
                    })?);
                }
                "verdict" => {
                    let raw = p.parse_string()?;
                    verdict = Some(
                        I18nFontFallbackDeltaReviewVerdict::from_str_strict(&raw).ok_or_else(
                            || I18nFontFallbackDeltaCodecError::InvalidEnumValue {
                                field: "verdict".to_string(),
                                value: raw,
                            },
                        )?,
                    );
                }
                "risk_flags" => risk_flags = Some(p.parse_array(Self::parse_risk_flag)?),
                "forward_diff" => forward_diff = Some(p.parse_array(Self::parse_diff_line)?),
                "rollback_preview" => rollback_preview = Some(p.parse_rollback_preview()?),
                "review_state" => review_state = Some(p.parse_review_state()?),
                "annotation_count" => annotation_count = Some(p.parse_usize()?),
                "item_digest_blake3" => item_digest_blake3 = Some(p.parse_string()?),
                other => {
                    return Err(I18nFontFallbackDeltaCodecError::UnknownField {
                        context: ctx.to_string(),
                        field: other.to_string(),
                    });
                }
            }
            Ok(())
        })?;

        Ok(I18nFontFallbackDeltaItemView {
            patch_id: req(ctx, "patch_id", patch_id)?,
            patch_seq: req(ctx, "patch_seq", patch_seq)?,
            entry_id: req(ctx, "entry_id", entry_id)?,
            target_kind: req(ctx, "target_kind", target_kind)?,
            op: req(ctx, "op", op)?,
            target_key: req(ctx, "target_key", target_key)?,
            script: req(ctx, "script", script)?,
            locale_tag: req(ctx, "locale_tag", locale_tag)?,
            effective_role: req(ctx, "effective_role", effective_role)?,
            before_coverage_bps: req(ctx, "before_coverage_bps", before_coverage_bps)?,
            after_coverage_bps: req(ctx, "after_coverage_bps", after_coverage_bps)?,
            coverage_delta_bps: req(ctx, "coverage_delta_bps", coverage_delta_bps)?,
            before_chain_len: req(ctx, "before_chain_len", before_chain_len)?,
            after_chain_len: req(ctx, "after_chain_len", after_chain_len)?,
            is_protected_target: req(ctx, "is_protected_target", is_protected_target)?,
            reason: req(ctx, "reason", reason)?,
            max_severity: req(ctx, "max_severity", max_severity)?,
            verdict: req(ctx, "verdict", verdict)?,
            risk_flags: req(ctx, "risk_flags", risk_flags)?,
            forward_diff: req(ctx, "forward_diff", forward_diff)?,
            rollback_preview: req(ctx, "rollback_preview", rollback_preview)?,
            review_state: req(ctx, "review_state", review_state)?,
            annotation_count: req(ctx, "annotation_count", annotation_count)?,
            item_digest_blake3: req(ctx, "item_digest_blake3", item_digest_blake3)?,
        })
    }

    fn parse_risk_flag(
        &mut self,
    ) -> Result<I18nFontFallbackDeltaRiskFlagView, I18nFontFallbackDeltaCodecError> {
        let ctx = "I18nFontFallbackDeltaRiskFlagView";
        let mut kind = None;
        let mut severity = None;
        let mut message = None;

        self.parse_struct(ctx, |p, field| {
            match field {
                "kind" => {
                    let raw = p.parse_string()?;
                    kind = Some(
                        I18nFontFallbackDeltaRiskKind::from_str_strict(&raw).ok_or_else(|| {
                            I18nFontFallbackDeltaCodecError::InvalidEnumValue {
                                field: "kind".to_string(),
                                value: raw,
                            }
                        })?,
                    );
                }
                "severity" => {
                    let raw = p.parse_string()?;
                    severity = Some(
                        I18nFontFallbackDeltaRiskSeverity::from_str_strict(&raw).ok_or_else(
                            || I18nFontFallbackDeltaCodecError::InvalidEnumValue {
                                field: "severity".to_string(),
                                value: raw,
                            },
                        )?,
                    );
                }
                "message" => message = Some(p.parse_string()?),
                other => {
                    return Err(I18nFontFallbackDeltaCodecError::UnknownField {
                        context: ctx.to_string(),
                        field: other.to_string(),
                    });
                }
            }
            Ok(())
        })?;

        Ok(I18nFontFallbackDeltaRiskFlagView {
            kind: req(ctx, "kind", kind)?,
            severity: req(ctx, "severity", severity)?,
            message: req(ctx, "message", message)?,
        })
    }

    fn parse_diff_line(
        &mut self,
    ) -> Result<I18nFontFallbackDeltaDiffLineView, I18nFontFallbackDeltaCodecError> {
        let ctx = "I18nFontFallbackDeltaDiffLineView";
        let mut field_name = None;
        let mut before = None;
        let mut after = None;

        self.parse_struct(ctx, |p, field| {
            match field {
                "field" => field_name = Some(p.parse_string()?),
                "before" => before = Some(p.parse_opt(Self::parse_string)?),
                "after" => after = Some(p.parse_opt(Self::parse_string)?),
                other => {
                    return Err(I18nFontFallbackDeltaCodecError::UnknownField {
                        context: ctx.to_string(),
                        field: other.to_string(),
                    });
                }
            }
            Ok(())
        })?;

        Ok(I18nFontFallbackDeltaDiffLineView {
            field: req(ctx, "field", field_name)?,
            before: req(ctx, "before", before)?,
            after: req(ctx, "after", after)?,
        })
    }

    fn parse_rollback_preview(
        &mut self,
    ) -> Result<I18nFontFallbackDeltaRollbackPreviewView, I18nFontFallbackDeltaCodecError> {
        let ctx = "I18nFontFallbackDeltaRollbackPreviewView";
        let mut inverse_op = None;
        let mut restore_summary = None;
        let mut diff_lines = None;
        let mut diff_digest_blake3 = None;

        self.parse_struct(ctx, |p, field| {
            match field {
                "inverse_op" => {
                    let raw = p.parse_string()?;
                    inverse_op = Some(
                        I18nFontFallbackDeltaOpKind::from_str_strict(&raw).ok_or_else(|| {
                            I18nFontFallbackDeltaCodecError::InvalidEnumValue {
                                field: "inverse_op".to_string(),
                                value: raw,
                            }
                        })?,
                    );
                }
                "restore_summary" => restore_summary = Some(p.parse_string()?),
                "diff_lines" => diff_lines = Some(p.parse_array(Self::parse_diff_line)?),
                "diff_digest_blake3" => diff_digest_blake3 = Some(p.parse_string()?),
                other => {
                    return Err(I18nFontFallbackDeltaCodecError::UnknownField {
                        context: ctx.to_string(),
                        field: other.to_string(),
                    });
                }
            }
            Ok(())
        })?;

        Ok(I18nFontFallbackDeltaRollbackPreviewView {
            inverse_op: req(ctx, "inverse_op", inverse_op)?,
            restore_summary: req(ctx, "restore_summary", restore_summary)?,
            diff_lines: req(ctx, "diff_lines", diff_lines)?,
            diff_digest_blake3: req(ctx, "diff_digest_blake3", diff_digest_blake3)?,
        })
    }

    fn parse_review_state(
        &mut self,
    ) -> Result<I18nFontFallbackDeltaReviewStateView, I18nFontFallbackDeltaCodecError> {
        let ctx = "I18nFontFallbackDeltaReviewStateView";
        let mut phase = None;
        let mut committed_target = None;
        let mut pending_target = None;
        let mut confirmation_token = None;
        let mut reason = None;

        self.parse_struct(ctx, |p, field| {
            match field {
                "phase" => {
                    let raw = p.parse_string()?;
                    phase = Some(
                        I18nFontFallbackDeltaReviewPhase::from_str_strict(&raw).ok_or_else(
                            || I18nFontFallbackDeltaCodecError::InvalidEnumValue {
                                field: "phase".to_string(),
                                value: raw,
                            },
                        )?,
                    );
                }
                "committed_target" => {
                    committed_target =
                        Some(p.parse_opt(|p| parse_disposition(p, "committed_target"))?);
                }
                "pending_target" => {
                    pending_target = Some(p.parse_opt(|p| parse_disposition(p, "pending_target"))?);
                }
                "confirmation_token" => confirmation_token = Some(p.parse_opt(Self::parse_string)?),
                "reason" => reason = Some(p.parse_opt(Self::parse_string)?),
                other => {
                    return Err(I18nFontFallbackDeltaCodecError::UnknownField {
                        context: ctx.to_string(),
                        field: other.to_string(),
                    });
                }
            }
            Ok(())
        })?;

        Ok(I18nFontFallbackDeltaReviewStateView {
            phase: req(ctx, "phase", phase)?,
            committed_target: req(ctx, "committed_target", committed_target)?,
            pending_target: req(ctx, "pending_target", pending_target)?,
            confirmation_token: req(ctx, "confirmation_token", confirmation_token)?,
            reason: req(ctx, "reason", reason)?,
        })
    }

    fn parse_batch_review(
        &mut self,
    ) -> Result<I18nFontFallbackDeltaBatchReviewStateView, I18nFontFallbackDeltaCodecError> {
        let ctx = "I18nFontFallbackDeltaBatchReviewStateView";
        let mut active = None;
        let mut target = None;
        let mut entry_ids = None;
        let mut confirmation_token = None;
        let mut reason = None;

        self.parse_struct(ctx, |p, field| {
            match field {
                "active" => active = Some(p.parse_bool()?),
                "target" => target = Some(p.parse_opt(|p| parse_disposition(p, "target"))?),
                "entry_ids" => entry_ids = Some(p.parse_array(Self::parse_string)?),
                "confirmation_token" => confirmation_token = Some(p.parse_opt(Self::parse_string)?),
                "reason" => reason = Some(p.parse_opt(Self::parse_string)?),
                other => {
                    return Err(I18nFontFallbackDeltaCodecError::UnknownField {
                        context: ctx.to_string(),
                        field: other.to_string(),
                    });
                }
            }
            Ok(())
        })?;

        Ok(I18nFontFallbackDeltaBatchReviewStateView {
            active: req(ctx, "active", active)?,
            target: req(ctx, "target", target)?,
            entry_ids: req(ctx, "entry_ids", entry_ids)?,
            confirmation_token: req(ctx, "confirmation_token", confirmation_token)?,
            reason: req(ctx, "reason", reason)?,
        })
    }

    fn parse_annotation(
        &mut self,
    ) -> Result<I18nFontFallbackDeltaAnnotationView, I18nFontFallbackDeltaCodecError> {
        let ctx = "I18nFontFallbackDeltaAnnotationView";
        let mut annotation_id = None;
        let mut entry_id = None;
        let mut author = None;
        let mut body = None;
        let mut logical_tick = None;

        self.parse_struct(ctx, |p, field| {
            match field {
                "annotation_id" => annotation_id = Some(p.parse_string()?),
                "entry_id" => entry_id = Some(p.parse_string()?),
                "author" => author = Some(p.parse_string()?),
                "body" => body = Some(p.parse_string()?),
                "logical_tick" => logical_tick = Some(p.parse_u64()?),
                other => {
                    return Err(I18nFontFallbackDeltaCodecError::UnknownField {
                        context: ctx.to_string(),
                        field: other.to_string(),
                    });
                }
            }
            Ok(())
        })?;

        Ok(I18nFontFallbackDeltaAnnotationView {
            annotation_id: req(ctx, "annotation_id", annotation_id)?,
            entry_id: req(ctx, "entry_id", entry_id)?,
            author: req(ctx, "author", author)?,
            body: req(ctx, "body", body)?,
            logical_tick: req(ctx, "logical_tick", logical_tick)?,
        })
    }
}

fn parse_script(
    p: &mut StrictParser<'_>,
    field: &str,
) -> Result<I18nFontFallbackDeltaScript, I18nFontFallbackDeltaCodecError> {
    let raw = p.parse_string()?;
    I18nFontFallbackDeltaScript::from_str_strict(&raw).ok_or_else(|| {
        I18nFontFallbackDeltaCodecError::InvalidEnumValue {
            field: field.to_string(),
            value: raw,
        }
    })
}

fn parse_disposition(
    p: &mut StrictParser<'_>,
    field: &str,
) -> Result<I18nFontFallbackDeltaDisposition, I18nFontFallbackDeltaCodecError> {
    let raw = p.parse_string()?;
    I18nFontFallbackDeltaDisposition::from_str_strict(&raw).ok_or_else(|| {
        I18nFontFallbackDeltaCodecError::InvalidEnumValue {
            field: field.to_string(),
            value: raw,
        }
    })
}

fn req<T>(
    context: &str,
    field: &str,
    value: Option<T>,
) -> Result<T, I18nFontFallbackDeltaCodecError> {
    value.ok_or_else(|| I18nFontFallbackDeltaCodecError::MissingField {
        context: context.to_string(),
        field: field.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex64(ch: char) -> String {
        std::iter::repeat_n(ch, 64).collect()
    }

    fn sample_batch(patch_id: &str, seq: u64) -> I18nFontFallbackDeltaBatchInput {
        I18nFontFallbackDeltaBatchInput {
            patch_id: patch_id.to_string(),
            seq,
            logical_tick: 100 + seq,
            author: "loc-lead".to_string(),
            base_baseline_id: "base-v1".to_string(),
            base_baseline_sequence: seq.saturating_sub(1),
            base_baseline_blake3_hex: hex64('a'),
            current_baseline_blake3_hex: Some(hex64('a')),
            target_baseline_sequence: seq,
            target_default_locale: Some("zh-CN".to_string()),
            target_default_fallback_font_id: Some("noto-sans-cjk".to_string()),
            target_global_fallbacks: Some(vec!["noto-sans-cjk".to_string()]),
            rollback_of_seq: None,
            rollback_of_patch_id: None,
            parent_state_chain_blake3_hex: hex64('0'),
            content_blake3_hex: hex64('b'),
            expected_content_blake3_hex: Some(hex64('b')),
            state_chain_blake3_hex: hex64('c'),
            expected_state_chain_blake3_hex: Some(hex64('c')),
            approval_token_id: Some("appr-001".to_string()),
            approval_reviewer: Some("qa-reviewer".to_string()),
            approval_required: true,
            tags: vec!["cjk".to_string(), "release".to_string()],
            notes: "add CJK fallback font".to_string(),
        }
    }

    fn sample_font_entry(entry_id: &str, cov_bps: u16) -> I18nFontFallbackDeltaEntryInput {
        I18nFontFallbackDeltaEntryInput {
            patch_id: "patch-001".to_string(),
            entry_id: entry_id.to_string(),
            target_kind: I18nFontFallbackDeltaTargetKind::FontEntry,
            op: I18nFontFallbackDeltaOpKind::Add,
            target_key: "noto-sans-sc".to_string(),
            script: Some(I18nFontFallbackDeltaScript::HanSimplified),
            locale_tag: Some("zh-CN".to_string()),
            before_font: None,
            after_font: Some(I18nFontFallbackDeltaFontSpec {
                family_name: "Noto Sans SC".to_string(),
                asset_virtual_path: "fonts/noto_sans_sc.ttf".to_string(),
                role: I18nFontFallbackDeltaRole::ScriptFallback,
                weight_class: 400,
                italic: false,
                size_adjust_bps: 10_000,
                scripts: vec![I18nFontFallbackDeltaScript::HanSimplified],
                locales: vec!["zh-CN".to_string()],
                min_coverage_bps: cov_bps,
                font_blake3_hex: hex64('d'),
            }),
            before_chain: Vec::new(),
            after_chain: Vec::new(),
            reason: "improve simplified chinese coverage".to_string(),
            is_protected_target: false,
        }
    }

    #[test]
    fn unit_order_independent_projection_and_strict_roundtrip() {
        let b1 = sample_batch("patch-001", 1);
        let e1 = sample_font_entry("font:noto-sans-sc", 9_800);
        let e2 = I18nFontFallbackDeltaEntryInput {
            patch_id: "patch-001".to_string(),
            entry_id: "script:han_simplified".to_string(),
            target_kind: I18nFontFallbackDeltaTargetKind::ScriptChain,
            op: I18nFontFallbackDeltaOpKind::Modify,
            target_key: "han_simplified".to_string(),
            script: Some(I18nFontFallbackDeltaScript::HanSimplified),
            locale_tag: None,
            before_font: None,
            after_font: None,
            before_chain: vec!["fallback-old".to_string()],
            after_chain: vec!["noto-sans-sc".to_string(), "fallback-old".to_string()],
            reason: "prepend Noto Sans SC".to_string(),
            is_protected_target: false,
        };

        let vm_a = I18nFontFallbackDeltaPatchViewModel::new(
            vec![b1.clone()],
            vec![e1.clone(), e2.clone()],
        );
        let vm_b = I18nFontFallbackDeltaPatchViewModel::new(vec![b1], vec![e2, e1]);

        let view_a = vm_a.project(
            &I18nFontFallbackDeltaFilter::default(),
            I18nFontFallbackDeltaSortOrder::default(),
            I18nFontFallbackDeltaPagination::default(),
        );
        let view_b = vm_b.project(
            &I18nFontFallbackDeltaFilter::default(),
            I18nFontFallbackDeltaSortOrder::default(),
            I18nFontFallbackDeltaPagination::default(),
        );
        assert_eq!(view_a, view_b);
        assert_eq!(view_a.coverage.min_coverage_bps, 9_800);
        assert_eq!(view_a.summary.ready_count, 2);

        let json = format_i18n_font_fallback_delta_patch_view_json(&view_a);
        let parsed_json = parse_i18n_font_fallback_delta_patch_view_json_strict(&json)
            .expect("strict JSON roundtrip");
        assert_eq!(parsed_json, view_a);

        let ron = format_i18n_font_fallback_delta_patch_view_ron(&view_a);
        let parsed_ron = parse_i18n_font_fallback_delta_patch_view_ron_strict(&ron)
            .expect("strict RON roundtrip");
        assert_eq!(parsed_ron, view_a);
    }

    #[test]
    fn unit_strict_parser_rejects_tamper_and_float() {
        let vm = I18nFontFallbackDeltaPatchViewModel::new(
            vec![sample_batch("patch-001", 1)],
            vec![sample_font_entry("font:noto-sans-sc", 9_800)],
        );
        let view = vm.project(
            &I18nFontFallbackDeltaFilter::default(),
            I18nFontFallbackDeltaSortOrder::default(),
            I18nFontFallbackDeltaPagination::default(),
        );
        let json = format_i18n_font_fallback_delta_patch_view_json(&view);
        let tampered = json.replacen("\"ready_count\":1", "\"ready_count\":2", 1);
        assert!(matches!(
            parse_i18n_font_fallback_delta_patch_view_json_strict(&tampered),
            Err(I18nFontFallbackDeltaCodecError::ViewDigestMismatch { .. })
        ));

        let with_float = json.replacen("\"view_revision\":1", "\"view_revision\":1.5", 1);
        assert!(matches!(
            parse_i18n_font_fallback_delta_patch_view_json_strict(&with_float),
            Err(I18nFontFallbackDeltaCodecError::FloatNotAllowed { .. })
        ));
    }
}
