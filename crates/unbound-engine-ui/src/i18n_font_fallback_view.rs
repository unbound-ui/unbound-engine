//! 多语言字体回退链与缺字诊断审阅无头视图模型（Spec #297）。
//!
//! 本模块面向 UI 层提供纯无头、零外部依赖、跨平台字节级确定性的多语言字体回退链审阅视图模型与两阶段切换确认状态机：
//! - 投影各 Locale 的主字体与回退链层级、文字体系（Script）覆盖率（纯整数万分比 bps）、缺字/豆腐块诊断（告警/阻断）、回退深度与环路/断链校验状态；
//! - 支持按 Locale、文字体系、健康状态、最低风险等级、缺字命中与关键词多维确定性筛选与多种稳定排序，保证任意输入顺序产生逐字节一致的状态、条目、差异与视图 BLAKE3 摘要；
//! - 实现 `Idle -> Previewed -> AwaitingConfirmation -> Applied / Pinned / Rejected / Cancelled` 两阶段审阅确认状态机与域隔离 BLAKE3 确认令牌核验，强制拦截存在断链、循环回退、空链或主文字体系阻断缺字的方案放行（`Apply`），同时允许回退固定（`Pin`）或拒绝（`Reject`）；
//! - 提供基线与目标回退链的差异对比预览，以及带 `*_into(&mut String)` 缓冲复用的只读规范化 LF 结尾 JSON/RON 导出与严格往返校验。

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};

use unbound_engine_core::{Blake3Hasher, hash_to_hex, hex_to_hash};

use crate::i18n_locale_switch_view::normalize_locale_tag_canonical;

/// 多语言字体回退链审阅视图快照的 Schema 版本号。
pub const I18N_FONT_FALLBACK_VIEW_SCHEMA_VERSION: u32 = 1;

/// 字形覆盖率满覆盖（100.00%）对应的万分比（bps）常量。
pub const I18N_FONT_FALLBACK_FULL_COVERAGE_BPS: u32 = 10_000;

/// 主文字体系覆盖率默认告警阈值（98.00% = 9800 bps）。
pub const I18N_FONT_FALLBACK_DEFAULT_WARN_COVERAGE_BPS: u32 = 9_800;

/// 视图模型原始状态 BLAKE3 摘要域隔离前缀。
pub const I18N_FONT_FALLBACK_STATE_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-ui::i18n-font-fallback-state-v1";

/// 视图快照整体 BLAKE3 摘要域隔离前缀。
pub const I18N_FONT_FALLBACK_VIEW_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-ui::i18n-font-fallback-view-v1";

/// 单条字体回退链投影条目 BLAKE3 摘要域隔离前缀。
pub const I18N_FONT_FALLBACK_ITEM_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-ui::i18n-font-fallback-item-v1";

/// 基线与目标回退链差异对比预览 BLAKE3 摘要域隔离前缀。
pub const I18N_FONT_FALLBACK_DIFF_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-ui::i18n-font-fallback-diff-v1";

/// 两阶段回退链切换确认令牌 BLAKE3 域隔离前缀。
pub const I18N_FONT_FALLBACK_TOKEN_DOMAIN: &[u8] =
    b"unbound-engine-ui::i18n-font-fallback-token-v1";

/// 多语言字体覆盖的文字体系（Script）分类。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FontScriptKind {
    /// 拉丁字母体系。
    Latin,
    /// 中日韩统一表意文字体系。
    Cjk,
    /// 日文假名体系（平假名/片假名）。
    Kana,
    /// 韩文谚文体系。
    Hangul,
    /// 西里尔字母体系。
    Cyrillic,
    /// 阿拉伯文字体系。
    Arabic,
    /// 希伯来文字体系。
    Hebrew,
    /// 天城文体系。
    Devanagari,
    /// 泰文体系。
    Thai,
    /// 通用符号与标点体系。
    Symbol,
    /// 表情符号（Emoji）体系。
    Emoji,
}

impl FontScriptKind {
    /// 返回规范化静态标识字符串。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Latin => "latin",
            Self::Cjk => "cjk",
            Self::Kana => "kana",
            Self::Hangul => "hangul",
            Self::Cyrillic => "cyrillic",
            Self::Arabic => "arabic",
            Self::Hebrew => "hebrew",
            Self::Devanagari => "devanagari",
            Self::Thai => "thai",
            Self::Symbol => "symbol",
            Self::Emoji => "emoji",
        }
    }

    /// 严格从规范化标识字符串解析文字体系。
    #[must_use]
    pub fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "latin" => Some(Self::Latin),
            "cjk" => Some(Self::Cjk),
            "kana" => Some(Self::Kana),
            "hangul" => Some(Self::Hangul),
            "cyrillic" => Some(Self::Cyrillic),
            "arabic" => Some(Self::Arabic),
            "hebrew" => Some(Self::Hebrew),
            "devanagari" => Some(Self::Devanagari),
            "thai" => Some(Self::Thai),
            "symbol" => Some(Self::Symbol),
            "emoji" => Some(Self::Emoji),
            _ => None,
        }
    }
}

/// 字体回退链结构校验状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FontChainValidationStatus {
    /// 回退链完整无环、无断链且深度在阈值内。
    Valid,
    /// 回退链深度超过允许上限（非阻断告警）。
    DepthExceeded,
    /// 存在不可用字体或悬空后继引用（断链，阻断放行）。
    BrokenLink,
    /// 存在循环回退或重复字体节点（环路，阻断放行）。
    CycleDetected,
    /// 回退链为空（阻断放行）。
    EmptyChain,
}

impl FontChainValidationStatus {
    /// 返回该结构状态是否阻断放行。
    #[must_use]
    pub const fn is_blocking(self) -> bool {
        matches!(
            self,
            Self::BrokenLink | Self::CycleDetected | Self::EmptyChain
        )
    }

    /// 返回规范化静态标识字符串。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Valid => "valid",
            Self::DepthExceeded => "depth_exceeded",
            Self::BrokenLink => "broken_link",
            Self::CycleDetected => "cycle_detected",
            Self::EmptyChain => "empty_chain",
        }
    }

    /// 严格从规范化标识字符串解析结构校验状态。
    #[must_use]
    pub fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "valid" => Some(Self::Valid),
            "depth_exceeded" => Some(Self::DepthExceeded),
            "broken_link" => Some(Self::BrokenLink),
            "cycle_detected" => Some(Self::CycleDetected),
            "empty_chain" => Some(Self::EmptyChain),
            _ => None,
        }
    }
}

/// 缺字/豆腐块诊断严重度。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MissingGlyphSeverity {
    /// 告警级缺字（例如生僻字或次要符号缺失）。
    Warning,
    /// 阻断级缺字（例如主文字体系核心字形缺失导致豆腐块）。
    Blocker,
}

impl MissingGlyphSeverity {
    /// 返回规范化静态标识字符串。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Warning => "warning",
            Self::Blocker => "blocker",
        }
    }

    /// 严格从规范化标识字符串解析缺字诊断严重度。
    #[must_use]
    pub fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "warning" => Some(Self::Warning),
            "blocker" => Some(Self::Blocker),
            _ => None,
        }
    }
}

/// 字体回退链综合健康状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FontFallbackHealthStatus {
    /// 健康：无断链、无环路、无缺字告警且覆盖率达标。
    Healthy,
    /// 降级告警：允许放行，但存在非阻断缺字、超深回退或覆盖率低于告警线。
    DegradedWithWarnings,
    /// 阻断：存在断链、循环回退、空链或主文字体系阻断缺字，禁止直接放行。
    Blocked,
}

impl FontFallbackHealthStatus {
    /// 返回规范化静态标识字符串。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::DegradedWithWarnings => "degraded_with_warnings",
            Self::Blocked => "blocked",
        }
    }

    /// 严格从规范化标识字符串解析综合健康状态。
    #[must_use]
    pub fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "healthy" => Some(Self::Healthy),
            "degraded_with_warnings" => Some(Self::DegradedWithWarnings),
            "blocked" => Some(Self::Blocked),
            _ => None,
        }
    }
}

/// 字体回退链综合风险分级。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FontFallbackRiskLevel {
    /// 低风险（健康无缺字）。
    Low,
    /// 中风险（含非阻断缺字告警、覆盖率偏低或回退深度超限）。
    Medium,
    /// 高风险（存在阻断级缺字或主文字体系阻断）。
    High,
    /// 严重风险（存在回退环路、断链或空链）。
    Critical,
}

impl FontFallbackRiskLevel {
    /// 返回用于排序和阈值过滤的数值等级（越大越严重）。
    #[must_use]
    pub const fn severity_rank(self) -> u8 {
        match self {
            Self::Low => 0,
            Self::Medium => 1,
            Self::High => 2,
            Self::Critical => 3,
        }
    }

    /// 返回规范化静态标识字符串。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    /// 严格从规范化标识字符串解析风险分级。
    #[must_use]
    pub fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "low" => Some(Self::Low),
            "medium" => Some(Self::Medium),
            "high" => Some(Self::High),
            "critical" => Some(Self::Critical),
            _ => None,
        }
    }
}

/// 两阶段回退链审阅处置目标动作。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FontFallbackDispositionTarget {
    /// 应用切换为目标回退链方案（受断链、环路、空链与主文字体系阻断缺字强制拦截）。
    Apply,
    /// 固定当前回退基线防止自动漂移（允许在风险方案上执行）。
    Pin,
    /// 拒绝该回退链变更方案（允许在风险方案上执行）。
    Reject,
}

impl FontFallbackDispositionTarget {
    /// 返回规范化静态标识字符串。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Apply => "apply",
            Self::Pin => "pin",
            Self::Reject => "reject",
        }
    }

    /// 严格从规范化标识字符串解析处置目标动作。
    #[must_use]
    pub fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "apply" => Some(Self::Apply),
            "pin" => Some(Self::Pin),
            "reject" => Some(Self::Reject),
            _ => None,
        }
    }
}

/// 两阶段回退链审阅与切换确认状态机阶段。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FontFallbackReviewPhase {
    /// 空闲态，尚未发起审阅切换。
    Idle,
    /// 已预览目标回退链切换影响，等待进入二次确认。
    Previewed,
    /// 已生成确定性 BLAKE3 确认令牌，等待显式提交确认。
    AwaitingConfirmation,
    /// 已确认应用切换。
    Applied,
    /// 已确认固定回退基线。
    Pinned,
    /// 已确认拒绝方案。
    Rejected,
    /// 审阅流程已取消。
    Cancelled,
}

impl FontFallbackReviewPhase {
    /// 返回规范化静态标识字符串。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Previewed => "previewed",
            Self::AwaitingConfirmation => "awaiting_confirmation",
            Self::Applied => "applied",
            Self::Pinned => "pinned",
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
            "awaiting_confirmation" => Some(Self::AwaitingConfirmation),
            "applied" => Some(Self::Applied),
            "pinned" => Some(Self::Pinned),
            "rejected" => Some(Self::Rejected),
            "cancelled" => Some(Self::Cancelled),
            _ => None,
        }
    }
}

/// 单级字体回退节点输入与视图结构。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FontFallbackHopView {
    /// 字体节点唯一标识（如 `font.noto_sans_sc`）。
    pub font_id: String,
    /// 字体家族展示名。
    pub family_name: String,
    /// 字体资源逻辑路径。
    pub asset_path: String,
    /// 字体资源内容 BLAKE3 摘要（64 位小写十六进制）。
    pub font_digest_blake3: String,
    /// 该级字体资源当前是否可用（`false` 视为断链）。
    pub available: bool,
    /// 可选显式后继回退字体 ID（用于环路与断链图校验）。
    pub next_font_id: Option<String>,
    /// 该字体覆盖的文字体系集合（规范化去重升序）。
    pub supported_scripts: Vec<FontScriptKind>,
}

/// 单个文字体系（Script）的覆盖率输入结构。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FontScriptCoverageInput {
    /// 文字体系分类。
    pub script: FontScriptKind,
    /// 是否为当前 Locale 的主文字体系。
    pub is_primary_script: bool,
    /// 已覆盖字形数量。
    pub covered_glyphs: u32,
    /// 需求总字形数量。
    pub required_glyphs: u32,
}

/// 单个文字体系（Script）的覆盖率投影视图（纯整数万分比 bps，零浮点）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FontScriptCoverageView {
    /// 文字体系分类。
    pub script: FontScriptKind,
    /// 是否为当前 Locale 的主文字体系。
    pub is_primary_script: bool,
    /// 已覆盖字形数量。
    pub covered_glyphs: u32,
    /// 需求总字形数量。
    pub required_glyphs: u32,
    /// 缺失字形数量（`required_glyphs.saturating_sub(covered_glyphs)`）。
    pub missing_glyphs: u32,
    /// 字形覆盖率（万分比 bps，10000 = 100.00%，零浮点）。
    pub coverage_bps: u32,
}

impl FontScriptCoverageView {
    /// 从原始覆盖与需求字形计数构造规范化覆盖率视图。
    #[must_use]
    pub fn from_raw(
        script: FontScriptKind,
        is_primary_script: bool,
        covered_glyphs: u32,
        required_glyphs: u32,
    ) -> Self {
        let clamped_covered = covered_glyphs.min(required_glyphs);
        let missing_glyphs = required_glyphs.saturating_sub(clamped_covered);
        let coverage_bps = compute_script_coverage_bps(clamped_covered, required_glyphs);
        Self {
            script,
            is_primary_script,
            covered_glyphs: clamped_covered,
            required_glyphs,
            missing_glyphs,
            coverage_bps,
        }
    }
}

/// 使用纯整数算术计算文字体系覆盖率（万分比 bps，10000 = 100.00%，零浮点）。
#[must_use]
pub fn compute_script_coverage_bps(covered: u32, required: u32) -> u32 {
    if required == 0 {
        return I18N_FONT_FALLBACK_FULL_COVERAGE_BPS;
    }
    let clamped = covered.min(required);
    let scaled = u64::from(clamped).saturating_mul(u64::from(I18N_FONT_FALLBACK_FULL_COVERAGE_BPS))
        / u64::from(required);
    u32::try_from(scaled).unwrap_or(I18N_FONT_FALLBACK_FULL_COVERAGE_BPS)
}

/// 单条缺字/豆腐块诊断条目。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct MissingGlyphDiagnosticView {
    /// 结构化诊断码（如 `E_FONT_TOFU_PRIMARY_CJK`）。
    pub code: String,
    /// 诊断严重度（告警/阻断）。
    pub severity: MissingGlyphSeverity,
    /// 命中的文字体系。
    pub script: FontScriptKind,
    /// 是否命中当前 Locale 的主文字体系。
    pub is_primary_script_hit: bool,
    /// 缺字样本 Unicode 码点十六进制标识（如 `U+4E2D`）。
    pub sample_codepoint_hex: String,
    /// 关联的本地化键或 UI 槽位上下文。
    pub context_key: String,
    /// 诊断详情说明。
    pub detail: String,
}

/// 单条 Locale 字体回退链方案的视图模型输入结构。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nFontFallbackChainInput {
    /// 回退链方案唯一标识（如 `chain.zh-hans.v2`）。
    pub chain_id: String,
    /// BCP-47 语言标签（构建时自动规范化）。
    pub locale_tag: String,
    /// 字体配置方案版本号（如 `2.1.0`）。
    pub profile_version: String,
    /// 主字体节点 ID。
    pub primary_font_id: String,
    /// 允许的最大回退链深度（超过时标记为 `DepthExceeded`）。
    pub max_allowed_depth: u16,
    /// 回退链层级节点列表（从主字体开始的有序层级或显式 `next_font_id` 链接图）。
    pub hops: Vec<FontFallbackHopView>,
    /// 各文字体系字形覆盖率统计。
    pub script_coverages: Vec<FontScriptCoverageInput>,
    /// 缺字/豆腐块诊断列表。
    pub diagnostics: Vec<MissingGlyphDiagnosticView>,
    /// 附加标签列表。
    pub tags: Vec<String>,
}

/// 单条 Locale 字体回退链的只读投影视图条目。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nFontFallbackItemView {
    /// 回退链方案唯一标识。
    pub chain_id: String,
    /// 规范化 BCP-47 语言标签。
    pub locale_tag: String,
    /// 字体配置方案版本号。
    pub profile_version: String,
    /// 主字体节点 ID。
    pub primary_font_id: String,
    /// 解析后的回退链实际深度。
    pub fallback_depth: u16,
    /// 允许的最大回退链深度。
    pub max_allowed_depth: u16,
    /// 回退链结构校验状态。
    pub validation_status: FontChainValidationStatus,
    /// 是否存在断链（不可用节点或悬空后继）。
    pub has_broken_link: bool,
    /// 是否检测到循环回退或重复字体节点。
    pub has_cycle: bool,
    /// 是否超过最大回退深度。
    pub depth_exceeded: bool,
    /// 是否存在主文字体系阻断级缺字。
    pub primary_script_blocked: bool,
    /// 全部文字体系中的最低覆盖率（bps）。
    pub min_coverage_bps: u32,
    /// 主文字体系中的最低覆盖率（bps）。
    pub primary_script_coverage_bps: u32,
    /// 累计缺失字形总数。
    pub total_missing_glyphs: u32,
    /// 告警级缺字诊断数。
    pub warning_count: u32,
    /// 阻断级缺字诊断数。
    pub blocker_count: u32,
    /// 综合健康状态。
    pub health_status: FontFallbackHealthStatus,
    /// 综合风险分级。
    pub risk_level: FontFallbackRiskLevel,
    /// 回退链层级节点列表。
    pub hops: Vec<FontFallbackHopView>,
    /// 规范化按文字体系排序后的覆盖率列表。
    pub script_coverages: Vec<FontScriptCoverageView>,
    /// 规范化排序去重后的缺字诊断列表。
    pub diagnostics: Vec<MissingGlyphDiagnosticView>,
    /// 规范化去重升序后的标签列表。
    pub tags: Vec<String>,
    /// 是否允许通过 `Apply` 放行切换。
    pub apply_allowed: bool,
    /// 若禁止 `Apply` 放行，列出全部强制拦截原因码。
    pub apply_block_reasons: Vec<String>,
    /// 该回退链最近一次已确认提交的处置结果（若存在）。
    pub committed_disposition: Option<FontFallbackDispositionTarget>,
    /// 条目域隔离 BLAKE3 摘要（64 位小写十六进制）。
    pub item_digest_blake3: String,
}

/// 字体回退链审阅列表多维确定性筛选条件。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct I18nFontFallbackFilter {
    /// 按规范化语言标签筛选。
    pub locale_tag: Option<String>,
    /// 按命中的文字体系筛选。
    pub script: Option<FontScriptKind>,
    /// 按综合健康状态筛选。
    pub health_status: Option<FontFallbackHealthStatus>,
    /// 按最低风险分级筛选（包含该级别及更高风险）。
    pub min_risk_level: Option<FontFallbackRiskLevel>,
    /// 仅保留存在缺字或豆腐块诊断的回退链。
    pub missing_glyph_only: bool,
    /// 关键词过滤（ASCII 大小写不敏感匹配方案 ID、Locale、版本、字体、诊断与标签）。
    pub keyword: String,
}

/// 字体回退链审阅列表确定性排序策略。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum I18nFontFallbackSortOrder {
    /// 默认：风险分级降序，其次按方案 ID 字典序升序。
    #[default]
    RiskDescThenIdAsc,
    /// 按方案 ID 字典序升序。
    IdAsc,
    /// 按规范化 Locale 升序，其次按方案 ID 升序。
    LocaleAscThenIdAsc,
    /// 按最低文字体系覆盖率升序（最严重缺字优先），其次按方案 ID 升序。
    MinCoverageAscThenIdAsc,
    /// 按缺字总数降序，其次按阻断诊断数降序，最后按方案 ID 升序。
    MissingGlyphDescThenIdAsc,
    /// 按回退链深度降序，其次按方案 ID 升序。
    FallbackDepthDescThenIdAsc,
}

impl I18nFontFallbackSortOrder {
    /// 返回规范化静态标识字符串。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RiskDescThenIdAsc => "risk_desc_then_id_asc",
            Self::IdAsc => "id_asc",
            Self::LocaleAscThenIdAsc => "locale_asc_then_id_asc",
            Self::MinCoverageAscThenIdAsc => "min_coverage_asc_then_id_asc",
            Self::MissingGlyphDescThenIdAsc => "missing_glyph_desc_then_id_asc",
            Self::FallbackDepthDescThenIdAsc => "fallback_depth_desc_then_id_asc",
        }
    }

    /// 严格从规范化标识字符串解析排序策略。
    #[must_use]
    pub fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "risk_desc_then_id_asc" => Some(Self::RiskDescThenIdAsc),
            "id_asc" => Some(Self::IdAsc),
            "locale_asc_then_id_asc" => Some(Self::LocaleAscThenIdAsc),
            "min_coverage_asc_then_id_asc" => Some(Self::MinCoverageAscThenIdAsc),
            "missing_glyph_desc_then_id_asc" => Some(Self::MissingGlyphDescThenIdAsc),
            "fallback_depth_desc_then_id_asc" => Some(Self::FallbackDepthDescThenIdAsc),
            _ => None,
        }
    }
}

/// 两阶段回退链审阅与切换确认状态机对外投影。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FontFallbackReviewStateView {
    /// 当前审阅状态机阶段。
    pub phase: FontFallbackReviewPhase,
    /// 当前正在审阅处置的目标回退链方案 ID。
    pub target_chain_id: Option<String>,
    /// 当前目标处置动作。
    pub target_disposition: Option<FontFallbackDispositionTarget>,
    /// 进入 `AwaitingConfirmation` 时颁发的确定性 BLAKE3 确认令牌。
    pub confirmation_token: Option<String>,
    /// 审阅人填写的切换或拦截说明。
    pub reason: Option<String>,
    /// 当前目标方案是否触发 `Apply` 强制拦截。
    pub apply_blocked: bool,
    /// 强制拦截原因码列表。
    pub block_reasons: Vec<String>,
}

impl Default for FontFallbackReviewStateView {
    fn default() -> Self {
        Self {
            phase: FontFallbackReviewPhase::Idle,
            target_chain_id: None,
            target_disposition: None,
            confirmation_token: None,
            reason: None,
            apply_blocked: false,
            block_reasons: Vec::new(),
        }
    }
}

/// 基线与目标回退链方案的差异对比预览视图。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nFontFallbackDiffView {
    /// 基线回退链方案 ID。
    pub baseline_chain_id: String,
    /// 目标回退链方案 ID。
    pub target_chain_id: String,
    /// Locale 是否发生变化。
    pub locale_changed: bool,
    /// 配置版本号是否发生变化。
    pub profile_version_changed: bool,
    /// 主字体 ID 是否发生变化。
    pub primary_font_changed: bool,
    /// 回退链结构校验状态是否发生变化。
    pub validation_status_changed: bool,
    /// 回退链深度变化量（目标 - 基线）。
    pub fallback_depth_delta: i32,
    /// 最低文字体系覆盖率变化量（目标 - 基线，bps）。
    pub min_coverage_bps_delta: i32,
    /// 主文字体系覆盖率变化量（目标 - 基线，bps）。
    pub primary_coverage_bps_delta: i32,
    /// 缺失字形总数变化量（目标 - 基线）。
    pub total_missing_glyphs_delta: i32,
    /// 告警级缺字诊断数变化量（目标 - 基线）。
    pub warning_count_delta: i32,
    /// 阻断级缺字诊断数变化量（目标 - 基线）。
    pub blocker_count_delta: i32,
    /// 目标方案新增的字体节点 ID（规范化升序）。
    pub added_font_ids: Vec<String>,
    /// 较基线移除的字体节点 ID（规范化升序）。
    pub removed_font_ids: Vec<String>,
    /// 目标方案新增覆盖的文字体系（规范化枚举序）。
    pub added_scripts: Vec<FontScriptKind>,
    /// 较基线移除覆盖的文字体系（规范化枚举序）。
    pub removed_scripts: Vec<FontScriptKind>,
    /// 目标方案新增的缺字诊断码（规范化升序）。
    pub added_diagnostic_codes: Vec<String>,
    /// 较基线消除的缺字诊断码（规范化升序）。
    pub removed_diagnostic_codes: Vec<String>,
    /// 目标方案新增的标签（规范化升序）。
    pub added_tags: Vec<String>,
    /// 较基线移除的标签（规范化升序）。
    pub removed_tags: Vec<String>,
    /// 差异视图域隔离 BLAKE3 摘要（64 位小写十六进制）。
    pub diff_digest_blake3: String,
}

/// 审阅面板顶部汇总统计指标。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct I18nFontFallbackSummary {
    /// 回退链方案总数。
    pub total_count: u32,
    /// 当前筛选条件下可见方案数。
    pub visible_count: u32,
    /// 健康方案数。
    pub healthy_count: u32,
    /// 含告警降级方案数。
    pub degraded_count: u32,
    /// 被阻断方案数。
    pub blocked_count: u32,
    /// 存在断链的方案数。
    pub broken_link_count: u32,
    /// 存在环路的方案数。
    pub cycle_count: u32,
    /// 存在主文字体系阻断缺字的方案数。
    pub primary_script_blocked_count: u32,
    /// 存在任意缺字/豆腐块诊断的方案数。
    pub missing_glyph_chain_count: u32,
    /// 严重风险方案数。
    pub critical_risk_count: u32,
    /// 高风险方案数。
    pub high_risk_count: u32,
    /// 已确认应用的方案数。
    pub applied_count: u32,
    /// 已确认固定的方案数。
    pub pinned_count: u32,
    /// 已确认拒绝的方案数。
    pub rejected_count: u32,
}

/// 完整的多语言字体回退链与缺字诊断审阅只读快照。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nFontFallbackView {
    /// 视图快照 Schema 版本号。
    pub schema_version: u32,
    /// 视图模型单调递增修订号。
    pub view_revision: u64,
    /// 当前生效的主文字体系覆盖率告警阈值（bps）。
    pub coverage_warn_threshold_bps: u32,
    /// 当前激活的多维筛选条件。
    pub filter: I18nFontFallbackFilter,
    /// 当前激活的确定性排序策略。
    pub sort_order: I18nFontFallbackSortOrder,
    /// 当前选中的回退链方案 ID。
    pub selected_chain_id: Option<String>,
    /// 当前用于差异对比的基线回退链方案 ID。
    pub baseline_chain_id: Option<String>,
    /// 全局汇总统计。
    pub summary: I18nFontFallbackSummary,
    /// 经过筛选与排序后的可见回退链投影列表。
    pub items: Vec<I18nFontFallbackItemView>,
    /// 当前选中回退链的完整详情投影。
    pub selected_detail: Option<I18nFontFallbackItemView>,
    /// 基线与当前选中回退链的差异对比预览（两者均有效时产出）。
    pub chain_diff: Option<I18nFontFallbackDiffView>,
    /// 两阶段审阅确认状态机当前投影。
    pub review_state: FontFallbackReviewStateView,
    /// 视图模型原始状态域隔离 BLAKE3 摘要。
    pub state_digest_blake3: String,
    /// 视图快照整体域隔离 BLAKE3 摘要。
    pub view_digest_blake3: String,
}

/// 视图模型可派发的受控审阅与切换指令。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum I18nFontFallbackAction {
    /// 选中指定回退链方案（传 `None` 清空选择）。
    SelectChain {
        /// 目标方案 ID。
        chain_id: Option<String>,
    },
    /// 设置基线差异对比方案（传 `None` 清空基线）。
    SetDiffBaseline {
        /// 基线方案 ID。
        chain_id: Option<String>,
    },
    /// 更新多维筛选条件。
    SetFilter {
        /// 新筛选条件。
        filter: I18nFontFallbackFilter,
    },
    /// 重置筛选条件为默认空过滤。
    ResetFilter,
    /// 切换列表确定性排序策略。
    SetSortOrder {
        /// 新排序策略。
        sort_order: I18nFontFallbackSortOrder,
    },
    /// 调整覆盖率告警阈值（bps）。
    SetCoverageWarnThresholdBps {
        /// 新告警阈值（超过 10000 时夹紧至 10000）。
        threshold_bps: u32,
    },
    /// 阶段一：预览指定回退链的处置动作（`Apply` 受断链/环路/空链/主文字体系阻断缺字强制拦截）。
    PreviewTransition {
        /// 目标方案 ID。
        chain_id: String,
        /// 目标处置动作。
        target: FontFallbackDispositionTarget,
        /// 可选审阅说明。
        reason: Option<String>,
    },
    /// 阶段二前奏：基于当前预览生成确定性 BLAKE3 确认令牌并进入 `AwaitingConfirmation`。
    RequestTransitionConfirmation,
    /// 阶段二提交：核验确认令牌并落盘切换结果，同时产出外部执行意图。
    ConfirmTransition {
        /// 与当前状态机颁发的令牌一致的 64 位小写十六进制确认令牌。
        confirmation_token: String,
    },
    /// 取消当前处于预览或等待确认态的审阅流程。
    CancelTransition,
    /// 将审阅状态机复位回 `Idle`。
    ResetTransitionReview,
}

/// 视图模型在确认提交后发出的外部业务执行意图。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum I18nFontFallbackIntent {
    /// 请求上层引擎/持久化层执行已确认的字体回退链处置。
    CommitTransition {
        /// 目标回退链方案 ID。
        chain_id: String,
        /// 规范化 BCP-47 语言标签。
        locale_tag: String,
        /// 主字体节点 ID。
        primary_font_id: String,
        /// 确认执行的处置动作。
        disposition: FontFallbackDispositionTarget,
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
pub struct I18nFontFallbackActionOutcome {
    /// 本次操作是否引发状态变化。
    pub changed: bool,
    /// 操作后的最新视图修订号。
    pub view_revision: u64,
    /// 操作后的审阅状态机阶段。
    pub phase: FontFallbackReviewPhase,
    /// 若进入等待确认态，返回颁发的确定性确认令牌。
    pub confirmation_token: Option<String>,
    /// 本次操作产出的外部执行意图（若有）。
    pub emitted_intent: Option<I18nFontFallbackIntent>,
}

/// 视图模型操作错误类型。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum I18nFontFallbackError {
    /// 指定的回退链方案 ID 不存在。
    ChainNotFound {
        /// 未找到的方案 ID。
        chain_id: String,
    },
    /// 强制安全拦截：目标回退链存在断链、环路、空链或主文字体系阻断缺字，禁止 `Apply` 放行。
    ApplyBlocked {
        /// 被拦截的方案 ID。
        chain_id: String,
        /// 全部强制拦截原因码。
        reasons: Vec<String>,
    },
    /// 当前状态机阶段不允许执行该流转。
    InvalidReviewTransition {
        /// 当前阶段。
        current_phase: FontFallbackReviewPhase,
        /// 期望阶段说明。
        expected: &'static str,
    },
    /// 二次确认令牌不匹配或缺失。
    InvalidConfirmationToken {
        /// 实际传入的令牌。
        provided: String,
    },
}

impl fmt::Display for I18nFontFallbackError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ChainNotFound { chain_id } => {
                write!(f, "未找到字体回退链方案：{chain_id}")
            }
            Self::ApplyBlocked { chain_id, reasons } => write!(
                f,
                "强制拦截：字体回退链方案 {chain_id} 禁止放行（原因：{}）",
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

impl std::error::Error for I18nFontFallbackError {}

/// 只读快照 JSON/RON 严格解析与往返校验错误。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum I18nFontFallbackCodecError {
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

impl fmt::Display for I18nFontFallbackCodecError {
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

impl std::error::Error for I18nFontFallbackCodecError {}

/// 计算两阶段回退链审阅确认令牌（域隔离 BLAKE3 64 位小写十六进制）。
#[must_use]
pub fn compute_font_fallback_confirmation_token(
    chain_id: &str,
    item_digest_blake3: &str,
    target: FontFallbackDispositionTarget,
    state_digest_blake3: &str,
) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(I18N_FONT_FALLBACK_TOKEN_DOMAIN);
    hash_str(&mut hasher, chain_id);
    hash_str(&mut hasher, item_digest_blake3);
    hash_str(&mut hasher, target.as_str());
    hash_str(&mut hasher, state_digest_blake3);
    hash_to_hex(&hasher.finalize())
}

/// 多语言字体回退链与缺字诊断审阅无头视图模型。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nFontFallbackViewModel {
    entries: BTreeMap<String, I18nFontFallbackChainInput>,
    coverage_warn_threshold_bps: u32,
    filter: I18nFontFallbackFilter,
    sort_order: I18nFontFallbackSortOrder,
    selected_chain_id: Option<String>,
    baseline_chain_id: Option<String>,
    committed_dispositions: BTreeMap<String, FontFallbackDispositionTarget>,
    review_state: FontFallbackReviewStateView,
    pending_intents: Vec<I18nFontFallbackIntent>,
    view_revision: u64,
}

impl I18nFontFallbackViewModel {
    /// 从一组多语言字体回退链方案输入创建确定性视图模型（跨输入顺序逐字节一致）。
    #[must_use]
    pub fn new(entries: Vec<I18nFontFallbackChainInput>) -> Self {
        let mut map = BTreeMap::new();
        for entry in entries {
            let canonical = canonicalize_chain_input(entry);
            if !canonical.chain_id.is_empty() {
                map.insert(canonical.chain_id.clone(), canonical);
            }
        }
        Self {
            entries: map,
            coverage_warn_threshold_bps: I18N_FONT_FALLBACK_DEFAULT_WARN_COVERAGE_BPS,
            filter: I18nFontFallbackFilter::default(),
            sort_order: I18nFontFallbackSortOrder::default(),
            selected_chain_id: None,
            baseline_chain_id: None,
            committed_dispositions: BTreeMap::new(),
            review_state: FontFallbackReviewStateView::default(),
            pending_intents: Vec::new(),
            view_revision: 0,
        }
    }

    /// 设置主文字体系覆盖率告警阈值（bps）。
    #[must_use]
    pub fn with_coverage_warn_threshold_bps(mut self, threshold_bps: u32) -> Self {
        self.coverage_warn_threshold_bps = threshold_bps.min(I18N_FONT_FALLBACK_FULL_COVERAGE_BPS);
        self
    }

    /// 返回当前视图修订号。
    #[must_use]
    pub const fn view_revision(&self) -> u64 {
        self.view_revision
    }

    /// 返回当前覆盖率告警阈值（bps）。
    #[must_use]
    pub const fn coverage_warn_threshold_bps(&self) -> u32 {
        self.coverage_warn_threshold_bps
    }

    /// 返回待消费的外部执行意图只读切片。
    #[must_use]
    pub fn pending_intents(&self) -> &[I18nFontFallbackIntent] {
        &self.pending_intents
    }

    /// 取出并清空当前累积的全部待消费外部执行意图。
    pub fn drain_pending_intents(&mut self) -> Vec<I18nFontFallbackIntent> {
        std::mem::take(&mut self.pending_intents)
    }

    /// 返回视图模型原始状态的域隔离 BLAKE3 摘要（与输入顺序无关）。
    #[must_use]
    pub fn state_digest_blake3(&self) -> String {
        compute_state_digest(self)
    }

    /// 投影生成当前只读审阅视图快照。
    #[must_use]
    pub fn snapshot(&self) -> I18nFontFallbackView {
        let state_digest_blake3 = self.state_digest_blake3();
        let mut all_items: BTreeMap<String, I18nFontFallbackItemView> = BTreeMap::new();
        let mut summary = I18nFontFallbackSummary {
            total_count: u32::try_from(self.entries.len()).unwrap_or(u32::MAX),
            ..I18nFontFallbackSummary::default()
        };

        for (id, entry) in &self.entries {
            let committed = self.committed_dispositions.get(id).copied();
            let projected = project_chain_entry(entry, self.coverage_warn_threshold_bps, committed);
            match projected.health_status {
                FontFallbackHealthStatus::Healthy => summary.healthy_count += 1,
                FontFallbackHealthStatus::DegradedWithWarnings => summary.degraded_count += 1,
                FontFallbackHealthStatus::Blocked => summary.blocked_count += 1,
            }
            if projected.has_broken_link {
                summary.broken_link_count += 1;
            }
            if projected.has_cycle {
                summary.cycle_count += 1;
            }
            if projected.primary_script_blocked {
                summary.primary_script_blocked_count += 1;
            }
            if projected.total_missing_glyphs > 0 || !projected.diagnostics.is_empty() {
                summary.missing_glyph_chain_count += 1;
            }
            match projected.risk_level {
                FontFallbackRiskLevel::Critical => summary.critical_risk_count += 1,
                FontFallbackRiskLevel::High => summary.high_risk_count += 1,
                FontFallbackRiskLevel::Medium | FontFallbackRiskLevel::Low => {}
            }
            match projected.committed_disposition {
                Some(FontFallbackDispositionTarget::Apply) => summary.applied_count += 1,
                Some(FontFallbackDispositionTarget::Pin) => summary.pinned_count += 1,
                Some(FontFallbackDispositionTarget::Reject) => summary.rejected_count += 1,
                None => {}
            }
            all_items.insert(id.clone(), projected);
        }

        let mut visible: Vec<I18nFontFallbackItemView> = all_items
            .values()
            .filter(|item| matches_filter(item, &self.filter))
            .cloned()
            .collect();
        sort_items(&mut visible, self.sort_order);
        summary.visible_count = u32::try_from(visible.len()).unwrap_or(u32::MAX);

        let selected_detail = self
            .selected_chain_id
            .as_ref()
            .and_then(|id| all_items.get(id).cloned());
        let chain_diff = match (&self.baseline_chain_id, &selected_detail) {
            (Some(base_id), Some(target_item)) => all_items
                .get(base_id)
                .map(|base_item| build_chain_diff(base_item, target_item)),
            _ => None,
        };

        let mut view = I18nFontFallbackView {
            schema_version: I18N_FONT_FALLBACK_VIEW_SCHEMA_VERSION,
            view_revision: self.view_revision,
            coverage_warn_threshold_bps: self.coverage_warn_threshold_bps,
            filter: self.filter.clone(),
            sort_order: self.sort_order,
            selected_chain_id: self.selected_chain_id.clone(),
            baseline_chain_id: self.baseline_chain_id.clone(),
            summary,
            items: visible,
            selected_detail,
            chain_diff,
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
        action: I18nFontFallbackAction,
    ) -> Result<(Self, I18nFontFallbackActionOutcome), I18nFontFallbackError> {
        let mut next = self.clone();
        let outcome = next.dispatch(action)?;
        Ok((next, outcome))
    }

    /// 原地派发审阅与切换确认操作指令。
    pub fn dispatch(
        &mut self,
        action: I18nFontFallbackAction,
    ) -> Result<I18nFontFallbackActionOutcome, I18nFontFallbackError> {
        let mut changed = false;
        let mut emitted_intent = None;

        match action {
            I18nFontFallbackAction::SelectChain { chain_id } => {
                let normalized = normalize_optional_text(chain_id);
                if let Some(ref id) = normalized
                    && !self.entries.contains_key(id)
                {
                    return Err(I18nFontFallbackError::ChainNotFound {
                        chain_id: id.clone(),
                    });
                }
                if self.selected_chain_id != normalized {
                    self.selected_chain_id = normalized;
                    changed = true;
                }
            }
            I18nFontFallbackAction::SetDiffBaseline { chain_id } => {
                let normalized = normalize_optional_text(chain_id);
                if let Some(ref id) = normalized
                    && !self.entries.contains_key(id)
                {
                    return Err(I18nFontFallbackError::ChainNotFound {
                        chain_id: id.clone(),
                    });
                }
                if self.baseline_chain_id != normalized {
                    self.baseline_chain_id = normalized;
                    changed = true;
                }
            }
            I18nFontFallbackAction::SetFilter { filter } => {
                let normalized = normalize_filter(filter);
                if self.filter != normalized {
                    self.filter = normalized;
                    changed = true;
                }
            }
            I18nFontFallbackAction::ResetFilter => {
                let default_filter = I18nFontFallbackFilter::default();
                if self.filter != default_filter {
                    self.filter = default_filter;
                    changed = true;
                }
            }
            I18nFontFallbackAction::SetSortOrder { sort_order } => {
                if self.sort_order != sort_order {
                    self.sort_order = sort_order;
                    changed = true;
                }
            }
            I18nFontFallbackAction::SetCoverageWarnThresholdBps { threshold_bps } => {
                let clamped = threshold_bps.min(I18N_FONT_FALLBACK_FULL_COVERAGE_BPS);
                if self.coverage_warn_threshold_bps != clamped {
                    self.coverage_warn_threshold_bps = clamped;
                    self.invalidate_stale_confirmation_if_needed();
                    changed = true;
                }
            }
            I18nFontFallbackAction::PreviewTransition {
                chain_id,
                target,
                reason,
            } => {
                let trimmed = chain_id.trim().to_string();
                let projected = self.project_by_id(&trimmed)?;
                if target == FontFallbackDispositionTarget::Apply && !projected.apply_allowed {
                    return Err(I18nFontFallbackError::ApplyBlocked {
                        chain_id: trimmed,
                        reasons: projected.apply_block_reasons,
                    });
                }
                self.selected_chain_id = Some(trimmed.clone());
                self.review_state = FontFallbackReviewStateView {
                    phase: FontFallbackReviewPhase::Previewed,
                    target_chain_id: Some(trimmed),
                    target_disposition: Some(target),
                    confirmation_token: None,
                    reason: normalize_optional_text(reason),
                    apply_blocked: !projected.apply_allowed,
                    block_reasons: projected.apply_block_reasons,
                };
                changed = true;
            }
            I18nFontFallbackAction::RequestTransitionConfirmation => {
                if self.review_state.phase != FontFallbackReviewPhase::Previewed {
                    return Err(I18nFontFallbackError::InvalidReviewTransition {
                        current_phase: self.review_state.phase,
                        expected: "previewed",
                    });
                }
                let Some(target_id) = self.review_state.target_chain_id.clone() else {
                    return Err(I18nFontFallbackError::InvalidReviewTransition {
                        current_phase: self.review_state.phase,
                        expected: "previewed with target_chain_id",
                    });
                };
                let Some(target_disp) = self.review_state.target_disposition else {
                    return Err(I18nFontFallbackError::InvalidReviewTransition {
                        current_phase: self.review_state.phase,
                        expected: "previewed with target_disposition",
                    });
                };
                let projected = self.project_by_id(&target_id)?;
                if target_disp == FontFallbackDispositionTarget::Apply && !projected.apply_allowed {
                    self.review_state.apply_blocked = true;
                    self.review_state.block_reasons = projected.apply_block_reasons.clone();
                    return Err(I18nFontFallbackError::ApplyBlocked {
                        chain_id: target_id,
                        reasons: projected.apply_block_reasons,
                    });
                }
                let state_digest = self.state_digest_blake3();
                let token = compute_font_fallback_confirmation_token(
                    &target_id,
                    &projected.item_digest_blake3,
                    target_disp,
                    &state_digest,
                );
                self.review_state.phase = FontFallbackReviewPhase::AwaitingConfirmation;
                self.review_state.confirmation_token = Some(token);
                self.review_state.apply_blocked = !projected.apply_allowed;
                self.review_state.block_reasons = projected.apply_block_reasons;
                changed = true;
            }
            I18nFontFallbackAction::ConfirmTransition { confirmation_token } => {
                if self.review_state.phase != FontFallbackReviewPhase::AwaitingConfirmation {
                    return Err(I18nFontFallbackError::InvalidReviewTransition {
                        current_phase: self.review_state.phase,
                        expected: "awaiting_confirmation",
                    });
                }
                let expected_token = self
                    .review_state
                    .confirmation_token
                    .as_deref()
                    .unwrap_or("");
                if confirmation_token.trim() != expected_token || expected_token.is_empty() {
                    return Err(I18nFontFallbackError::InvalidConfirmationToken {
                        provided: confirmation_token,
                    });
                }
                let Some(target_id) = self.review_state.target_chain_id.clone() else {
                    return Err(I18nFontFallbackError::InvalidReviewTransition {
                        current_phase: self.review_state.phase,
                        expected: "awaiting_confirmation with target_chain_id",
                    });
                };
                let Some(target_disp) = self.review_state.target_disposition else {
                    return Err(I18nFontFallbackError::InvalidReviewTransition {
                        current_phase: self.review_state.phase,
                        expected: "awaiting_confirmation with target_disposition",
                    });
                };
                let projected = self.project_by_id(&target_id)?;
                if target_disp == FontFallbackDispositionTarget::Apply && !projected.apply_allowed {
                    self.review_state.apply_blocked = true;
                    self.review_state.block_reasons = projected.apply_block_reasons.clone();
                    return Err(I18nFontFallbackError::ApplyBlocked {
                        chain_id: target_id,
                        reasons: projected.apply_block_reasons,
                    });
                }
                let next_phase = match target_disp {
                    FontFallbackDispositionTarget::Apply => FontFallbackReviewPhase::Applied,
                    FontFallbackDispositionTarget::Pin => FontFallbackReviewPhase::Pinned,
                    FontFallbackDispositionTarget::Reject => FontFallbackReviewPhase::Rejected,
                };
                self.committed_dispositions
                    .insert(target_id.clone(), target_disp);
                self.review_state.phase = next_phase;
                let intent = I18nFontFallbackIntent::CommitTransition {
                    chain_id: target_id,
                    locale_tag: projected.locale_tag,
                    primary_font_id: projected.primary_font_id,
                    disposition: target_disp,
                    confirmation_token: expected_token.to_string(),
                    reason: self.review_state.reason.clone(),
                    item_digest_blake3: projected.item_digest_blake3,
                };
                self.pending_intents.push(intent.clone());
                emitted_intent = Some(intent);
                changed = true;
            }
            I18nFontFallbackAction::CancelTransition => match self.review_state.phase {
                FontFallbackReviewPhase::Previewed
                | FontFallbackReviewPhase::AwaitingConfirmation => {
                    self.review_state.phase = FontFallbackReviewPhase::Cancelled;
                    self.review_state.confirmation_token = None;
                    changed = true;
                }
                FontFallbackReviewPhase::Idle | FontFallbackReviewPhase::Cancelled => {}
                other => {
                    return Err(I18nFontFallbackError::InvalidReviewTransition {
                        current_phase: other,
                        expected: "previewed or awaiting_confirmation",
                    });
                }
            },
            I18nFontFallbackAction::ResetTransitionReview => {
                let idle = FontFallbackReviewStateView::default();
                if self.review_state != idle {
                    self.review_state = idle;
                    changed = true;
                }
            }
        }

        if changed {
            self.view_revision = self.view_revision.saturating_add(1);
        }

        Ok(I18nFontFallbackActionOutcome {
            changed,
            view_revision: self.view_revision,
            phase: self.review_state.phase,
            confirmation_token: self.review_state.confirmation_token.clone(),
            emitted_intent,
        })
    }

    fn project_by_id(
        &self,
        chain_id: &str,
    ) -> Result<I18nFontFallbackItemView, I18nFontFallbackError> {
        let Some(entry) = self.entries.get(chain_id) else {
            return Err(I18nFontFallbackError::ChainNotFound {
                chain_id: chain_id.to_string(),
            });
        };
        let committed = self.committed_dispositions.get(chain_id).copied();
        Ok(project_chain_entry(
            entry,
            self.coverage_warn_threshold_bps,
            committed,
        ))
    }

    fn invalidate_stale_confirmation_if_needed(&mut self) {
        if self.review_state.phase == FontFallbackReviewPhase::AwaitingConfirmation {
            self.review_state.phase = FontFallbackReviewPhase::Previewed;
            self.review_state.confirmation_token = None;
        }
        if let Some(ref target_id) = self.review_state.target_chain_id
            && let Ok(projected) = self.project_by_id(target_id)
        {
            self.review_state.apply_blocked = !projected.apply_allowed;
            self.review_state.block_reasons = projected.apply_block_reasons;
        }
    }
}

fn canonicalize_chain_input(mut entry: I18nFontFallbackChainInput) -> I18nFontFallbackChainInput {
    entry.chain_id = entry.chain_id.trim().to_string();
    entry.locale_tag = normalize_locale_tag_canonical(&entry.locale_tag);
    entry.profile_version = entry.profile_version.trim().to_string();
    entry.primary_font_id = entry.primary_font_id.trim().to_string();

    for hop in &mut entry.hops {
        hop.font_id = hop.font_id.trim().to_string();
        hop.family_name = hop.family_name.trim().to_string();
        hop.asset_path = hop.asset_path.trim().to_string();
        hop.font_digest_blake3 = hop.font_digest_blake3.trim().to_ascii_lowercase();
        hop.next_font_id = normalize_optional_text(hop.next_font_id.take());
        let scripts: BTreeSet<FontScriptKind> = hop.supported_scripts.iter().copied().collect();
        hop.supported_scripts = scripts.into_iter().collect();
    }

    let mut coverage_map: BTreeMap<FontScriptKind, FontScriptCoverageInput> = BTreeMap::new();
    for cov in entry.script_coverages {
        coverage_map.insert(cov.script, cov);
    }
    entry.script_coverages = coverage_map.into_values().collect();

    for diag in &mut entry.diagnostics {
        diag.code = diag.code.trim().to_string();
        diag.sample_codepoint_hex = diag.sample_codepoint_hex.trim().to_ascii_uppercase();
        diag.context_key = diag.context_key.trim().to_string();
        diag.detail = diag.detail.trim().to_string();
    }
    entry.diagnostics.sort();
    entry.diagnostics.dedup();

    let tag_set: BTreeSet<String> = entry
        .tags
        .into_iter()
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty())
        .collect();
    entry.tags = tag_set.into_iter().collect();
    entry
}

fn normalize_filter(mut filter: I18nFontFallbackFilter) -> I18nFontFallbackFilter {
    filter.locale_tag =
        normalize_optional_text(filter.locale_tag).map(|raw| normalize_locale_tag_canonical(&raw));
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

struct ChainTopologyAudit {
    fallback_depth: u16,
    has_broken_link: bool,
    has_cycle: bool,
    depth_exceeded: bool,
    validation_status: FontChainValidationStatus,
}

fn evaluate_chain_topology(entry: &I18nFontFallbackChainInput) -> ChainTopologyAudit {
    if entry.hops.is_empty() {
        return ChainTopologyAudit {
            fallback_depth: 0,
            has_broken_link: true,
            has_cycle: false,
            depth_exceeded: false,
            validation_status: FontChainValidationStatus::EmptyChain,
        };
    }

    let uses_explicit_links = entry.hops.iter().any(|h| h.next_font_id.is_some());
    let mut has_broken_link = false;
    let mut has_cycle = false;
    let mut depth = 0u16;

    if uses_explicit_links {
        let mut hop_map: BTreeMap<&str, &FontFallbackHopView> = BTreeMap::new();
        for hop in &entry.hops {
            if hop.font_id.is_empty() {
                has_broken_link = true;
                continue;
            }
            if hop_map.insert(hop.font_id.as_str(), hop).is_some() {
                has_cycle = true;
            }
        }

        let start_id = if entry.primary_font_id.is_empty() {
            entry.hops[0].font_id.as_str()
        } else {
            entry.primary_font_id.as_str()
        };

        let mut visited: BTreeSet<&str> = BTreeSet::new();
        let mut cursor = Some(start_id);
        while let Some(current_id) = cursor {
            if !visited.insert(current_id) {
                has_cycle = true;
                break;
            }
            let Some(hop) = hop_map.get(current_id).copied() else {
                has_broken_link = true;
                break;
            };
            depth = depth.saturating_add(1);
            if !hop.available {
                has_broken_link = true;
            }
            cursor = hop.next_font_id.as_deref();
        }
    } else {
        let mut visited: BTreeSet<&str> = BTreeSet::new();
        let mut primary_found = entry.primary_font_id.is_empty();
        for hop in &entry.hops {
            if hop.font_id.is_empty() {
                has_broken_link = true;
                continue;
            }
            if hop.font_id == entry.primary_font_id {
                primary_found = true;
            }
            if !visited.insert(hop.font_id.as_str()) {
                has_cycle = true;
            }
            if !hop.available {
                has_broken_link = true;
            }
            depth = depth.saturating_add(1);
        }
        if !primary_found {
            has_broken_link = true;
        }
    }

    let depth_exceeded = entry.max_allowed_depth > 0 && depth > entry.max_allowed_depth;
    let validation_status = if has_cycle {
        FontChainValidationStatus::CycleDetected
    } else if has_broken_link {
        FontChainValidationStatus::BrokenLink
    } else if depth_exceeded {
        FontChainValidationStatus::DepthExceeded
    } else {
        FontChainValidationStatus::Valid
    };

    ChainTopologyAudit {
        fallback_depth: depth,
        has_broken_link,
        has_cycle,
        depth_exceeded,
        validation_status,
    }
}

fn project_chain_entry(
    entry: &I18nFontFallbackChainInput,
    coverage_warn_threshold_bps: u32,
    committed_disposition: Option<FontFallbackDispositionTarget>,
) -> I18nFontFallbackItemView {
    let topology = evaluate_chain_topology(entry);

    let script_coverages: Vec<FontScriptCoverageView> = entry
        .script_coverages
        .iter()
        .map(|cov| {
            FontScriptCoverageView::from_raw(
                cov.script,
                cov.is_primary_script,
                cov.covered_glyphs,
                cov.required_glyphs,
            )
        })
        .collect();

    let primary_scripts: BTreeSet<FontScriptKind> = script_coverages
        .iter()
        .filter(|c| c.is_primary_script)
        .map(|c| c.script)
        .collect();

    let mut min_coverage_bps = I18N_FONT_FALLBACK_FULL_COVERAGE_BPS;
    let mut primary_script_coverage_bps = I18N_FONT_FALLBACK_FULL_COVERAGE_BPS;
    let mut total_missing_glyphs = 0u32;
    let mut zero_covered_primary = false;

    for cov in &script_coverages {
        min_coverage_bps = min_coverage_bps.min(cov.coverage_bps);
        total_missing_glyphs = total_missing_glyphs.saturating_add(cov.missing_glyphs);
        if cov.is_primary_script {
            primary_script_coverage_bps = primary_script_coverage_bps.min(cov.coverage_bps);
            if cov.required_glyphs > 0 && cov.covered_glyphs == 0 {
                zero_covered_primary = true;
            }
        }
    }

    let mut warning_count = 0u32;
    let mut blocker_count = 0u32;
    let mut primary_script_blocker_diag = false;
    for diag in &entry.diagnostics {
        match diag.severity {
            MissingGlyphSeverity::Warning => warning_count += 1,
            MissingGlyphSeverity::Blocker => {
                blocker_count += 1;
                if diag.is_primary_script_hit || primary_scripts.contains(&diag.script) {
                    primary_script_blocker_diag = true;
                }
            }
        }
    }

    let primary_script_blocked = primary_script_blocker_diag || zero_covered_primary;

    let mut apply_block_reasons = Vec::new();
    if topology.validation_status == FontChainValidationStatus::EmptyChain {
        apply_block_reasons.push("chain:empty".to_string());
    }
    if topology.has_cycle {
        apply_block_reasons.push("chain:cycle_detected".to_string());
    }
    if topology.has_broken_link
        && topology.validation_status != FontChainValidationStatus::EmptyChain
    {
        apply_block_reasons.push("chain:broken_link".to_string());
    }
    if primary_script_blocked {
        apply_block_reasons.push("glyph:primary_script_blocked".to_string());
    }

    let apply_allowed = apply_block_reasons.is_empty();
    let health_status = if !apply_allowed {
        FontFallbackHealthStatus::Blocked
    } else if topology.depth_exceeded
        || warning_count > 0
        || blocker_count > 0
        || total_missing_glyphs > 0
        || primary_script_coverage_bps < coverage_warn_threshold_bps
    {
        FontFallbackHealthStatus::DegradedWithWarnings
    } else {
        FontFallbackHealthStatus::Healthy
    };

    let risk_level = if topology.has_cycle
        || topology.has_broken_link
        || topology.validation_status == FontChainValidationStatus::EmptyChain
    {
        FontFallbackRiskLevel::Critical
    } else if primary_script_blocked || blocker_count > 0 {
        FontFallbackRiskLevel::High
    } else if health_status == FontFallbackHealthStatus::DegradedWithWarnings {
        FontFallbackRiskLevel::Medium
    } else {
        FontFallbackRiskLevel::Low
    };

    let mut item = I18nFontFallbackItemView {
        chain_id: entry.chain_id.clone(),
        locale_tag: entry.locale_tag.clone(),
        profile_version: entry.profile_version.clone(),
        primary_font_id: entry.primary_font_id.clone(),
        fallback_depth: topology.fallback_depth,
        max_allowed_depth: entry.max_allowed_depth,
        validation_status: topology.validation_status,
        has_broken_link: topology.has_broken_link,
        has_cycle: topology.has_cycle,
        depth_exceeded: topology.depth_exceeded,
        primary_script_blocked,
        min_coverage_bps,
        primary_script_coverage_bps,
        total_missing_glyphs,
        warning_count,
        blocker_count,
        health_status,
        risk_level,
        hops: entry.hops.clone(),
        script_coverages,
        diagnostics: entry.diagnostics.clone(),
        tags: entry.tags.clone(),
        apply_allowed,
        apply_block_reasons,
        committed_disposition,
        item_digest_blake3: String::new(),
    };
    item.item_digest_blake3 = compute_item_digest(&item);
    item
}

fn matches_filter(item: &I18nFontFallbackItemView, filter: &I18nFontFallbackFilter) -> bool {
    if let Some(ref expected_locale) = filter.locale_tag
        && item.locale_tag != *expected_locale
    {
        return false;
    }
    if let Some(expected_script) = filter.script {
        let script_hit = item
            .script_coverages
            .iter()
            .any(|c| c.script == expected_script)
            || item
                .hops
                .iter()
                .any(|h| h.supported_scripts.contains(&expected_script))
            || item.diagnostics.iter().any(|d| d.script == expected_script);
        if !script_hit {
            return false;
        }
    }
    if let Some(expected_health) = filter.health_status
        && item.health_status != expected_health
    {
        return false;
    }
    if let Some(min_risk) = filter.min_risk_level
        && item.risk_level.severity_rank() < min_risk.severity_rank()
    {
        return false;
    }
    if filter.missing_glyph_only && item.total_missing_glyphs == 0 && item.diagnostics.is_empty() {
        return false;
    }
    if !filter.keyword.is_empty() {
        let needle = filter.keyword.to_ascii_lowercase();
        let hay_hit = item.chain_id.to_ascii_lowercase().contains(&needle)
            || item.locale_tag.to_ascii_lowercase().contains(&needle)
            || item.profile_version.to_ascii_lowercase().contains(&needle)
            || item.primary_font_id.to_ascii_lowercase().contains(&needle)
            || item
                .tags
                .iter()
                .any(|t| t.to_ascii_lowercase().contains(&needle))
            || item.hops.iter().any(|h| {
                h.font_id.to_ascii_lowercase().contains(&needle)
                    || h.family_name.to_ascii_lowercase().contains(&needle)
                    || h.asset_path.to_ascii_lowercase().contains(&needle)
            })
            || item.diagnostics.iter().any(|d| {
                d.code.to_ascii_lowercase().contains(&needle)
                    || d.context_key.to_ascii_lowercase().contains(&needle)
                    || d.sample_codepoint_hex
                        .to_ascii_lowercase()
                        .contains(&needle)
                    || d.detail.to_ascii_lowercase().contains(&needle)
            });
        if !hay_hit {
            return false;
        }
    }
    true
}

fn sort_items(items: &mut [I18nFontFallbackItemView], order: I18nFontFallbackSortOrder) {
    items.sort_by(|a, b| match order {
        I18nFontFallbackSortOrder::RiskDescThenIdAsc => b
            .risk_level
            .severity_rank()
            .cmp(&a.risk_level.severity_rank())
            .then_with(|| a.chain_id.cmp(&b.chain_id)),
        I18nFontFallbackSortOrder::IdAsc => a.chain_id.cmp(&b.chain_id),
        I18nFontFallbackSortOrder::LocaleAscThenIdAsc => a
            .locale_tag
            .cmp(&b.locale_tag)
            .then_with(|| a.chain_id.cmp(&b.chain_id)),
        I18nFontFallbackSortOrder::MinCoverageAscThenIdAsc => a
            .min_coverage_bps
            .cmp(&b.min_coverage_bps)
            .then_with(|| a.chain_id.cmp(&b.chain_id)),
        I18nFontFallbackSortOrder::MissingGlyphDescThenIdAsc => b
            .total_missing_glyphs
            .cmp(&a.total_missing_glyphs)
            .then_with(|| b.blocker_count.cmp(&a.blocker_count))
            .then_with(|| a.chain_id.cmp(&b.chain_id)),
        I18nFontFallbackSortOrder::FallbackDepthDescThenIdAsc => b
            .fallback_depth
            .cmp(&a.fallback_depth)
            .then_with(|| a.chain_id.cmp(&b.chain_id)),
    });
}

fn build_chain_diff(
    baseline: &I18nFontFallbackItemView,
    target: &I18nFontFallbackItemView,
) -> I18nFontFallbackDiffView {
    let base_fonts: BTreeSet<&str> = baseline.hops.iter().map(|h| h.font_id.as_str()).collect();
    let target_fonts: BTreeSet<&str> = target.hops.iter().map(|h| h.font_id.as_str()).collect();
    let added_font_ids: Vec<String> = target_fonts
        .difference(&base_fonts)
        .map(|s| (*s).to_string())
        .collect();
    let removed_font_ids: Vec<String> = base_fonts
        .difference(&target_fonts)
        .map(|s| (*s).to_string())
        .collect();

    let base_scripts: BTreeSet<FontScriptKind> =
        baseline.script_coverages.iter().map(|c| c.script).collect();
    let target_scripts: BTreeSet<FontScriptKind> =
        target.script_coverages.iter().map(|c| c.script).collect();
    let added_scripts: Vec<FontScriptKind> =
        target_scripts.difference(&base_scripts).copied().collect();
    let removed_scripts: Vec<FontScriptKind> =
        base_scripts.difference(&target_scripts).copied().collect();

    let base_diag_codes: BTreeSet<&str> = baseline
        .diagnostics
        .iter()
        .map(|d| d.code.as_str())
        .collect();
    let target_diag_codes: BTreeSet<&str> =
        target.diagnostics.iter().map(|d| d.code.as_str()).collect();
    let added_diagnostic_codes: Vec<String> = target_diag_codes
        .difference(&base_diag_codes)
        .map(|s| (*s).to_string())
        .collect();
    let removed_diagnostic_codes: Vec<String> = base_diag_codes
        .difference(&target_diag_codes)
        .map(|s| (*s).to_string())
        .collect();

    let base_tags: BTreeSet<&str> = baseline.tags.iter().map(String::as_str).collect();
    let target_tags: BTreeSet<&str> = target.tags.iter().map(String::as_str).collect();
    let added_tags: Vec<String> = target_tags
        .difference(&base_tags)
        .map(|s| (*s).to_string())
        .collect();
    let removed_tags: Vec<String> = base_tags
        .difference(&target_tags)
        .map(|s| (*s).to_string())
        .collect();

    let mut diff = I18nFontFallbackDiffView {
        baseline_chain_id: baseline.chain_id.clone(),
        target_chain_id: target.chain_id.clone(),
        locale_changed: baseline.locale_tag != target.locale_tag,
        profile_version_changed: baseline.profile_version != target.profile_version,
        primary_font_changed: baseline.primary_font_id != target.primary_font_id,
        validation_status_changed: baseline.validation_status != target.validation_status,
        fallback_depth_delta: i32::from(target.fallback_depth) - i32::from(baseline.fallback_depth),
        min_coverage_bps_delta: saturating_diff_u32(
            target.min_coverage_bps,
            baseline.min_coverage_bps,
        ),
        primary_coverage_bps_delta: saturating_diff_u32(
            target.primary_script_coverage_bps,
            baseline.primary_script_coverage_bps,
        ),
        total_missing_glyphs_delta: saturating_diff_u32(
            target.total_missing_glyphs,
            baseline.total_missing_glyphs,
        ),
        warning_count_delta: saturating_diff_u32(target.warning_count, baseline.warning_count),
        blocker_count_delta: saturating_diff_u32(target.blocker_count, baseline.blocker_count),
        added_font_ids,
        removed_font_ids,
        added_scripts,
        removed_scripts,
        added_diagnostic_codes,
        removed_diagnostic_codes,
        added_tags,
        removed_tags,
        diff_digest_blake3: String::new(),
    };
    diff.diff_digest_blake3 = compute_diff_digest(&diff);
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

fn hash_u16(hasher: &mut Blake3Hasher, v: u16) {
    hasher.write_bytes(&v.to_le_bytes());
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

fn hash_hop(hasher: &mut Blake3Hasher, hop: &FontFallbackHopView) {
    hash_str(hasher, &hop.font_id);
    hash_str(hasher, &hop.family_name);
    hash_str(hasher, &hop.asset_path);
    hash_str(hasher, &hop.font_digest_blake3);
    hash_bool(hasher, hop.available);
    hash_opt_str(hasher, hop.next_font_id.as_deref());
    hash_u64(hasher, hop.supported_scripts.len() as u64);
    for s in &hop.supported_scripts {
        hash_str(hasher, s.as_str());
    }
}

fn hash_diagnostic(hasher: &mut Blake3Hasher, d: &MissingGlyphDiagnosticView) {
    hash_str(hasher, &d.code);
    hash_str(hasher, d.severity.as_str());
    hash_str(hasher, d.script.as_str());
    hash_bool(hasher, d.is_primary_script_hit);
    hash_str(hasher, &d.sample_codepoint_hex);
    hash_str(hasher, &d.context_key);
    hash_str(hasher, &d.detail);
}

fn compute_state_digest(vm: &I18nFontFallbackViewModel) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(I18N_FONT_FALLBACK_STATE_DIGEST_DOMAIN);
    hash_u32(&mut hasher, I18N_FONT_FALLBACK_VIEW_SCHEMA_VERSION);
    hash_u32(&mut hasher, vm.coverage_warn_threshold_bps);

    hash_u64(&mut hasher, vm.entries.len() as u64);
    for entry in vm.entries.values() {
        hash_str(&mut hasher, &entry.chain_id);
        hash_str(&mut hasher, &entry.locale_tag);
        hash_str(&mut hasher, &entry.profile_version);
        hash_str(&mut hasher, &entry.primary_font_id);
        hash_u16(&mut hasher, entry.max_allowed_depth);
        hash_u64(&mut hasher, entry.hops.len() as u64);
        for hop in &entry.hops {
            hash_hop(&mut hasher, hop);
        }
        hash_u64(&mut hasher, entry.script_coverages.len() as u64);
        for cov in &entry.script_coverages {
            hash_str(&mut hasher, cov.script.as_str());
            hash_bool(&mut hasher, cov.is_primary_script);
            hash_u32(&mut hasher, cov.covered_glyphs);
            hash_u32(&mut hasher, cov.required_glyphs);
        }
        hash_u64(&mut hasher, entry.diagnostics.len() as u64);
        for d in &entry.diagnostics {
            hash_diagnostic(&mut hasher, d);
        }
        hash_u64(&mut hasher, entry.tags.len() as u64);
        for t in &entry.tags {
            hash_str(&mut hasher, t);
        }
    }

    hash_u64(&mut hasher, vm.committed_dispositions.len() as u64);
    for (k, disp) in &vm.committed_dispositions {
        hash_str(&mut hasher, k);
        hash_str(&mut hasher, disp.as_str());
    }

    hash_to_hex(&hasher.finalize())
}

fn compute_item_digest(item: &I18nFontFallbackItemView) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(I18N_FONT_FALLBACK_ITEM_DIGEST_DOMAIN);
    hash_str(&mut hasher, &item.chain_id);
    hash_str(&mut hasher, &item.locale_tag);
    hash_str(&mut hasher, &item.profile_version);
    hash_str(&mut hasher, &item.primary_font_id);
    hash_u16(&mut hasher, item.fallback_depth);
    hash_u16(&mut hasher, item.max_allowed_depth);
    hash_str(&mut hasher, item.validation_status.as_str());
    hash_bool(&mut hasher, item.has_broken_link);
    hash_bool(&mut hasher, item.has_cycle);
    hash_bool(&mut hasher, item.depth_exceeded);
    hash_bool(&mut hasher, item.primary_script_blocked);
    hash_u32(&mut hasher, item.min_coverage_bps);
    hash_u32(&mut hasher, item.primary_script_coverage_bps);
    hash_u32(&mut hasher, item.total_missing_glyphs);
    hash_u32(&mut hasher, item.warning_count);
    hash_u32(&mut hasher, item.blocker_count);
    hash_str(&mut hasher, item.health_status.as_str());
    hash_str(&mut hasher, item.risk_level.as_str());
    hash_u64(&mut hasher, item.hops.len() as u64);
    for hop in &item.hops {
        hash_hop(&mut hasher, hop);
    }
    hash_u64(&mut hasher, item.script_coverages.len() as u64);
    for cov in &item.script_coverages {
        hash_str(&mut hasher, cov.script.as_str());
        hash_bool(&mut hasher, cov.is_primary_script);
        hash_u32(&mut hasher, cov.covered_glyphs);
        hash_u32(&mut hasher, cov.required_glyphs);
        hash_u32(&mut hasher, cov.missing_glyphs);
        hash_u32(&mut hasher, cov.coverage_bps);
    }
    hash_u64(&mut hasher, item.diagnostics.len() as u64);
    for d in &item.diagnostics {
        hash_diagnostic(&mut hasher, d);
    }
    hash_u64(&mut hasher, item.tags.len() as u64);
    for t in &item.tags {
        hash_str(&mut hasher, t);
    }
    hash_bool(&mut hasher, item.apply_allowed);
    hash_u64(&mut hasher, item.apply_block_reasons.len() as u64);
    for r in &item.apply_block_reasons {
        hash_str(&mut hasher, r);
    }
    hash_opt_str(
        &mut hasher,
        item.committed_disposition
            .map(FontFallbackDispositionTarget::as_str),
    );
    hash_to_hex(&hasher.finalize())
}

fn compute_diff_digest(diff: &I18nFontFallbackDiffView) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(I18N_FONT_FALLBACK_DIFF_DIGEST_DOMAIN);
    hash_str(&mut hasher, &diff.baseline_chain_id);
    hash_str(&mut hasher, &diff.target_chain_id);
    hash_bool(&mut hasher, diff.locale_changed);
    hash_bool(&mut hasher, diff.profile_version_changed);
    hash_bool(&mut hasher, diff.primary_font_changed);
    hash_bool(&mut hasher, diff.validation_status_changed);
    hash_i32(&mut hasher, diff.fallback_depth_delta);
    hash_i32(&mut hasher, diff.min_coverage_bps_delta);
    hash_i32(&mut hasher, diff.primary_coverage_bps_delta);
    hash_i32(&mut hasher, diff.total_missing_glyphs_delta);
    hash_i32(&mut hasher, diff.warning_count_delta);
    hash_i32(&mut hasher, diff.blocker_count_delta);
    hash_u64(&mut hasher, diff.added_font_ids.len() as u64);
    for f in &diff.added_font_ids {
        hash_str(&mut hasher, f);
    }
    hash_u64(&mut hasher, diff.removed_font_ids.len() as u64);
    for f in &diff.removed_font_ids {
        hash_str(&mut hasher, f);
    }
    hash_u64(&mut hasher, diff.added_scripts.len() as u64);
    for s in &diff.added_scripts {
        hash_str(&mut hasher, s.as_str());
    }
    hash_u64(&mut hasher, diff.removed_scripts.len() as u64);
    for s in &diff.removed_scripts {
        hash_str(&mut hasher, s.as_str());
    }
    hash_u64(&mut hasher, diff.added_diagnostic_codes.len() as u64);
    for c in &diff.added_diagnostic_codes {
        hash_str(&mut hasher, c);
    }
    hash_u64(&mut hasher, diff.removed_diagnostic_codes.len() as u64);
    for c in &diff.removed_diagnostic_codes {
        hash_str(&mut hasher, c);
    }
    hash_u64(&mut hasher, diff.added_tags.len() as u64);
    for t in &diff.added_tags {
        hash_str(&mut hasher, t);
    }
    hash_u64(&mut hasher, diff.removed_tags.len() as u64);
    for t in &diff.removed_tags {
        hash_str(&mut hasher, t);
    }
    hash_to_hex(&hasher.finalize())
}

fn compute_view_digest(view: &I18nFontFallbackView) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(I18N_FONT_FALLBACK_VIEW_DIGEST_DOMAIN);
    hash_u32(&mut hasher, view.schema_version);
    hash_u64(&mut hasher, view.view_revision);
    hash_u32(&mut hasher, view.coverage_warn_threshold_bps);
    hash_opt_str(&mut hasher, view.filter.locale_tag.as_deref());
    hash_opt_str(&mut hasher, view.filter.script.map(FontScriptKind::as_str));
    hash_opt_str(
        &mut hasher,
        view.filter
            .health_status
            .map(FontFallbackHealthStatus::as_str),
    );
    hash_opt_str(
        &mut hasher,
        view.filter
            .min_risk_level
            .map(FontFallbackRiskLevel::as_str),
    );
    hash_bool(&mut hasher, view.filter.missing_glyph_only);
    hash_str(&mut hasher, &view.filter.keyword);
    hash_str(&mut hasher, view.sort_order.as_str());
    hash_opt_str(&mut hasher, view.selected_chain_id.as_deref());
    hash_opt_str(&mut hasher, view.baseline_chain_id.as_deref());
    hash_u32(&mut hasher, view.summary.total_count);
    hash_u32(&mut hasher, view.summary.visible_count);
    hash_u32(&mut hasher, view.summary.healthy_count);
    hash_u32(&mut hasher, view.summary.degraded_count);
    hash_u32(&mut hasher, view.summary.blocked_count);
    hash_u32(&mut hasher, view.summary.broken_link_count);
    hash_u32(&mut hasher, view.summary.cycle_count);
    hash_u32(&mut hasher, view.summary.primary_script_blocked_count);
    hash_u32(&mut hasher, view.summary.missing_glyph_chain_count);
    hash_u32(&mut hasher, view.summary.critical_risk_count);
    hash_u32(&mut hasher, view.summary.high_risk_count);
    hash_u32(&mut hasher, view.summary.applied_count);
    hash_u32(&mut hasher, view.summary.pinned_count);
    hash_u32(&mut hasher, view.summary.rejected_count);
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
        view.chain_diff
            .as_ref()
            .map(|d| d.diff_digest_blake3.as_str()),
    );
    hash_str(&mut hasher, view.review_state.phase.as_str());
    hash_opt_str(&mut hasher, view.review_state.target_chain_id.as_deref());
    hash_opt_str(
        &mut hasher,
        view.review_state
            .target_disposition
            .map(FontFallbackDispositionTarget::as_str),
    );
    hash_opt_str(&mut hasher, view.review_state.confirmation_token.as_deref());
    hash_opt_str(&mut hasher, view.review_state.reason.as_deref());
    hash_bool(&mut hasher, view.review_state.apply_blocked);
    hash_u64(&mut hasher, view.review_state.block_reasons.len() as u64);
    for r in &view.review_state.block_reasons {
        hash_str(&mut hasher, r);
    }
    hash_str(&mut hasher, &view.state_digest_blake3);
    hash_to_hex(&hasher.finalize())
}

/// 将视图快照格式化为紧凑只读审阅摘要文本。
#[must_use]
pub fn format_i18n_font_fallback_summary(view: &I18nFontFallbackView) -> String {
    let mut out = String::with_capacity(512);
    format_i18n_font_fallback_summary_into(view, &mut out);
    out
}

/// 将视图快照格式化为紧凑只读审阅摘要文本并复用目标缓冲区。
pub fn format_i18n_font_fallback_summary_into(view: &I18nFontFallbackView, out: &mut String) {
    out.clear();
    let _ = writeln!(
        out,
        "I18nFontFallbackView v{} (rev={}, warn_threshold={}bps)",
        view.schema_version, view.view_revision, view.coverage_warn_threshold_bps
    );
    let _ = writeln!(
        out,
        "Total={} Visible={} Healthy={} Degraded={} Blocked={} BrokenLink={} Cycle={} PrimaryBlocked={}",
        view.summary.total_count,
        view.summary.visible_count,
        view.summary.healthy_count,
        view.summary.degraded_count,
        view.summary.blocked_count,
        view.summary.broken_link_count,
        view.summary.cycle_count,
        view.summary.primary_script_blocked_count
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
pub fn format_i18n_font_fallback_view_json(view: &I18nFontFallbackView) -> String {
    let mut out = String::with_capacity(4096);
    format_i18n_font_fallback_view_json_into(view, &mut out);
    out
}

/// 将视图快照格式化为规范化 LF 结尾 JSON 字符串并复用目标缓冲区。
pub fn format_i18n_font_fallback_view_json_into(view: &I18nFontFallbackView, out: &mut String) {
    out.clear();
    let mut w = JsonWriter::new(out);
    w.write_view(view);
    out.push('\n');
}

/// 将视图快照格式化为规范化 LF 结尾 RON 字符串。
#[must_use]
pub fn format_i18n_font_fallback_view_ron(view: &I18nFontFallbackView) -> String {
    let mut out = String::with_capacity(4096);
    format_i18n_font_fallback_view_ron_into(view, &mut out);
    out
}

/// 将视图快照格式化为规范化 LF 结尾 RON 字符串并复用目标缓冲区。
pub fn format_i18n_font_fallback_view_ron_into(view: &I18nFontFallbackView, out: &mut String) {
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

    fn script_list(&mut self, list: &[FontScriptKind]) {
        self.out.push('[');
        for (i, s) in list.iter().enumerate() {
            if i > 0 {
                self.out.push(',');
            }
            push_escaped_str(self.out, s.as_str());
        }
        self.out.push(']');
    }

    fn write_view(&mut self, view: &I18nFontFallbackView) {
        self.out.push('{');
        self.key("schema_version", true);
        let _ = write!(self.out, "{}", view.schema_version);
        self.key("view_revision", false);
        let _ = write!(self.out, "{}", view.view_revision);
        self.key("coverage_warn_threshold_bps", false);
        let _ = write!(self.out, "{}", view.coverage_warn_threshold_bps);
        self.key("filter", false);
        self.write_filter(&view.filter);
        self.key("sort_order", false);
        self.str_val(view.sort_order.as_str());
        self.key("selected_chain_id", false);
        self.opt_str_val(view.selected_chain_id.as_deref());
        self.key("baseline_chain_id", false);
        self.opt_str_val(view.baseline_chain_id.as_deref());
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
        self.key("chain_diff", false);
        match &view.chain_diff {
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

    fn write_filter(&mut self, filter: &I18nFontFallbackFilter) {
        self.out.push('{');
        self.key("locale_tag", true);
        self.opt_str_val(filter.locale_tag.as_deref());
        self.key("script", false);
        self.opt_str_val(filter.script.map(FontScriptKind::as_str));
        self.key("health_status", false);
        self.opt_str_val(filter.health_status.map(FontFallbackHealthStatus::as_str));
        self.key("min_risk_level", false);
        self.opt_str_val(filter.min_risk_level.map(FontFallbackRiskLevel::as_str));
        self.key("missing_glyph_only", false);
        self.bool_val(filter.missing_glyph_only);
        self.key("keyword", false);
        self.str_val(&filter.keyword);
        self.out.push('}');
    }

    fn write_summary(&mut self, s: &I18nFontFallbackSummary) {
        self.out.push('{');
        self.key("total_count", true);
        let _ = write!(self.out, "{}", s.total_count);
        self.key("visible_count", false);
        let _ = write!(self.out, "{}", s.visible_count);
        self.key("healthy_count", false);
        let _ = write!(self.out, "{}", s.healthy_count);
        self.key("degraded_count", false);
        let _ = write!(self.out, "{}", s.degraded_count);
        self.key("blocked_count", false);
        let _ = write!(self.out, "{}", s.blocked_count);
        self.key("broken_link_count", false);
        let _ = write!(self.out, "{}", s.broken_link_count);
        self.key("cycle_count", false);
        let _ = write!(self.out, "{}", s.cycle_count);
        self.key("primary_script_blocked_count", false);
        let _ = write!(self.out, "{}", s.primary_script_blocked_count);
        self.key("missing_glyph_chain_count", false);
        let _ = write!(self.out, "{}", s.missing_glyph_chain_count);
        self.key("critical_risk_count", false);
        let _ = write!(self.out, "{}", s.critical_risk_count);
        self.key("high_risk_count", false);
        let _ = write!(self.out, "{}", s.high_risk_count);
        self.key("applied_count", false);
        let _ = write!(self.out, "{}", s.applied_count);
        self.key("pinned_count", false);
        let _ = write!(self.out, "{}", s.pinned_count);
        self.key("rejected_count", false);
        let _ = write!(self.out, "{}", s.rejected_count);
        self.out.push('}');
    }

    fn write_item(&mut self, item: &I18nFontFallbackItemView) {
        self.out.push('{');
        self.key("chain_id", true);
        self.str_val(&item.chain_id);
        self.key("locale_tag", false);
        self.str_val(&item.locale_tag);
        self.key("profile_version", false);
        self.str_val(&item.profile_version);
        self.key("primary_font_id", false);
        self.str_val(&item.primary_font_id);
        self.key("fallback_depth", false);
        let _ = write!(self.out, "{}", item.fallback_depth);
        self.key("max_allowed_depth", false);
        let _ = write!(self.out, "{}", item.max_allowed_depth);
        self.key("validation_status", false);
        self.str_val(item.validation_status.as_str());
        self.key("has_broken_link", false);
        self.bool_val(item.has_broken_link);
        self.key("has_cycle", false);
        self.bool_val(item.has_cycle);
        self.key("depth_exceeded", false);
        self.bool_val(item.depth_exceeded);
        self.key("primary_script_blocked", false);
        self.bool_val(item.primary_script_blocked);
        self.key("min_coverage_bps", false);
        let _ = write!(self.out, "{}", item.min_coverage_bps);
        self.key("primary_script_coverage_bps", false);
        let _ = write!(self.out, "{}", item.primary_script_coverage_bps);
        self.key("total_missing_glyphs", false);
        let _ = write!(self.out, "{}", item.total_missing_glyphs);
        self.key("warning_count", false);
        let _ = write!(self.out, "{}", item.warning_count);
        self.key("blocker_count", false);
        let _ = write!(self.out, "{}", item.blocker_count);
        self.key("health_status", false);
        self.str_val(item.health_status.as_str());
        self.key("risk_level", false);
        self.str_val(item.risk_level.as_str());
        self.key("hops", false);
        self.out.push('[');
        for (i, hop) in item.hops.iter().enumerate() {
            if i > 0 {
                self.out.push(',');
            }
            self.write_hop(hop);
        }
        self.out.push(']');
        self.key("script_coverages", false);
        self.out.push('[');
        for (i, cov) in item.script_coverages.iter().enumerate() {
            if i > 0 {
                self.out.push(',');
            }
            self.write_script_coverage(cov);
        }
        self.out.push(']');
        self.key("diagnostics", false);
        self.out.push('[');
        for (i, diag) in item.diagnostics.iter().enumerate() {
            if i > 0 {
                self.out.push(',');
            }
            self.write_diagnostic(diag);
        }
        self.out.push(']');
        self.key("tags", false);
        self.str_list(&item.tags);
        self.key("apply_allowed", false);
        self.bool_val(item.apply_allowed);
        self.key("apply_block_reasons", false);
        self.str_list(&item.apply_block_reasons);
        self.key("committed_disposition", false);
        self.opt_str_val(
            item.committed_disposition
                .map(FontFallbackDispositionTarget::as_str),
        );
        self.key("item_digest_blake3", false);
        self.str_val(&item.item_digest_blake3);
        self.out.push('}');
    }

    fn write_hop(&mut self, hop: &FontFallbackHopView) {
        self.out.push('{');
        self.key("font_id", true);
        self.str_val(&hop.font_id);
        self.key("family_name", false);
        self.str_val(&hop.family_name);
        self.key("asset_path", false);
        self.str_val(&hop.asset_path);
        self.key("font_digest_blake3", false);
        self.str_val(&hop.font_digest_blake3);
        self.key("available", false);
        self.bool_val(hop.available);
        self.key("next_font_id", false);
        self.opt_str_val(hop.next_font_id.as_deref());
        self.key("supported_scripts", false);
        self.script_list(&hop.supported_scripts);
        self.out.push('}');
    }

    fn write_script_coverage(&mut self, cov: &FontScriptCoverageView) {
        self.out.push('{');
        self.key("script", true);
        self.str_val(cov.script.as_str());
        self.key("is_primary_script", false);
        self.bool_val(cov.is_primary_script);
        self.key("covered_glyphs", false);
        let _ = write!(self.out, "{}", cov.covered_glyphs);
        self.key("required_glyphs", false);
        let _ = write!(self.out, "{}", cov.required_glyphs);
        self.key("missing_glyphs", false);
        let _ = write!(self.out, "{}", cov.missing_glyphs);
        self.key("coverage_bps", false);
        let _ = write!(self.out, "{}", cov.coverage_bps);
        self.out.push('}');
    }

    fn write_diagnostic(&mut self, d: &MissingGlyphDiagnosticView) {
        self.out.push('{');
        self.key("code", true);
        self.str_val(&d.code);
        self.key("severity", false);
        self.str_val(d.severity.as_str());
        self.key("script", false);
        self.str_val(d.script.as_str());
        self.key("is_primary_script_hit", false);
        self.bool_val(d.is_primary_script_hit);
        self.key("sample_codepoint_hex", false);
        self.str_val(&d.sample_codepoint_hex);
        self.key("context_key", false);
        self.str_val(&d.context_key);
        self.key("detail", false);
        self.str_val(&d.detail);
        self.out.push('}');
    }

    fn write_diff(&mut self, d: &I18nFontFallbackDiffView) {
        self.out.push('{');
        self.key("baseline_chain_id", true);
        self.str_val(&d.baseline_chain_id);
        self.key("target_chain_id", false);
        self.str_val(&d.target_chain_id);
        self.key("locale_changed", false);
        self.bool_val(d.locale_changed);
        self.key("profile_version_changed", false);
        self.bool_val(d.profile_version_changed);
        self.key("primary_font_changed", false);
        self.bool_val(d.primary_font_changed);
        self.key("validation_status_changed", false);
        self.bool_val(d.validation_status_changed);
        self.key("fallback_depth_delta", false);
        let _ = write!(self.out, "{}", d.fallback_depth_delta);
        self.key("min_coverage_bps_delta", false);
        let _ = write!(self.out, "{}", d.min_coverage_bps_delta);
        self.key("primary_coverage_bps_delta", false);
        let _ = write!(self.out, "{}", d.primary_coverage_bps_delta);
        self.key("total_missing_glyphs_delta", false);
        let _ = write!(self.out, "{}", d.total_missing_glyphs_delta);
        self.key("warning_count_delta", false);
        let _ = write!(self.out, "{}", d.warning_count_delta);
        self.key("blocker_count_delta", false);
        let _ = write!(self.out, "{}", d.blocker_count_delta);
        self.key("added_font_ids", false);
        self.str_list(&d.added_font_ids);
        self.key("removed_font_ids", false);
        self.str_list(&d.removed_font_ids);
        self.key("added_scripts", false);
        self.script_list(&d.added_scripts);
        self.key("removed_scripts", false);
        self.script_list(&d.removed_scripts);
        self.key("added_diagnostic_codes", false);
        self.str_list(&d.added_diagnostic_codes);
        self.key("removed_diagnostic_codes", false);
        self.str_list(&d.removed_diagnostic_codes);
        self.key("added_tags", false);
        self.str_list(&d.added_tags);
        self.key("removed_tags", false);
        self.str_list(&d.removed_tags);
        self.key("diff_digest_blake3", false);
        self.str_val(&d.diff_digest_blake3);
        self.out.push('}');
    }

    fn write_review_state(&mut self, s: &FontFallbackReviewStateView) {
        self.out.push('{');
        self.key("phase", true);
        self.str_val(s.phase.as_str());
        self.key("target_chain_id", false);
        self.opt_str_val(s.target_chain_id.as_deref());
        self.key("target_disposition", false);
        self.opt_str_val(
            s.target_disposition
                .map(FontFallbackDispositionTarget::as_str),
        );
        self.key("confirmation_token", false);
        self.opt_str_val(s.confirmation_token.as_deref());
        self.key("reason", false);
        self.opt_str_val(s.reason.as_deref());
        self.key("apply_blocked", false);
        self.bool_val(s.apply_blocked);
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

    fn script_list(&mut self, list: &[FontScriptKind]) {
        self.out.push('[');
        for (i, s) in list.iter().enumerate() {
            if i > 0 {
                self.out.push(',');
            }
            push_escaped_str(self.out, s.as_str());
        }
        self.out.push(']');
    }

    fn write_view(&mut self, view: &I18nFontFallbackView) {
        self.out.push('(');
        self.key("schema_version", true);
        let _ = write!(self.out, "{}", view.schema_version);
        self.key("view_revision", false);
        let _ = write!(self.out, "{}", view.view_revision);
        self.key("coverage_warn_threshold_bps", false);
        let _ = write!(self.out, "{}", view.coverage_warn_threshold_bps);
        self.key("filter", false);
        self.write_filter(&view.filter);
        self.key("sort_order", false);
        self.str_val(view.sort_order.as_str());
        self.key("selected_chain_id", false);
        self.opt_str_val(view.selected_chain_id.as_deref());
        self.key("baseline_chain_id", false);
        self.opt_str_val(view.baseline_chain_id.as_deref());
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
        self.key("chain_diff", false);
        match &view.chain_diff {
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

    fn write_filter(&mut self, filter: &I18nFontFallbackFilter) {
        self.out.push('(');
        self.key("locale_tag", true);
        self.opt_str_val(filter.locale_tag.as_deref());
        self.key("script", false);
        self.opt_str_val(filter.script.map(FontScriptKind::as_str));
        self.key("health_status", false);
        self.opt_str_val(filter.health_status.map(FontFallbackHealthStatus::as_str));
        self.key("min_risk_level", false);
        self.opt_str_val(filter.min_risk_level.map(FontFallbackRiskLevel::as_str));
        self.key("missing_glyph_only", false);
        self.bool_val(filter.missing_glyph_only);
        self.key("keyword", false);
        self.str_val(&filter.keyword);
        self.out.push(')');
    }

    fn write_summary(&mut self, s: &I18nFontFallbackSummary) {
        self.out.push('(');
        self.key("total_count", true);
        let _ = write!(self.out, "{}", s.total_count);
        self.key("visible_count", false);
        let _ = write!(self.out, "{}", s.visible_count);
        self.key("healthy_count", false);
        let _ = write!(self.out, "{}", s.healthy_count);
        self.key("degraded_count", false);
        let _ = write!(self.out, "{}", s.degraded_count);
        self.key("blocked_count", false);
        let _ = write!(self.out, "{}", s.blocked_count);
        self.key("broken_link_count", false);
        let _ = write!(self.out, "{}", s.broken_link_count);
        self.key("cycle_count", false);
        let _ = write!(self.out, "{}", s.cycle_count);
        self.key("primary_script_blocked_count", false);
        let _ = write!(self.out, "{}", s.primary_script_blocked_count);
        self.key("missing_glyph_chain_count", false);
        let _ = write!(self.out, "{}", s.missing_glyph_chain_count);
        self.key("critical_risk_count", false);
        let _ = write!(self.out, "{}", s.critical_risk_count);
        self.key("high_risk_count", false);
        let _ = write!(self.out, "{}", s.high_risk_count);
        self.key("applied_count", false);
        let _ = write!(self.out, "{}", s.applied_count);
        self.key("pinned_count", false);
        let _ = write!(self.out, "{}", s.pinned_count);
        self.key("rejected_count", false);
        let _ = write!(self.out, "{}", s.rejected_count);
        self.out.push(')');
    }

    fn write_item(&mut self, item: &I18nFontFallbackItemView) {
        self.out.push('(');
        self.key("chain_id", true);
        self.str_val(&item.chain_id);
        self.key("locale_tag", false);
        self.str_val(&item.locale_tag);
        self.key("profile_version", false);
        self.str_val(&item.profile_version);
        self.key("primary_font_id", false);
        self.str_val(&item.primary_font_id);
        self.key("fallback_depth", false);
        let _ = write!(self.out, "{}", item.fallback_depth);
        self.key("max_allowed_depth", false);
        let _ = write!(self.out, "{}", item.max_allowed_depth);
        self.key("validation_status", false);
        self.str_val(item.validation_status.as_str());
        self.key("has_broken_link", false);
        self.bool_val(item.has_broken_link);
        self.key("has_cycle", false);
        self.bool_val(item.has_cycle);
        self.key("depth_exceeded", false);
        self.bool_val(item.depth_exceeded);
        self.key("primary_script_blocked", false);
        self.bool_val(item.primary_script_blocked);
        self.key("min_coverage_bps", false);
        let _ = write!(self.out, "{}", item.min_coverage_bps);
        self.key("primary_script_coverage_bps", false);
        let _ = write!(self.out, "{}", item.primary_script_coverage_bps);
        self.key("total_missing_glyphs", false);
        let _ = write!(self.out, "{}", item.total_missing_glyphs);
        self.key("warning_count", false);
        let _ = write!(self.out, "{}", item.warning_count);
        self.key("blocker_count", false);
        let _ = write!(self.out, "{}", item.blocker_count);
        self.key("health_status", false);
        self.str_val(item.health_status.as_str());
        self.key("risk_level", false);
        self.str_val(item.risk_level.as_str());
        self.key("hops", false);
        self.out.push('[');
        for (i, hop) in item.hops.iter().enumerate() {
            if i > 0 {
                self.out.push(',');
            }
            self.write_hop(hop);
        }
        self.out.push(']');
        self.key("script_coverages", false);
        self.out.push('[');
        for (i, cov) in item.script_coverages.iter().enumerate() {
            if i > 0 {
                self.out.push(',');
            }
            self.write_script_coverage(cov);
        }
        self.out.push(']');
        self.key("diagnostics", false);
        self.out.push('[');
        for (i, diag) in item.diagnostics.iter().enumerate() {
            if i > 0 {
                self.out.push(',');
            }
            self.write_diagnostic(diag);
        }
        self.out.push(']');
        self.key("tags", false);
        self.str_list(&item.tags);
        self.key("apply_allowed", false);
        self.bool_val(item.apply_allowed);
        self.key("apply_block_reasons", false);
        self.str_list(&item.apply_block_reasons);
        self.key("committed_disposition", false);
        self.opt_str_val(
            item.committed_disposition
                .map(FontFallbackDispositionTarget::as_str),
        );
        self.key("item_digest_blake3", false);
        self.str_val(&item.item_digest_blake3);
        self.out.push(')');
    }

    fn write_hop(&mut self, hop: &FontFallbackHopView) {
        self.out.push('(');
        self.key("font_id", true);
        self.str_val(&hop.font_id);
        self.key("family_name", false);
        self.str_val(&hop.family_name);
        self.key("asset_path", false);
        self.str_val(&hop.asset_path);
        self.key("font_digest_blake3", false);
        self.str_val(&hop.font_digest_blake3);
        self.key("available", false);
        self.bool_val(hop.available);
        self.key("next_font_id", false);
        self.opt_str_val(hop.next_font_id.as_deref());
        self.key("supported_scripts", false);
        self.script_list(&hop.supported_scripts);
        self.out.push(')');
    }

    fn write_script_coverage(&mut self, cov: &FontScriptCoverageView) {
        self.out.push('(');
        self.key("script", true);
        self.str_val(cov.script.as_str());
        self.key("is_primary_script", false);
        self.bool_val(cov.is_primary_script);
        self.key("covered_glyphs", false);
        let _ = write!(self.out, "{}", cov.covered_glyphs);
        self.key("required_glyphs", false);
        let _ = write!(self.out, "{}", cov.required_glyphs);
        self.key("missing_glyphs", false);
        let _ = write!(self.out, "{}", cov.missing_glyphs);
        self.key("coverage_bps", false);
        let _ = write!(self.out, "{}", cov.coverage_bps);
        self.out.push(')');
    }

    fn write_diagnostic(&mut self, d: &MissingGlyphDiagnosticView) {
        self.out.push('(');
        self.key("code", true);
        self.str_val(&d.code);
        self.key("severity", false);
        self.str_val(d.severity.as_str());
        self.key("script", false);
        self.str_val(d.script.as_str());
        self.key("is_primary_script_hit", false);
        self.bool_val(d.is_primary_script_hit);
        self.key("sample_codepoint_hex", false);
        self.str_val(&d.sample_codepoint_hex);
        self.key("context_key", false);
        self.str_val(&d.context_key);
        self.key("detail", false);
        self.str_val(&d.detail);
        self.out.push(')');
    }

    fn write_diff(&mut self, d: &I18nFontFallbackDiffView) {
        self.out.push('(');
        self.key("baseline_chain_id", true);
        self.str_val(&d.baseline_chain_id);
        self.key("target_chain_id", false);
        self.str_val(&d.target_chain_id);
        self.key("locale_changed", false);
        self.bool_val(d.locale_changed);
        self.key("profile_version_changed", false);
        self.bool_val(d.profile_version_changed);
        self.key("primary_font_changed", false);
        self.bool_val(d.primary_font_changed);
        self.key("validation_status_changed", false);
        self.bool_val(d.validation_status_changed);
        self.key("fallback_depth_delta", false);
        let _ = write!(self.out, "{}", d.fallback_depth_delta);
        self.key("min_coverage_bps_delta", false);
        let _ = write!(self.out, "{}", d.min_coverage_bps_delta);
        self.key("primary_coverage_bps_delta", false);
        let _ = write!(self.out, "{}", d.primary_coverage_bps_delta);
        self.key("total_missing_glyphs_delta", false);
        let _ = write!(self.out, "{}", d.total_missing_glyphs_delta);
        self.key("warning_count_delta", false);
        let _ = write!(self.out, "{}", d.warning_count_delta);
        self.key("blocker_count_delta", false);
        let _ = write!(self.out, "{}", d.blocker_count_delta);
        self.key("added_font_ids", false);
        self.str_list(&d.added_font_ids);
        self.key("removed_font_ids", false);
        self.str_list(&d.removed_font_ids);
        self.key("added_scripts", false);
        self.script_list(&d.added_scripts);
        self.key("removed_scripts", false);
        self.script_list(&d.removed_scripts);
        self.key("added_diagnostic_codes", false);
        self.str_list(&d.added_diagnostic_codes);
        self.key("removed_diagnostic_codes", false);
        self.str_list(&d.removed_diagnostic_codes);
        self.key("added_tags", false);
        self.str_list(&d.added_tags);
        self.key("removed_tags", false);
        self.str_list(&d.removed_tags);
        self.key("diff_digest_blake3", false);
        self.str_val(&d.diff_digest_blake3);
        self.out.push(')');
    }

    fn write_review_state(&mut self, s: &FontFallbackReviewStateView) {
        self.out.push('(');
        self.key("phase", true);
        self.str_val(s.phase.as_str());
        self.key("target_chain_id", false);
        self.opt_str_val(s.target_chain_id.as_deref());
        self.key("target_disposition", false);
        self.opt_str_val(
            s.target_disposition
                .map(FontFallbackDispositionTarget::as_str),
        );
        self.key("confirmation_token", false);
        self.opt_str_val(s.confirmation_token.as_deref());
        self.key("reason", false);
        self.opt_str_val(s.reason.as_deref());
        self.key("apply_blocked", false);
        self.bool_val(s.apply_blocked);
        self.key("block_reasons", false);
        self.str_list(&s.block_reasons);
        self.out.push(')');
    }
}

/// 严格解析 JSON 格式的字体回退链审阅快照，拒绝未知字段、重复字段、缺失字段、非法 Schema 版本与篡改摘要。
pub fn parse_i18n_font_fallback_view_json_strict(
    input: &str,
) -> Result<I18nFontFallbackView, I18nFontFallbackCodecError> {
    let mut parser = JsonParser::new(input);
    let val = parser.parse_value()?;
    parser.skip_ws();
    if !parser.is_eof() {
        return Err(I18nFontFallbackCodecError::Syntax {
            offset: parser.pos,
            message: "JSON 末尾存在多余字符".to_string(),
        });
    }
    decode_and_verify_view(val)
}

/// 严格解析 RON 格式的字体回退链审阅快照，拒绝未知字段、重复字段、缺失字段、非法 Schema 版本与篡改摘要。
pub fn parse_i18n_font_fallback_view_ron_strict(
    input: &str,
) -> Result<I18nFontFallbackView, I18nFontFallbackCodecError> {
    let mut parser = RonParser::new(input);
    let val = parser.parse_value()?;
    parser.skip_ws();
    if !parser.is_eof() {
        return Err(I18nFontFallbackCodecError::Syntax {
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

    fn expect_byte(&mut self, expected: u8) -> Result<(), I18nFontFallbackCodecError> {
        self.skip_ws();
        match self.peek() {
            Some(b) if b == expected => {
                self.pos += 1;
                Ok(())
            }
            _ => Err(I18nFontFallbackCodecError::Syntax {
                offset: self.pos,
                message: format!("期望字符 '{}'", expected as char),
            }),
        }
    }

    fn parse_value(&mut self) -> Result<WireValue, I18nFontFallbackCodecError> {
        self.skip_ws();
        let Some(b) = self.peek() else {
            return Err(I18nFontFallbackCodecError::Syntax {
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
            _ => Err(I18nFontFallbackCodecError::Syntax {
                offset: self.pos,
                message: format!("非法起始字符 '{}'", b as char),
            }),
        }
    }

    fn parse_literal(
        &mut self,
        lit: &[u8],
        val: WireValue,
    ) -> Result<WireValue, I18nFontFallbackCodecError> {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err(I18nFontFallbackCodecError::Syntax {
                offset: self.pos,
                message: "非法字面量".to_string(),
            })
        }
    }

    fn parse_int(&mut self) -> Result<WireValue, I18nFontFallbackCodecError> {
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
            return Err(I18nFontFallbackCodecError::Syntax {
                offset: start,
                message: "无效整数".to_string(),
            });
        }
        let slice = std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|_| {
            I18nFontFallbackCodecError::Syntax {
                offset: start,
                message: "非 UTF-8 数字".to_string(),
            }
        })?;
        let parsed = slice
            .parse::<i128>()
            .map_err(|_| I18nFontFallbackCodecError::Syntax {
                offset: start,
                message: format!("整数溢出或非法：{slice}"),
            })?;
        Ok(WireValue::Int(parsed))
    }

    fn parse_string(&mut self) -> Result<String, I18nFontFallbackCodecError> {
        self.expect_byte(b'"')?;
        let mut out = String::new();
        while let Some(b) = self.peek() {
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let Some(esc) = self.peek() else {
                        return Err(I18nFontFallbackCodecError::Syntax {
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
                                return Err(I18nFontFallbackCodecError::Syntax {
                                    offset: self.pos,
                                    message: "Unicode 转义不足 4 位".to_string(),
                                });
                            }
                            let hex = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
                                .map_err(|_| I18nFontFallbackCodecError::Syntax {
                                    offset: self.pos,
                                    message: "非法 Unicode 转义".to_string(),
                                })?;
                            let code = u32::from_str_radix(hex, 16).map_err(|_| {
                                I18nFontFallbackCodecError::Syntax {
                                    offset: self.pos,
                                    message: "非法十六进制转义".to_string(),
                                }
                            })?;
                            let ch = char::from_u32(code).ok_or_else(|| {
                                I18nFontFallbackCodecError::Syntax {
                                    offset: self.pos,
                                    message: "无效 Unicode 码点".to_string(),
                                }
                            })?;
                            self.pos += 4;
                            out.push(ch);
                        }
                        _ => {
                            return Err(I18nFontFallbackCodecError::Syntax {
                                offset: self.pos,
                                message: format!("不支持的转义字符 '{}'", esc as char),
                            });
                        }
                    }
                }
                _ => {
                    let start = self.pos - 1;
                    let remaining = std::str::from_utf8(&self.bytes[start..]).map_err(|_| {
                        I18nFontFallbackCodecError::Syntax {
                            offset: start,
                            message: "非法 UTF-8 字符".to_string(),
                        }
                    })?;
                    let ch = remaining.chars().next().ok_or_else(|| {
                        I18nFontFallbackCodecError::Syntax {
                            offset: start,
                            message: "空字符读取失败".to_string(),
                        }
                    })?;
                    self.pos = start + ch.len_utf8();
                    out.push(ch);
                }
            }
        }
        Err(I18nFontFallbackCodecError::Syntax {
            offset: self.pos,
            message: "字符串未闭合".to_string(),
        })
    }

    fn parse_array(&mut self) -> Result<WireValue, I18nFontFallbackCodecError> {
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
                    return Err(I18nFontFallbackCodecError::Syntax {
                        offset: self.pos,
                        message: "数组缺少 ',' 或 ']'".to_string(),
                    });
                }
            }
        }
    }

    fn parse_object(&mut self) -> Result<WireValue, I18nFontFallbackCodecError> {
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
                return Err(I18nFontFallbackCodecError::DuplicateField { field: key });
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(WireValue::Object(map));
                }
                _ => {
                    return Err(I18nFontFallbackCodecError::Syntax {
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

    fn expect_byte(&mut self, expected: u8) -> Result<(), I18nFontFallbackCodecError> {
        self.skip_ws();
        match self.peek() {
            Some(b) if b == expected => {
                self.pos += 1;
                Ok(())
            }
            _ => Err(I18nFontFallbackCodecError::Syntax {
                offset: self.pos,
                message: format!("RON 期望字符 '{}'", expected as char),
            }),
        }
    }

    fn parse_ident(&mut self) -> Result<String, I18nFontFallbackCodecError> {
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
            return Err(I18nFontFallbackCodecError::Syntax {
                offset: start,
                message: "期望 RON 标识符".to_string(),
            });
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|_| {
            I18nFontFallbackCodecError::Syntax {
                offset: start,
                message: "非 UTF-8 标识符".to_string(),
            }
        })?;
        Ok(s.to_string())
    }

    fn parse_value(&mut self) -> Result<WireValue, I18nFontFallbackCodecError> {
        self.skip_ws();
        let Some(b) = self.peek() else {
            return Err(I18nFontFallbackCodecError::Syntax {
                offset: self.pos,
                message: "RON 意外结束".to_string(),
            });
        };
        match b {
            b'(' => self.parse_struct(),
            b'[' => self.parse_array(),
            b'"' => {
                let mut jp = JsonParser {
                    bytes: self.bytes,
                    pos: self.pos,
                };
                let s = jp.parse_string()?;
                self.pos = jp.pos;
                Ok(WireValue::Str(s))
            }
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
                    _ => Err(I18nFontFallbackCodecError::Syntax {
                        offset: self.pos,
                        message: format!("未知 RON 标识符：{ident}"),
                    }),
                }
            }
        }
    }

    fn parse_array(&mut self) -> Result<WireValue, I18nFontFallbackCodecError> {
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
                    return Err(I18nFontFallbackCodecError::Syntax {
                        offset: self.pos,
                        message: "RON 数组缺少 ',' 或 ']'".to_string(),
                    });
                }
            }
        }
    }

    fn parse_struct(&mut self) -> Result<WireValue, I18nFontFallbackCodecError> {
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
                return Err(I18nFontFallbackCodecError::DuplicateField { field: key });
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
                    return Err(I18nFontFallbackCodecError::Syntax {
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
) -> Result<BTreeMap<String, WireValue>, I18nFontFallbackCodecError> {
    match val {
        WireValue::Object(map) => Ok(map),
        _ => Err(I18nFontFallbackCodecError::InvalidValue {
            field: field.to_string(),
            message: "期望对象/结构体".to_string(),
        }),
    }
}

fn ensure_no_unknown_fields(
    map: &BTreeMap<String, WireValue>,
) -> Result<(), I18nFontFallbackCodecError> {
    if let Some(key) = map.keys().next() {
        return Err(I18nFontFallbackCodecError::UnknownField { field: key.clone() });
    }
    Ok(())
}

fn take_field(
    map: &mut BTreeMap<String, WireValue>,
    field: &str,
) -> Result<WireValue, I18nFontFallbackCodecError> {
    map.remove(field)
        .ok_or_else(|| I18nFontFallbackCodecError::MissingField {
            field: field.to_string(),
        })
}

fn take_str(
    map: &mut BTreeMap<String, WireValue>,
    field: &str,
) -> Result<String, I18nFontFallbackCodecError> {
    match take_field(map, field)? {
        WireValue::Str(s) => Ok(s),
        _ => Err(I18nFontFallbackCodecError::InvalidValue {
            field: field.to_string(),
            message: "期望字符串".to_string(),
        }),
    }
}

fn take_opt_str(
    map: &mut BTreeMap<String, WireValue>,
    field: &str,
) -> Result<Option<String>, I18nFontFallbackCodecError> {
    match take_field(map, field)? {
        WireValue::Null => Ok(None),
        WireValue::Str(s) => Ok(Some(s)),
        _ => Err(I18nFontFallbackCodecError::InvalidValue {
            field: field.to_string(),
            message: "期望字符串或 null/None".to_string(),
        }),
    }
}

fn take_bool(
    map: &mut BTreeMap<String, WireValue>,
    field: &str,
) -> Result<bool, I18nFontFallbackCodecError> {
    match take_field(map, field)? {
        WireValue::Bool(b) => Ok(b),
        _ => Err(I18nFontFallbackCodecError::InvalidValue {
            field: field.to_string(),
            message: "期望布尔值".to_string(),
        }),
    }
}

fn take_u16(
    map: &mut BTreeMap<String, WireValue>,
    field: &str,
) -> Result<u16, I18nFontFallbackCodecError> {
    match take_field(map, field)? {
        WireValue::Int(v) => {
            u16::try_from(v).map_err(|_| I18nFontFallbackCodecError::InvalidValue {
                field: field.to_string(),
                message: format!("超出 u16 范围：{v}"),
            })
        }
        _ => Err(I18nFontFallbackCodecError::InvalidValue {
            field: field.to_string(),
            message: "期望 u16 整数".to_string(),
        }),
    }
}

fn take_u32(
    map: &mut BTreeMap<String, WireValue>,
    field: &str,
) -> Result<u32, I18nFontFallbackCodecError> {
    match take_field(map, field)? {
        WireValue::Int(v) => {
            u32::try_from(v).map_err(|_| I18nFontFallbackCodecError::InvalidValue {
                field: field.to_string(),
                message: format!("超出 u32 范围：{v}"),
            })
        }
        _ => Err(I18nFontFallbackCodecError::InvalidValue {
            field: field.to_string(),
            message: "期望 u32 整数".to_string(),
        }),
    }
}

fn take_i32(
    map: &mut BTreeMap<String, WireValue>,
    field: &str,
) -> Result<i32, I18nFontFallbackCodecError> {
    match take_field(map, field)? {
        WireValue::Int(v) => {
            i32::try_from(v).map_err(|_| I18nFontFallbackCodecError::InvalidValue {
                field: field.to_string(),
                message: format!("超出 i32 范围：{v}"),
            })
        }
        _ => Err(I18nFontFallbackCodecError::InvalidValue {
            field: field.to_string(),
            message: "期望 i32 整数".to_string(),
        }),
    }
}

fn take_u64(
    map: &mut BTreeMap<String, WireValue>,
    field: &str,
) -> Result<u64, I18nFontFallbackCodecError> {
    match take_field(map, field)? {
        WireValue::Int(v) => {
            u64::try_from(v).map_err(|_| I18nFontFallbackCodecError::InvalidValue {
                field: field.to_string(),
                message: format!("超出 u64 范围：{v}"),
            })
        }
        _ => Err(I18nFontFallbackCodecError::InvalidValue {
            field: field.to_string(),
            message: "期望 u64 整数".to_string(),
        }),
    }
}

fn take_str_list(
    map: &mut BTreeMap<String, WireValue>,
    field: &str,
) -> Result<Vec<String>, I18nFontFallbackCodecError> {
    let WireValue::Array(arr) = take_field(map, field)? else {
        return Err(I18nFontFallbackCodecError::InvalidValue {
            field: field.to_string(),
            message: "期望字符串数组".to_string(),
        });
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let WireValue::Str(s) = item else {
            return Err(I18nFontFallbackCodecError::InvalidValue {
                field: field.to_string(),
                message: "数组元素必须为字符串".to_string(),
            });
        };
        out.push(s);
    }
    Ok(out)
}

fn take_script_list(
    map: &mut BTreeMap<String, WireValue>,
    field: &str,
) -> Result<Vec<FontScriptKind>, I18nFontFallbackCodecError> {
    let raw = take_str_list(map, field)?;
    let mut out = Vec::with_capacity(raw.len());
    for s in raw {
        let script = FontScriptKind::from_str_strict(&s).ok_or_else(|| {
            I18nFontFallbackCodecError::InvalidValue {
                field: field.to_string(),
                message: format!("未知文字体系：{s}"),
            }
        })?;
        out.push(script);
    }
    Ok(out)
}

fn validate_blake3_hex(value: &str, field: &str) -> Result<(), I18nFontFallbackCodecError> {
    if hex_to_hash(value).is_none() || value.chars().any(|c| c.is_ascii_uppercase()) {
        return Err(I18nFontFallbackCodecError::InvalidValue {
            field: field.to_string(),
            message: format!("无效的 64 位小写 BLAKE3 十六进制摘要：{value}"),
        });
    }
    Ok(())
}

fn decode_and_verify_view(
    val: WireValue,
) -> Result<I18nFontFallbackView, I18nFontFallbackCodecError> {
    let mut obj = expect_obj(val, "root")?;
    let schema_version = take_u32(&mut obj, "schema_version")?;
    if schema_version != I18N_FONT_FALLBACK_VIEW_SCHEMA_VERSION {
        return Err(I18nFontFallbackCodecError::UnsupportedSchemaVersion {
            found: schema_version,
            expected: I18N_FONT_FALLBACK_VIEW_SCHEMA_VERSION,
        });
    }
    let view_revision = take_u64(&mut obj, "view_revision")?;
    let coverage_warn_threshold_bps = take_u32(&mut obj, "coverage_warn_threshold_bps")?;
    let filter = decode_filter(take_field(&mut obj, "filter")?)?;
    let sort_raw = take_str(&mut obj, "sort_order")?;
    let sort_order = I18nFontFallbackSortOrder::from_str_strict(&sort_raw).ok_or_else(|| {
        I18nFontFallbackCodecError::InvalidValue {
            field: "sort_order".to_string(),
            message: format!("未知排序策略：{sort_raw}"),
        }
    })?;
    let selected_chain_id = take_opt_str(&mut obj, "selected_chain_id")?;
    let baseline_chain_id = take_opt_str(&mut obj, "baseline_chain_id")?;
    let summary = decode_summary(take_field(&mut obj, "summary")?)?;

    let WireValue::Array(raw_items) = take_field(&mut obj, "items")? else {
        return Err(I18nFontFallbackCodecError::InvalidValue {
            field: "items".to_string(),
            message: "期望条目数组".to_string(),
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
    let chain_diff = match take_field(&mut obj, "chain_diff")? {
        WireValue::Null => None,
        other => Some(decode_and_verify_diff(other)?),
    };
    let review_state = decode_review_state(take_field(&mut obj, "review_state")?)?;
    let state_digest_blake3 = take_str(&mut obj, "state_digest_blake3")?;
    validate_blake3_hex(&state_digest_blake3, "state_digest_blake3")?;
    let view_digest_blake3 = take_str(&mut obj, "view_digest_blake3")?;
    validate_blake3_hex(&view_digest_blake3, "view_digest_blake3")?;
    ensure_no_unknown_fields(&obj)?;

    let view = I18nFontFallbackView {
        schema_version,
        view_revision,
        coverage_warn_threshold_bps,
        filter,
        sort_order,
        selected_chain_id,
        baseline_chain_id,
        summary,
        items,
        selected_detail,
        chain_diff,
        review_state,
        state_digest_blake3,
        view_digest_blake3: view_digest_blake3.clone(),
    };

    let expected_digest = compute_view_digest(&view);
    if expected_digest != view_digest_blake3 {
        return Err(I18nFontFallbackCodecError::DigestMismatch {
            field: "view_digest_blake3".to_string(),
            expected: expected_digest,
            found: view_digest_blake3,
        });
    }
    Ok(view)
}

fn decode_filter(val: WireValue) -> Result<I18nFontFallbackFilter, I18nFontFallbackCodecError> {
    let mut obj = expect_obj(val, "filter")?;
    let locale_tag = take_opt_str(&mut obj, "locale_tag")?;
    let script = match take_opt_str(&mut obj, "script")? {
        Some(raw) => Some(FontScriptKind::from_str_strict(&raw).ok_or_else(|| {
            I18nFontFallbackCodecError::InvalidValue {
                field: "filter.script".to_string(),
                message: format!("未知文字体系：{raw}"),
            }
        })?),
        None => None,
    };
    let health_status =
        match take_opt_str(&mut obj, "health_status")? {
            Some(raw) => Some(FontFallbackHealthStatus::from_str_strict(&raw).ok_or_else(
                || I18nFontFallbackCodecError::InvalidValue {
                    field: "filter.health_status".to_string(),
                    message: format!("未知健康状态：{raw}"),
                },
            )?),
            None => None,
        };
    let min_risk_level = match take_opt_str(&mut obj, "min_risk_level")? {
        Some(raw) => Some(FontFallbackRiskLevel::from_str_strict(&raw).ok_or_else(|| {
            I18nFontFallbackCodecError::InvalidValue {
                field: "filter.min_risk_level".to_string(),
                message: format!("未知风险分级：{raw}"),
            }
        })?),
        None => None,
    };
    let missing_glyph_only = take_bool(&mut obj, "missing_glyph_only")?;
    let keyword = take_str(&mut obj, "keyword")?;
    ensure_no_unknown_fields(&obj)?;
    Ok(I18nFontFallbackFilter {
        locale_tag,
        script,
        health_status,
        min_risk_level,
        missing_glyph_only,
        keyword,
    })
}

fn decode_summary(val: WireValue) -> Result<I18nFontFallbackSummary, I18nFontFallbackCodecError> {
    let mut obj = expect_obj(val, "summary")?;
    let out = I18nFontFallbackSummary {
        total_count: take_u32(&mut obj, "total_count")?,
        visible_count: take_u32(&mut obj, "visible_count")?,
        healthy_count: take_u32(&mut obj, "healthy_count")?,
        degraded_count: take_u32(&mut obj, "degraded_count")?,
        blocked_count: take_u32(&mut obj, "blocked_count")?,
        broken_link_count: take_u32(&mut obj, "broken_link_count")?,
        cycle_count: take_u32(&mut obj, "cycle_count")?,
        primary_script_blocked_count: take_u32(&mut obj, "primary_script_blocked_count")?,
        missing_glyph_chain_count: take_u32(&mut obj, "missing_glyph_chain_count")?,
        critical_risk_count: take_u32(&mut obj, "critical_risk_count")?,
        high_risk_count: take_u32(&mut obj, "high_risk_count")?,
        applied_count: take_u32(&mut obj, "applied_count")?,
        pinned_count: take_u32(&mut obj, "pinned_count")?,
        rejected_count: take_u32(&mut obj, "rejected_count")?,
    };
    ensure_no_unknown_fields(&obj)?;
    Ok(out)
}

fn decode_and_verify_item(
    val: WireValue,
) -> Result<I18nFontFallbackItemView, I18nFontFallbackCodecError> {
    let mut obj = expect_obj(val, "item")?;
    let chain_id = take_str(&mut obj, "chain_id")?;
    let locale_tag = take_str(&mut obj, "locale_tag")?;
    let profile_version = take_str(&mut obj, "profile_version")?;
    let primary_font_id = take_str(&mut obj, "primary_font_id")?;
    let fallback_depth = take_u16(&mut obj, "fallback_depth")?;
    let max_allowed_depth = take_u16(&mut obj, "max_allowed_depth")?;
    let val_raw = take_str(&mut obj, "validation_status")?;
    let validation_status =
        FontChainValidationStatus::from_str_strict(&val_raw).ok_or_else(|| {
            I18nFontFallbackCodecError::InvalidValue {
                field: "validation_status".to_string(),
                message: format!("未知结构校验状态：{val_raw}"),
            }
        })?;
    let has_broken_link = take_bool(&mut obj, "has_broken_link")?;
    let has_cycle = take_bool(&mut obj, "has_cycle")?;
    let depth_exceeded = take_bool(&mut obj, "depth_exceeded")?;
    let primary_script_blocked = take_bool(&mut obj, "primary_script_blocked")?;
    let min_coverage_bps = take_u32(&mut obj, "min_coverage_bps")?;
    let primary_script_coverage_bps = take_u32(&mut obj, "primary_script_coverage_bps")?;
    let total_missing_glyphs = take_u32(&mut obj, "total_missing_glyphs")?;
    let warning_count = take_u32(&mut obj, "warning_count")?;
    let blocker_count = take_u32(&mut obj, "blocker_count")?;
    let health_raw = take_str(&mut obj, "health_status")?;
    let health_status =
        FontFallbackHealthStatus::from_str_strict(&health_raw).ok_or_else(|| {
            I18nFontFallbackCodecError::InvalidValue {
                field: "health_status".to_string(),
                message: format!("未知健康状态：{health_raw}"),
            }
        })?;
    let risk_raw = take_str(&mut obj, "risk_level")?;
    let risk_level = FontFallbackRiskLevel::from_str_strict(&risk_raw).ok_or_else(|| {
        I18nFontFallbackCodecError::InvalidValue {
            field: "risk_level".to_string(),
            message: format!("未知风险分级：{risk_raw}"),
        }
    })?;

    let WireValue::Array(raw_hops) = take_field(&mut obj, "hops")? else {
        return Err(I18nFontFallbackCodecError::InvalidValue {
            field: "hops".to_string(),
            message: "期望回退节点数组".to_string(),
        });
    };
    let mut hops = Vec::with_capacity(raw_hops.len());
    for raw in raw_hops {
        hops.push(decode_hop(raw)?);
    }

    let WireValue::Array(raw_covs) = take_field(&mut obj, "script_coverages")? else {
        return Err(I18nFontFallbackCodecError::InvalidValue {
            field: "script_coverages".to_string(),
            message: "期望文字体系覆盖率数组".to_string(),
        });
    };
    let mut script_coverages = Vec::with_capacity(raw_covs.len());
    for raw in raw_covs {
        script_coverages.push(decode_script_coverage(raw)?);
    }

    let WireValue::Array(raw_diags) = take_field(&mut obj, "diagnostics")? else {
        return Err(I18nFontFallbackCodecError::InvalidValue {
            field: "diagnostics".to_string(),
            message: "期望缺字诊断数组".to_string(),
        });
    };
    let mut diagnostics = Vec::with_capacity(raw_diags.len());
    for raw in raw_diags {
        diagnostics.push(decode_diagnostic(raw)?);
    }

    let tags = take_str_list(&mut obj, "tags")?;
    let apply_allowed = take_bool(&mut obj, "apply_allowed")?;
    let apply_block_reasons = take_str_list(&mut obj, "apply_block_reasons")?;
    let committed_disposition = match take_opt_str(&mut obj, "committed_disposition")? {
        Some(raw) => Some(
            FontFallbackDispositionTarget::from_str_strict(&raw).ok_or_else(|| {
                I18nFontFallbackCodecError::InvalidValue {
                    field: "committed_disposition".to_string(),
                    message: format!("未知处置动作：{raw}"),
                }
            })?,
        ),
        None => None,
    };
    let item_digest_blake3 = take_str(&mut obj, "item_digest_blake3")?;
    validate_blake3_hex(&item_digest_blake3, "item_digest_blake3")?;
    ensure_no_unknown_fields(&obj)?;

    let item = I18nFontFallbackItemView {
        chain_id,
        locale_tag,
        profile_version,
        primary_font_id,
        fallback_depth,
        max_allowed_depth,
        validation_status,
        has_broken_link,
        has_cycle,
        depth_exceeded,
        primary_script_blocked,
        min_coverage_bps,
        primary_script_coverage_bps,
        total_missing_glyphs,
        warning_count,
        blocker_count,
        health_status,
        risk_level,
        hops,
        script_coverages,
        diagnostics,
        tags,
        apply_allowed,
        apply_block_reasons,
        committed_disposition,
        item_digest_blake3: item_digest_blake3.clone(),
    };

    let expected_digest = compute_item_digest(&item);
    if expected_digest != item_digest_blake3 {
        return Err(I18nFontFallbackCodecError::DigestMismatch {
            field: "item_digest_blake3".to_string(),
            expected: expected_digest,
            found: item_digest_blake3,
        });
    }
    Ok(item)
}

fn decode_hop(val: WireValue) -> Result<FontFallbackHopView, I18nFontFallbackCodecError> {
    let mut obj = expect_obj(val, "hop")?;
    let out = FontFallbackHopView {
        font_id: take_str(&mut obj, "font_id")?,
        family_name: take_str(&mut obj, "family_name")?,
        asset_path: take_str(&mut obj, "asset_path")?,
        font_digest_blake3: take_str(&mut obj, "font_digest_blake3")?,
        available: take_bool(&mut obj, "available")?,
        next_font_id: take_opt_str(&mut obj, "next_font_id")?,
        supported_scripts: take_script_list(&mut obj, "supported_scripts")?,
    };
    ensure_no_unknown_fields(&obj)?;
    Ok(out)
}

fn decode_script_coverage(
    val: WireValue,
) -> Result<FontScriptCoverageView, I18nFontFallbackCodecError> {
    let mut obj = expect_obj(val, "script_coverage")?;
    let script_raw = take_str(&mut obj, "script")?;
    let script = FontScriptKind::from_str_strict(&script_raw).ok_or_else(|| {
        I18nFontFallbackCodecError::InvalidValue {
            field: "script_coverage.script".to_string(),
            message: format!("未知文字体系：{script_raw}"),
        }
    })?;
    let out = FontScriptCoverageView {
        script,
        is_primary_script: take_bool(&mut obj, "is_primary_script")?,
        covered_glyphs: take_u32(&mut obj, "covered_glyphs")?,
        required_glyphs: take_u32(&mut obj, "required_glyphs")?,
        missing_glyphs: take_u32(&mut obj, "missing_glyphs")?,
        coverage_bps: take_u32(&mut obj, "coverage_bps")?,
    };
    ensure_no_unknown_fields(&obj)?;
    Ok(out)
}

fn decode_diagnostic(
    val: WireValue,
) -> Result<MissingGlyphDiagnosticView, I18nFontFallbackCodecError> {
    let mut obj = expect_obj(val, "diagnostic")?;
    let code = take_str(&mut obj, "code")?;
    let sev_raw = take_str(&mut obj, "severity")?;
    let severity = MissingGlyphSeverity::from_str_strict(&sev_raw).ok_or_else(|| {
        I18nFontFallbackCodecError::InvalidValue {
            field: "diagnostic.severity".to_string(),
            message: format!("未知诊断严重度：{sev_raw}"),
        }
    })?;
    let script_raw = take_str(&mut obj, "script")?;
    let script = FontScriptKind::from_str_strict(&script_raw).ok_or_else(|| {
        I18nFontFallbackCodecError::InvalidValue {
            field: "diagnostic.script".to_string(),
            message: format!("未知文字体系：{script_raw}"),
        }
    })?;
    let is_primary_script_hit = take_bool(&mut obj, "is_primary_script_hit")?;
    let sample_codepoint_hex = take_str(&mut obj, "sample_codepoint_hex")?;
    let context_key = take_str(&mut obj, "context_key")?;
    let detail = take_str(&mut obj, "detail")?;
    ensure_no_unknown_fields(&obj)?;
    Ok(MissingGlyphDiagnosticView {
        code,
        severity,
        script,
        is_primary_script_hit,
        sample_codepoint_hex,
        context_key,
        detail,
    })
}

fn decode_and_verify_diff(
    val: WireValue,
) -> Result<I18nFontFallbackDiffView, I18nFontFallbackCodecError> {
    let mut obj = expect_obj(val, "chain_diff")?;
    let diff_digest_blake3 = take_str(&mut obj, "diff_digest_blake3")?;
    validate_blake3_hex(&diff_digest_blake3, "diff_digest_blake3")?;
    let diff = I18nFontFallbackDiffView {
        baseline_chain_id: take_str(&mut obj, "baseline_chain_id")?,
        target_chain_id: take_str(&mut obj, "target_chain_id")?,
        locale_changed: take_bool(&mut obj, "locale_changed")?,
        profile_version_changed: take_bool(&mut obj, "profile_version_changed")?,
        primary_font_changed: take_bool(&mut obj, "primary_font_changed")?,
        validation_status_changed: take_bool(&mut obj, "validation_status_changed")?,
        fallback_depth_delta: take_i32(&mut obj, "fallback_depth_delta")?,
        min_coverage_bps_delta: take_i32(&mut obj, "min_coverage_bps_delta")?,
        primary_coverage_bps_delta: take_i32(&mut obj, "primary_coverage_bps_delta")?,
        total_missing_glyphs_delta: take_i32(&mut obj, "total_missing_glyphs_delta")?,
        warning_count_delta: take_i32(&mut obj, "warning_count_delta")?,
        blocker_count_delta: take_i32(&mut obj, "blocker_count_delta")?,
        added_font_ids: take_str_list(&mut obj, "added_font_ids")?,
        removed_font_ids: take_str_list(&mut obj, "removed_font_ids")?,
        added_scripts: take_script_list(&mut obj, "added_scripts")?,
        removed_scripts: take_script_list(&mut obj, "removed_scripts")?,
        added_diagnostic_codes: take_str_list(&mut obj, "added_diagnostic_codes")?,
        removed_diagnostic_codes: take_str_list(&mut obj, "removed_diagnostic_codes")?,
        added_tags: take_str_list(&mut obj, "added_tags")?,
        removed_tags: take_str_list(&mut obj, "removed_tags")?,
        diff_digest_blake3: diff_digest_blake3.clone(),
    };
    ensure_no_unknown_fields(&obj)?;

    let expected_digest = compute_diff_digest(&diff);
    if expected_digest != diff_digest_blake3 {
        return Err(I18nFontFallbackCodecError::DigestMismatch {
            field: "diff_digest_blake3".to_string(),
            expected: expected_digest,
            found: diff_digest_blake3,
        });
    }
    Ok(diff)
}

fn decode_review_state(
    val: WireValue,
) -> Result<FontFallbackReviewStateView, I18nFontFallbackCodecError> {
    let mut obj = expect_obj(val, "review_state")?;
    let phase_raw = take_str(&mut obj, "phase")?;
    let phase = FontFallbackReviewPhase::from_str_strict(&phase_raw).ok_or_else(|| {
        I18nFontFallbackCodecError::InvalidValue {
            field: "review_state.phase".to_string(),
            message: format!("未知审阅阶段：{phase_raw}"),
        }
    })?;
    let target_chain_id = take_opt_str(&mut obj, "target_chain_id")?;
    let target_disposition = match take_opt_str(&mut obj, "target_disposition")? {
        Some(raw) => Some(
            FontFallbackDispositionTarget::from_str_strict(&raw).ok_or_else(|| {
                I18nFontFallbackCodecError::InvalidValue {
                    field: "review_state.target_disposition".to_string(),
                    message: format!("未知处置目标：{raw}"),
                }
            })?,
        ),
        None => None,
    };
    let confirmation_token = take_opt_str(&mut obj, "confirmation_token")?;
    let reason = take_opt_str(&mut obj, "reason")?;
    let apply_blocked = take_bool(&mut obj, "apply_blocked")?;
    let block_reasons = take_str_list(&mut obj, "block_reasons")?;
    ensure_no_unknown_fields(&obj)?;
    Ok(FontFallbackReviewStateView {
        phase,
        target_chain_id,
        target_disposition,
        confirmation_token,
        reason,
        apply_blocked,
        block_reasons,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_hex(byte: u8) -> String {
        let mut h = Blake3Hasher::new();
        h.write_bytes(&[byte]);
        hash_to_hex(&h.finalize())
    }

    fn make_healthy_chain(id: &str, locale: &str) -> I18nFontFallbackChainInput {
        I18nFontFallbackChainInput {
            chain_id: id.to_string(),
            locale_tag: locale.to_string(),
            profile_version: "1.0.0".to_string(),
            primary_font_id: "font.primary".to_string(),
            max_allowed_depth: 4,
            hops: vec![
                FontFallbackHopView {
                    font_id: "font.primary".to_string(),
                    family_name: "Noto Sans SC".to_string(),
                    asset_path: "assets/fonts/noto_sans_sc.ttf".to_string(),
                    font_digest_blake3: sample_hex(1),
                    available: true,
                    next_font_id: Some("font.symbol".to_string()),
                    supported_scripts: vec![FontScriptKind::Cjk, FontScriptKind::Latin],
                },
                FontFallbackHopView {
                    font_id: "font.symbol".to_string(),
                    family_name: "Noto Symbols".to_string(),
                    asset_path: "assets/fonts/noto_symbols.ttf".to_string(),
                    font_digest_blake3: sample_hex(2),
                    available: true,
                    next_font_id: None,
                    supported_scripts: vec![FontScriptKind::Symbol, FontScriptKind::Emoji],
                },
            ],
            script_coverages: vec![
                FontScriptCoverageInput {
                    script: FontScriptKind::Cjk,
                    is_primary_script: true,
                    covered_glyphs: 7_000,
                    required_glyphs: 7_000,
                },
                FontScriptCoverageInput {
                    script: FontScriptKind::Latin,
                    is_primary_script: false,
                    covered_glyphs: 256,
                    required_glyphs: 256,
                },
            ],
            diagnostics: Vec::new(),
            tags: vec!["release".to_string()],
        }
    }

    #[test]
    fn script_coverage_bps_uses_integer_math_deterministically() {
        assert_eq!(
            compute_script_coverage_bps(0, 0),
            I18N_FONT_FALLBACK_FULL_COVERAGE_BPS
        );
        assert_eq!(compute_script_coverage_bps(0, 100), 0);
        assert_eq!(compute_script_coverage_bps(985, 1_000), 9_850);
        assert_eq!(
            compute_script_coverage_bps(1_500, 1_000),
            I18N_FONT_FALLBACK_FULL_COVERAGE_BPS
        );
    }

    #[test]
    fn topology_audit_detects_cycle_broken_link_empty_and_depth_exceeded() {
        let mut cycle_chain = make_healthy_chain("chain.cycle", "zh-Hans");
        cycle_chain.hops[1].next_font_id = Some("font.primary".to_string());
        let cycle_vm = I18nFontFallbackViewModel::new(vec![cycle_chain]);
        let cycle_snap = cycle_vm.snapshot();
        assert_eq!(
            cycle_snap.items[0].validation_status,
            FontChainValidationStatus::CycleDetected
        );
        assert!(cycle_snap.items[0].has_cycle);
        assert!(!cycle_snap.items[0].apply_allowed);

        let mut broken_chain = make_healthy_chain("chain.broken", "zh-Hans");
        broken_chain.hops[1].available = false;
        let broken_vm = I18nFontFallbackViewModel::new(vec![broken_chain]);
        let broken_snap = broken_vm.snapshot();
        assert_eq!(
            broken_snap.items[0].validation_status,
            FontChainValidationStatus::BrokenLink
        );
        assert!(broken_snap.items[0].has_broken_link);
        assert!(!broken_snap.items[0].apply_allowed);

        let mut deep_chain = make_healthy_chain("chain.deep", "zh-Hans");
        deep_chain.max_allowed_depth = 1;
        let deep_vm = I18nFontFallbackViewModel::new(vec![deep_chain]);
        let deep_snap = deep_vm.snapshot();
        assert_eq!(
            deep_snap.items[0].validation_status,
            FontChainValidationStatus::DepthExceeded
        );
        assert!(deep_snap.items[0].depth_exceeded);
        assert!(deep_snap.items[0].apply_allowed);
        assert_eq!(
            deep_snap.items[0].health_status,
            FontFallbackHealthStatus::DegradedWithWarnings
        );
    }

    #[test]
    fn json_and_ron_roundtrip_preserve_view_and_digests() {
        let vm = I18nFontFallbackViewModel::new(vec![make_healthy_chain("chain.zh", "zh_hans")]);
        let snap = vm.snapshot();
        assert_eq!(snap.items[0].locale_tag, "zh-Hans");
        let json = format_i18n_font_fallback_view_json(&snap);
        let ron = format_i18n_font_fallback_view_ron(&snap);
        assert!(json.ends_with('\n'));
        assert!(ron.ends_with('\n'));
        assert_eq!(
            parse_i18n_font_fallback_view_json_strict(&json).expect("json roundtrip"),
            snap
        );
        assert_eq!(
            parse_i18n_font_fallback_view_ron_strict(&ron).expect("ron roundtrip"),
            snap
        );
    }
}
