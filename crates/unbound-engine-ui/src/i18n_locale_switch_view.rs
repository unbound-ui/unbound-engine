//! 确定性 UI 层运行时语言热切换、回退链解析与伪翻译调试视图模型。
//!
//! 面向 Spec #297（本地化与多语言 UI 交互）的非渲染视图状态层，提供纯整数、跨平台确定性的状态与事务管理：
//! - 运行时语言偏好与确定性回退链视图状态：支持切换活跃语言、设置基准回退语言与显式回退链，按区域、书写方向（LTR/RTL）、缺词告警、最低覆盖率与关键词筛选可用语言包，并计算词条覆盖率千分比与缺词告警计数；
//! - 伪翻译与缺词高亮调试开关事务：`begin_draft` / `apply_edit` / `diff_against_committed` / `commit` / `discard`，支持伪翻译膨胀模式、双向镜像模拟、强制回退预览、实时样本文本预览与提交/回滚；
//! - 域隔离 BLAKE3 状态指纹与复用缓冲区（`*_into`）规范 LF JSON 导出，确保跨输入顺序与缓冲复用逐字节一致。

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};

use unbound_engine_core::Blake3Hasher;
use unbound_i18n::normalize_bcp47_tag;

use crate::i18n_plural_bidi::{
    BIDI_LRI, BIDI_PDI, BIDI_RLI, ResolvedTextDirection, is_rtl_locale_tag,
};
use crate::i18n_qa::{PseudoLocaleConfig, pseudolocalize_text_into};

/// 语言热切换视图快照与草稿差分导出 JSON 的模式版本号。
pub const I18N_LOCALE_SWITCH_VIEW_SCHEMA_VERSION: u32 = 1;

/// [`LocaleSwitchViewState`] 状态哈希的 BLAKE3 域隔离前缀。
pub const I18N_LOCALE_SWITCH_STATE_DIGEST_DOMAIN: &str =
    "unbound-engine-ui.i18n-locale-switch-state.v1";

/// [`LocaleSwitchViewSnapshot`] 快照指纹的 BLAKE3 域隔离前缀。
pub const I18N_LOCALE_SWITCH_SNAPSHOT_DIGEST_DOMAIN: &str =
    "unbound-engine-ui.i18n-locale-switch-snapshot.v1";

/// [`LocaleSwitchDraftDiff`] 差分指纹的 BLAKE3 域隔离前缀。
pub const I18N_LOCALE_SWITCH_DIFF_DIGEST_DOMAIN: &str =
    "unbound-engine-ui.i18n-locale-switch-diff.v1";

/// 默认基准回退语言标签。
pub const DEFAULT_LOCALE_FALLBACK_TAG: &str = "en-US";

/// 默认缺词高亮标记前缀。
pub const DEFAULT_MISSING_KEY_MARKER: &str = "[MISSING]";

/// 默认词条覆盖率告警阈值（千分比，950 = 95.0%）。
pub const DEFAULT_COVERAGE_WARNING_THRESHOLD_PERMILLE: u32 = 950;

/// 伪翻译文本膨胀百分比上限（400%）。
pub const MAX_PSEUDO_EXPANSION_PERCENT: u16 = 400;

/// 语言包书写方向过滤条件。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum LocaleDirectionFilter {
    /// 显示所有书写方向。
    #[default]
    All,
    /// 仅显示从左到右（LTR）语言包。
    LtrOnly,
    /// 仅显示从右到左（RTL）语言包。
    RtlOnly,
}

impl LocaleDirectionFilter {
    /// 返回用于 JSON 导出的小写蛇形标识符。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::LtrOnly => "ltr_only",
            Self::RtlOnly => "rtl_only",
        }
    }

    /// 返回用于哈希的稳定整数判别值。
    #[must_use]
    pub const fn discriminant(self) -> u32 {
        match self {
            Self::All => 0,
            Self::LtrOnly => 1,
            Self::RtlOnly => 2,
        }
    }

    /// 判断给定书写方向是否满足当前过滤条件。
    #[must_use]
    pub const fn matches(self, direction: ResolvedTextDirection) -> bool {
        match self {
            Self::All => true,
            Self::LtrOnly => matches!(direction, ResolvedTextDirection::Ltr),
            Self::RtlOnly => matches!(direction, ResolvedTextDirection::Rtl),
        }
    }
}

/// 语言包可用性来源。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum LocalePackAvailability {
    /// 随引擎或游戏本体内置打包。
    #[default]
    Builtin,
    /// 外部扩展或本地化补丁包安装。
    Installed,
    /// 运行时动态生成的伪本地化语言包。
    PseudoGenerated,
}

impl LocalePackAvailability {
    /// 返回用于 JSON 导出的小写蛇形标识符。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Builtin => "builtin",
            Self::Installed => "installed",
            Self::PseudoGenerated => "pseudo_generated",
        }
    }

    /// 返回用于哈希的稳定整数判别值。
    #[must_use]
    pub const fn discriminant(self) -> u32 {
        match self {
            Self::Builtin => 0,
            Self::Installed => 1,
            Self::PseudoGenerated => 2,
        }
    }
}

/// 回退链中每一跳的解析状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LocaleFallbackHopStatus {
    /// 命中可用语言包并作为最终生效语言。
    ResolvedPack,
    /// 候选中存在可用语言包，但作为次级回退保留。
    FallbackCandidate,
    /// 候选语言包未注册或被强制跳过。
    SkippedMissingPack,
    /// 在生效语言包之上叠加了伪翻译调试层。
    PseudoOverlay,
    /// 所有候选均未命中，回退链耗尽。
    FallbackExhausted,
}

impl LocaleFallbackHopStatus {
    /// 返回用于 JSON 导出的小写蛇形标识符。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ResolvedPack => "resolved_pack",
            Self::FallbackCandidate => "fallback_candidate",
            Self::SkippedMissingPack => "skipped_missing_pack",
            Self::PseudoOverlay => "pseudo_overlay",
            Self::FallbackExhausted => "fallback_exhausted",
        }
    }

    /// 返回用于哈希的稳定整数判别值。
    #[must_use]
    pub const fn discriminant(self) -> u32 {
        match self {
            Self::ResolvedPack => 1,
            Self::FallbackCandidate => 2,
            Self::SkippedMissingPack => 3,
            Self::PseudoOverlay => 4,
            Self::FallbackExhausted => 5,
        }
    }
}

/// 确定性回退链中的单跳解析记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocaleFallbackHop {
    /// 在回退链中的顺序索引（从 0 开始）。
    pub step_index: usize,
    /// 规范化 BCP-47 语言标签。
    pub locale_tag: String,
    /// 该语言标签对应的自然书写方向。
    pub direction: ResolvedTextDirection,
    /// 该跳的解析状态。
    pub status: LocaleFallbackHopStatus,
    /// 若命中已注册语言包，记录其词条覆盖率千分比（`0..=1000`）。
    pub coverage_permille: Option<u32>,
    /// 若命中已注册语言包，记录其缺词计数。
    pub missing_key_count: Option<usize>,
    /// 确定性机器可读原因说明。
    pub reason: String,
}

/// 完整解析后的确定性语言回退链。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedFallbackChain {
    /// 用户请求的活跃语言标签（规范化）。
    pub requested_locale: String,
    /// 最终命中的有效语言包标签（若全部缺失则为 `None`）。
    pub effective_locale: Option<String>,
    /// 有效语言包（或请求语言）的自然书写方向。
    pub base_direction: ResolvedTextDirection,
    /// 结合双向镜像模拟开关后的最终生效书写方向。
    pub effective_direction: ResolvedTextDirection,
    /// 当前是否开启了双向镜像模拟。
    pub bidi_mirrored: bool,
    /// 按确定性优先级排列的回退链节点列表。
    pub hops: Vec<LocaleFallbackHop>,
    /// 最终生效语言是否偏离了首个请求语言（即触发了回退）。
    pub used_fallback: bool,
    /// 回退链中被跳过的缺失语言包数量。
    pub missing_hop_count: usize,
}

/// 伪翻译调试膨胀模式。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum PseudoTranslationMode {
    /// 关闭伪翻译。
    #[default]
    Disabled,
    /// 轻度膨胀模式（默认 +15%）。
    Compact,
    /// 标准膨胀模式（默认 +35%，检测按钮/HUD 截断）。
    Expanded,
    /// 双向镜像膨胀模式（默认 +35% 且强制启用 RTL/LTR 镜像模拟）。
    BidiMirror,
    /// 自定义膨胀比例模式（使用 `pseudo_expansion_percent`）。
    Custom,
}

impl PseudoTranslationMode {
    /// 返回用于 JSON 导出的小写蛇形标识符。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::Compact => "compact",
            Self::Expanded => "expanded",
            Self::BidiMirror => "bidi_mirror",
            Self::Custom => "custom",
        }
    }

    /// 返回用于哈希的稳定整数判别值。
    #[must_use]
    pub const fn discriminant(self) -> u32 {
        match self {
            Self::Disabled => 0,
            Self::Compact => 1,
            Self::Expanded => 2,
            Self::BidiMirror => 3,
            Self::Custom => 4,
        }
    }

    /// 是否启用了伪翻译。
    #[must_use]
    pub const fn is_enabled(self) -> bool {
        !matches!(self, Self::Disabled)
    }

    /// 返回该模式默认的文本膨胀百分比。
    #[must_use]
    pub const fn default_expansion_percent(self) -> u16 {
        match self {
            Self::Disabled => 0,
            Self::Compact => 15,
            Self::Expanded | Self::BidiMirror => 35,
            Self::Custom => 50,
        }
    }

    /// 该模式是否隐式要求启用双向镜像模拟。
    #[must_use]
    pub const fn implies_bidi_mirror(self) -> bool {
        matches!(self, Self::BidiMirror)
    }
}

/// 伪翻译与缺词高亮调试配置。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocaleDebugSettings {
    /// 伪翻译膨胀模式。
    pub pseudo_mode: PseudoTranslationMode,
    /// 伪翻译文本膨胀百分比（`0..=400`）。
    pub pseudo_expansion_percent: u16,
    /// 是否开启缺词高亮标记。
    pub highlight_missing_keys: bool,
    /// 缺词高亮前缀标记（例如 `"[MISSING]"`）。
    pub missing_key_marker: String,
    /// 是否开启双向镜像模拟（翻转 LTR/RTL 布局方向）。
    pub simulate_bidi_mirror: bool,
    /// 是否强制跳过首选语言包以预览下一跳回退效果。
    pub force_fallback_preview: bool,
}

impl Default for LocaleDebugSettings {
    fn default() -> Self {
        Self {
            pseudo_mode: PseudoTranslationMode::Disabled,
            pseudo_expansion_percent: 0,
            highlight_missing_keys: false,
            missing_key_marker: DEFAULT_MISSING_KEY_MARKER.to_owned(),
            simulate_bidi_mirror: false,
            force_fallback_preview: false,
        }
    }
}

impl LocaleDebugSettings {
    /// 判断当前是否处于双向镜像模拟生效状态。
    #[must_use]
    pub const fn effective_bidi_mirror(&self) -> bool {
        self.simulate_bidi_mirror || self.pseudo_mode.implies_bidi_mirror()
    }

    /// 返回当前生效的伪翻译膨胀百分比。
    #[must_use]
    pub const fn effective_expansion_percent(&self) -> u16 {
        if self.pseudo_mode.is_enabled() {
            self.pseudo_expansion_percent
        } else {
            0
        }
    }

    /// 构造对应的 [`PseudoLocaleConfig`] 供文本伪本地化使用。
    #[must_use]
    pub fn to_pseudo_locale_config(&self) -> PseudoLocaleConfig {
        PseudoLocaleConfig::default().with_expansion_percent(self.effective_expansion_percent())
    }
}

/// 语言切换或调试开关变更所需的运行时热更新范围。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum LocaleHotReloadScope {
    /// 无实际变更，无需刷新。
    #[default]
    None,
    /// 仅更新调试覆层（例如缺词高亮开关或标记变更）。
    DebugOverlayOnly,
    /// 仅刷新文本绑定（同书写方向下的文本或伪翻译膨胀更新）。
    TextOnly,
    /// 需要触发 UI 布局重排与镜像翻转（书写方向变化、双向镜像切换或膨胀模式变化）。
    LayoutReflow,
    /// 需要完整重载语言资源包与回退链并重排布局。
    FullLocaleReload,
}

impl LocaleHotReloadScope {
    /// 返回用于 JSON 导出的小写蛇形标识符。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::DebugOverlayOnly => "debug_overlay_only",
            Self::TextOnly => "text_only",
            Self::LayoutReflow => "layout_reflow",
            Self::FullLocaleReload => "full_locale_reload",
        }
    }

    /// 返回用于哈希的稳定整数判别值。
    #[must_use]
    pub const fn discriminant(self) -> u32 {
        match self {
            Self::None => 0,
            Self::DebugOverlayOnly => 1,
            Self::TextOnly => 2,
            Self::LayoutReflow => 3,
            Self::FullLocaleReload => 4,
        }
    }

    /// 合并两个热更新范围，取影响更广的级别。
    #[must_use]
    pub const fn max_requirement(self, other: Self) -> Self {
        if self.discriminant() >= other.discriminant() {
            self
        } else {
            other
        }
    }

    /// 该更新范围是否需要触发 UI 布局重排。
    #[must_use]
    pub const fn requires_layout_reflow(self) -> bool {
        matches!(self, Self::LayoutReflow | Self::FullLocaleReload)
    }
}

/// 单个语言包的确定性元数据描述符。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalePackDescriptor {
    /// 规范化 BCP-47 语言标签（如 `"zh-Hans-CN"`、`"en-US"`、`"ar-SA"`）。
    pub locale_tag: String,
    /// 面向 UI 显示的通用名称（如 `"Chinese (Simplified)"`）。
    pub display_name: String,
    /// 语言原生名称（如 `"简体中文"`）。
    pub native_name: String,
    /// 区域代码（大写 ISO 3166-1 / UN M.49，如 `"CN"`、`"US"`、`"SA"`，无区域时为空）。
    pub region_code: String,
    /// 语言包的自然书写方向（LTR 或 RTL）。
    pub direction: ResolvedTextDirection,
    /// 语言包可用性来源。
    pub availability: LocalePackAvailability,
    /// 基准要求的词条总数。
    pub total_required_keys: usize,
    /// 已翻译词条数量（计算覆盖率时自动钳制不超过 `total_required_keys`）。
    pub translated_key_count: usize,
    /// 明确记录的缺失词条键集合（按字典序确定性排列）。
    pub missing_keys: BTreeSet<String>,
    /// 该语言包声明的优先回退提示列表（规范化标签）。
    pub fallback_hints: Vec<String>,
    /// 用于检索筛选的自定义标签集合。
    pub tags: BTreeSet<String>,
}

impl LocalePackDescriptor {
    /// 使用规范化语言标签与显示名称构造语言包描述符，自动推导区域代码与书写方向。
    #[must_use]
    pub fn new(locale_tag: impl AsRef<str>, display_name: impl Into<String>) -> Self {
        let canonical = normalize_locale_tag_canonical(locale_tag.as_ref());
        let region_code = extract_region_code(&canonical);
        let direction = if is_rtl_locale_tag(&canonical) {
            ResolvedTextDirection::Rtl
        } else {
            ResolvedTextDirection::Ltr
        };
        let display_name = display_name.into();
        let native_name = display_name.clone();
        Self {
            locale_tag: canonical,
            display_name,
            native_name,
            region_code,
            direction,
            availability: LocalePackAvailability::Builtin,
            total_required_keys: 0,
            translated_key_count: 0,
            missing_keys: BTreeSet::new(),
            fallback_hints: Vec::new(),
            tags: BTreeSet::new(),
        }
    }

    /// 设置语言原生名称。
    #[must_use]
    pub fn with_native_name(mut self, native_name: impl Into<String>) -> Self {
        self.native_name = native_name.into();
        self
    }

    /// 显式覆盖区域代码（自动规范化为大写 ASCII）。
    #[must_use]
    pub fn with_region_code(mut self, region_code: impl AsRef<str>) -> Self {
        self.region_code = region_code.as_ref().trim().to_ascii_uppercase();
        self
    }

    /// 显式覆盖自然书写方向。
    #[must_use]
    pub const fn with_direction(mut self, direction: ResolvedTextDirection) -> Self {
        self.direction = direction;
        self
    }

    /// 设置语言包可用性来源。
    #[must_use]
    pub const fn with_availability(mut self, availability: LocalePackAvailability) -> Self {
        self.availability = availability;
        self
    }

    /// 设置基准词条总数与已翻译词条数。
    #[must_use]
    pub const fn with_key_counts(
        mut self,
        total_required_keys: usize,
        translated_key_count: usize,
    ) -> Self {
        self.total_required_keys = total_required_keys;
        self.translated_key_count = translated_key_count;
        self
    }

    /// 添加单个缺失词条键。
    #[must_use]
    pub fn with_missing_key(mut self, key: impl Into<String>) -> Self {
        let key = key.into();
        if !key.trim().is_empty() {
            self.missing_keys.insert(key);
        }
        self
    }

    /// 批量添加缺失词条键。
    #[must_use]
    pub fn with_missing_keys<I, S>(mut self, keys: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        for key in keys {
            let key = key.into();
            if !key.trim().is_empty() {
                self.missing_keys.insert(key);
            }
        }
        self
    }

    /// 设置该语言包的优先回退提示列表（自动规范化并去重保序）。
    #[must_use]
    pub fn with_fallback_hints<I, S>(mut self, hints: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        self.fallback_hints.clear();
        let mut seen = BTreeSet::new();
        for hint in hints {
            let normalized = normalize_locale_tag_canonical(hint.as_ref());
            if !normalized.is_empty()
                && normalized != self.locale_tag
                && seen.insert(normalized.clone())
            {
                self.fallback_hints.push(normalized);
            }
        }
        self
    }

    /// 添加单个筛选标签。
    #[must_use]
    pub fn with_tag(mut self, tag: impl Into<String>) -> Self {
        let tag = tag.into();
        if !tag.trim().is_empty() {
            self.tags.insert(tag);
        }
        self
    }

    /// 批量添加筛选标签。
    #[must_use]
    pub fn with_tags<I, S>(mut self, tags: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        for tag in tags {
            let tag = tag.into();
            if !tag.trim().is_empty() {
                self.tags.insert(tag);
            }
        }
        self
    }

    /// 计算有效已翻译词条数（钳制在 `total_required_keys` 内，并扣除显式缺失键）。
    #[must_use]
    pub fn effective_translated_count(&self) -> usize {
        let clamped = self.translated_key_count.min(self.total_required_keys);
        if self.total_required_keys == 0 {
            0
        } else {
            let max_by_missing = self
                .total_required_keys
                .saturating_sub(self.missing_keys.len());
            clamped.min(max_by_missing)
        }
    }

    /// 计算缺词告警计数（取显式缺失键数量与 `total_required_keys - translated` 的较大值）。
    #[must_use]
    pub fn missing_key_count(&self) -> usize {
        let gap = self
            .total_required_keys
            .saturating_sub(self.translated_key_count.min(self.total_required_keys));
        gap.max(self.missing_keys.len())
    }

    /// 计算词条覆盖率千分比（纯整数运算，`0..=1000`；当 `total_required_keys == 0` 且无缺词时返回 `1000`）。
    #[must_use]
    pub fn coverage_permille(&self) -> u32 {
        if self.total_required_keys == 0 {
            return if self.missing_keys.is_empty() {
                1000
            } else {
                0
            };
        }
        let effective = self.effective_translated_count() as u128;
        let total = self.total_required_keys as u128;
        ((effective * 1000) / total) as u32
    }

    /// 判断当前语言包是否触发缺词或低覆盖率告警。
    #[must_use]
    pub fn has_missing_warning(&self, threshold_permille: u32) -> bool {
        self.missing_key_count() > 0 || self.coverage_permille() < threshold_permille
    }
}

/// 可用语言包列表过滤条件。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LocalePackFilter {
    /// 按区域代码过滤（大小写不敏感，如 `Some("CN")`）。
    pub region_code: Option<String>,
    /// 按书写方向过滤（全部 / 仅 LTR / 仅 RTL）。
    pub direction: LocaleDirectionFilter,
    /// 仅显示存在缺词或低于覆盖率告警阈值的语言包。
    pub missing_only: bool,
    /// 最低词条覆盖率千分比过滤（含边界，`0..=1000`）。
    pub min_coverage_permille: Option<u32>,
    /// 关键词过滤（匹配标签、显示名、原生名、区域代码或自定义标签）。
    pub keyword: String,
}

impl LocalePackFilter {
    /// 创建不过滤任何语言包的默认条件。
    #[must_use]
    pub fn all() -> Self {
        Self::default()
    }

    /// 设置区域代码过滤条件。
    #[must_use]
    pub fn with_region(mut self, region_code: impl AsRef<str>) -> Self {
        let trimmed = region_code.as_ref().trim().to_ascii_uppercase();
        self.region_code = if trimmed.is_empty() {
            None
        } else {
            Some(trimmed)
        };
        self
    }

    /// 设置书写方向过滤条件。
    #[must_use]
    pub const fn with_direction(mut self, direction: LocaleDirectionFilter) -> Self {
        self.direction = direction;
        self
    }

    /// 设置是否仅显示存在缺词告警的语言包。
    #[must_use]
    pub const fn with_missing_only(mut self, missing_only: bool) -> Self {
        self.missing_only = missing_only;
        self
    }

    /// 设置最低词条覆盖率千分比阈值。
    #[must_use]
    pub const fn with_min_coverage_permille(mut self, min_permille: u32) -> Self {
        self.min_coverage_permille = Some(min_permille);
        self
    }

    /// 设置关键词过滤条件。
    #[must_use]
    pub fn with_keyword(mut self, keyword: impl Into<String>) -> Self {
        self.keyword = keyword.into();
        self
    }
}

/// 视图快照中的单条语言包条目。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalePackViewItem {
    /// 规范化 BCP-47 语言标签。
    pub locale_tag: String,
    /// 通用显示名。
    pub display_name: String,
    /// 原生显示名。
    pub native_name: String,
    /// 区域代码（大写）。
    pub region_code: String,
    /// 自然书写方向。
    pub direction: ResolvedTextDirection,
    /// 可用性来源。
    pub availability: LocalePackAvailability,
    /// 基准要求词条总数。
    pub total_required_keys: usize,
    /// 有效已翻译词条数。
    pub translated_key_count: usize,
    /// 缺词计数。
    pub missing_key_count: usize,
    /// 词条覆盖率千分比（`0..=1000`）。
    pub coverage_permille: u32,
    /// 是否触发缺词告警。
    pub has_missing_warning: bool,
    /// 是否为当前选中的活跃语言。
    pub is_active: bool,
    /// 是否为回退链最终命中的生效语言包。
    pub is_effective_resolved: bool,
    /// 是否位于当前回退链之中。
    pub in_fallback_chain: bool,
    /// 是否为基准回退语言。
    pub is_base_fallback: bool,
    /// 声明的优先回退提示。
    pub fallback_hints: Vec<String>,
    /// 显式记录的缺失词条键集合。
    pub missing_keys: BTreeSet<String>,
    /// 自定义标签集合。
    pub tags: BTreeSet<String>,
}

/// 全局词条覆盖率与缺词告警汇总统计。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LocaleCoverageSummary {
    /// 已注册语言包总数。
    pub total_pack_count: usize,
    /// LTR 语言包数量。
    pub ltr_pack_count: usize,
    /// RTL 语言包数量。
    pub rtl_pack_count: usize,
    /// 100% 完整且零缺词的语言包数量。
    pub complete_pack_count: usize,
    /// 触发缺词或低覆盖率告警的语言包数量。
    pub missing_warning_pack_count: usize,
    /// 全部语言包累计的缺词告警总数。
    pub total_missing_key_warnings: usize,
    /// 全部语言包的整数平均覆盖率千分比（无语言包时为 `1000`）。
    pub average_coverage_permille: u32,
    /// 当前生效语言包的覆盖率千分比（无生效语言包时为 `0`）。
    pub active_coverage_permille: u32,
    /// 当前生效语言包的缺词告警计数。
    pub active_missing_key_count: usize,
}

/// 草稿相对已提交状态的单项变更分类。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LocaleSwitchChangeKind {
    /// 活跃语言标签变更。
    ActiveLocaleChanged,
    /// 基准回退语言标签变更。
    BaseFallbackLocaleChanged,
    /// 显式回退链变更。
    ExplicitFallbackChainChanged,
    /// 伪翻译膨胀模式变更。
    PseudoModeChanged,
    /// 伪翻译膨胀百分比变更。
    PseudoExpansionChanged,
    /// 缺词高亮开关变更。
    HighlightMissingKeysChanged,
    /// 缺词高亮标记前缀变更。
    MissingKeyMarkerChanged,
    /// 双向镜像模拟开关变更。
    BidiMirrorSimulationChanged,
    /// 强制回退预览开关变更。
    ForceFallbackPreviewChanged,
    /// 最终生效书写方向变更（LTR <-> RTL）。
    EffectiveDirectionChanged,
    /// 最终命中语言包变更。
    EffectiveLocaleChanged,
}

impl LocaleSwitchChangeKind {
    /// 返回用于 JSON 导出的小写蛇形标识符。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ActiveLocaleChanged => "active_locale_changed",
            Self::BaseFallbackLocaleChanged => "base_fallback_locale_changed",
            Self::ExplicitFallbackChainChanged => "explicit_fallback_chain_changed",
            Self::PseudoModeChanged => "pseudo_mode_changed",
            Self::PseudoExpansionChanged => "pseudo_expansion_changed",
            Self::HighlightMissingKeysChanged => "highlight_missing_keys_changed",
            Self::MissingKeyMarkerChanged => "missing_key_marker_changed",
            Self::BidiMirrorSimulationChanged => "bidi_mirror_simulation_changed",
            Self::ForceFallbackPreviewChanged => "force_fallback_preview_changed",
            Self::EffectiveDirectionChanged => "effective_direction_changed",
            Self::EffectiveLocaleChanged => "effective_locale_changed",
        }
    }

    /// 返回用于哈希与规范排序的稳定整数判别值。
    #[must_use]
    pub const fn discriminant(self) -> u32 {
        match self {
            Self::ActiveLocaleChanged => 1,
            Self::BaseFallbackLocaleChanged => 2,
            Self::ExplicitFallbackChainChanged => 3,
            Self::PseudoModeChanged => 4,
            Self::PseudoExpansionChanged => 5,
            Self::HighlightMissingKeysChanged => 6,
            Self::MissingKeyMarkerChanged => 7,
            Self::BidiMirrorSimulationChanged => 8,
            Self::ForceFallbackPreviewChanged => 9,
            Self::EffectiveDirectionChanged => 10,
            Self::EffectiveLocaleChanged => 11,
        }
    }
}

/// 切换前后的单项变更差分记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocaleSwitchChangeEntry {
    /// 变更类型。
    pub kind: LocaleSwitchChangeKind,
    /// 变更前的规范化值描述。
    pub before: String,
    /// 变更后的规范化值描述。
    pub after: String,
    /// 该项变更触发的热更新范围。
    pub reload_scope: LocaleHotReloadScope,
}

/// 草稿与已提交状态之间的完整确定性变更差分。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocaleSwitchDraftDiff {
    /// JSON 导出模式版本号。
    pub schema_version: u32,
    /// 已提交修订号。
    pub committed_revision: u64,
    /// 当前是否处于草稿编辑态。
    pub has_active_draft: bool,
    /// 是否存在任何实质变更。
    pub has_changes: bool,
    /// 合并后的最高热更新范围需求。
    pub reload_scope: LocaleHotReloadScope,
    /// 是否需要触发 UI 布局重排。
    pub requires_layout_reflow: bool,
    /// 已提交活跃语言标签。
    pub committed_active_locale: String,
    /// 当前草稿（或已提交）活跃语言标签。
    pub draft_active_locale: String,
    /// 已提交最终命中语言包标签。
    pub committed_effective_locale: Option<String>,
    /// 当前草稿最终命中语言包标签。
    pub draft_effective_locale: Option<String>,
    /// 已提交最终生效书写方向。
    pub committed_effective_direction: ResolvedTextDirection,
    /// 当前草稿最终生效书写方向。
    pub draft_effective_direction: ResolvedTextDirection,
    /// 已提交回退链标签序列。
    pub committed_fallback_chain: Vec<String>,
    /// 当前草稿回退链标签序列。
    pub draft_fallback_chain: Vec<String>,
    /// 按规范顺序排列的变更条目列表。
    pub changes: Vec<LocaleSwitchChangeEntry>,
    /// 域隔离 BLAKE3 差分指纹。
    pub digest_blake3: [u8; 32],
}

impl LocaleSwitchDraftDiff {
    /// 以小写十六进制返回差分 BLAKE3 指纹。
    #[must_use]
    pub fn digest_hex(&self) -> String {
        let mut out = String::with_capacity(64);
        self.digest_hex_into(&mut out);
        out
    }

    /// 将差分 BLAKE3 指纹写入复用缓冲区（清空后输出 64 字符小写十六进制）。
    pub fn digest_hex_into(&self, out: &mut String) {
        write_hex_32_into(&self.digest_blake3, out);
    }

    fn compute_digest(&mut self) {
        let mut hasher = Blake3Hasher::new();
        hasher.write_str(I18N_LOCALE_SWITCH_DIFF_DIGEST_DOMAIN);
        hasher.write_u32(self.schema_version);
        hasher.write_u64(self.committed_revision);
        hasher.write_bool(self.has_active_draft);
        hasher.write_bool(self.has_changes);
        hasher.write_u32(self.reload_scope.discriminant());
        hasher.write_bool(self.requires_layout_reflow);
        hasher.write_str(&self.committed_active_locale);
        hasher.write_str(&self.draft_active_locale);
        write_opt_str_hash(&mut hasher, self.committed_effective_locale.as_deref());
        write_opt_str_hash(&mut hasher, self.draft_effective_locale.as_deref());
        hasher.write_u32(self.committed_effective_direction.discriminant());
        hasher.write_u32(self.draft_effective_direction.discriminant());
        write_str_slice_hash(&mut hasher, &self.committed_fallback_chain);
        write_str_slice_hash(&mut hasher, &self.draft_fallback_chain);
        hasher.write_u64(self.changes.len() as u64);
        for change in &self.changes {
            hasher.write_u32(change.kind.discriminant());
            hasher.write_str(&change.before);
            hasher.write_str(&change.after);
            hasher.write_u32(change.reload_scope.discriminant());
        }
        self.digest_blake3 = hasher.finalize();
    }
}

/// 语言切换与伪翻译调试草稿编辑操作。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocaleSwitchEditOp {
    /// 切换活跃语言标签。
    SetActiveLocale { locale_tag: String },
    /// 设置基准回退语言标签。
    SetBaseFallbackLocale { locale_tag: String },
    /// 设置显式回退链（空列表表示清空显式覆盖）。
    SetExplicitFallbackChain { locale_tags: Vec<String> },
    /// 切换伪翻译模式（同时更新为该模式默认膨胀比例，除非切换到 `Custom` 且已有非零比例）。
    SetPseudoMode { mode: PseudoTranslationMode },
    /// 设置伪翻译膨胀百分比（`0..=400`）。
    SetPseudoExpansionPercent { expansion_percent: u16 },
    /// 开关缺词高亮。
    SetHighlightMissingKeys { enabled: bool },
    /// 设置缺词高亮前缀标记。
    SetMissingKeyMarker { marker: String },
    /// 开关双向镜像模拟。
    SetSimulateBidiMirror { enabled: bool },
    /// 开关强制回退预览。
    SetForceFallbackPreview { enabled: bool },
    /// 重置所有调试开关为默认值。
    ResetDebugSettings,
}

/// 草稿编辑与提交错误。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocaleSwitchEditError {
    /// 未开启草稿事务即调用编辑或提交操作。
    NoActiveDraft,
    /// 语言标签为空或规范化后为空。
    EmptyLocaleTag,
    /// 缺词高亮标记为空。
    EmptyMissingKeyMarker,
    /// 伪翻译膨胀百分比超出允许上限。
    ExpansionPercentOutOfRange { value: u16, max: u16 },
}

impl fmt::Display for LocaleSwitchEditError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoActiveDraft => f.write_str("no active locale switch draft transaction"),
            Self::EmptyLocaleTag => f.write_str("locale tag must not be empty"),
            Self::EmptyMissingKeyMarker => f.write_str("missing key marker must not be empty"),
            Self::ExpansionPercentOutOfRange { value, max } => {
                write!(
                    f,
                    "pseudo expansion percent {value} exceeds maximum allowed {max}"
                )
            }
        }
    }
}

impl std::error::Error for LocaleSwitchEditError {}

/// 提交草稿事务后的确定性结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocaleSwitchCommitOutcome {
    /// 提交前的修订号。
    pub previous_revision: u64,
    /// 提交后的修订号（有实质变更时递增 1）。
    pub new_revision: u64,
    /// 本次提交是否应用了实质变更。
    pub applied_changes: bool,
    /// 本次提交对应的确定性变更差分。
    pub diff: LocaleSwitchDraftDiff,
    /// 提交后完整视图状态的域隔离 BLAKE3 指纹。
    pub state_hash_blake3: [u8; 32],
}

/// 经筛选与回退链解析后的语言热切换视图快照。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocaleSwitchViewSnapshot {
    /// JSON 导出模式版本号。
    pub schema_version: u32,
    /// 当前已提交修订号。
    pub committed_revision: u64,
    /// 是否存在未提交草稿。
    pub has_active_draft: bool,
    /// 当前草稿相对已提交状态是否存在实质变更。
    pub is_dirty: bool,
    /// 当前生效配置中的请求活跃语言标签。
    pub active_locale: String,
    /// 当前基准回退语言标签。
    pub base_fallback_locale: String,
    /// 当前显式回退链标签序列。
    pub explicit_fallback_chain: Vec<String>,
    /// 当前伪翻译与缺词高亮调试配置。
    pub debug_settings: LocaleDebugSettings,
    /// 当前完整解析后的回退链。
    pub fallback_chain: ResolvedFallbackChain,
    /// 覆盖率告警阈值（千分比）。
    pub coverage_warning_threshold_permille: u32,
    /// 全局词条覆盖率与缺词告警汇总。
    pub coverage_summary: LocaleCoverageSummary,
    /// 本次快照使用的过滤条件。
    pub filter: LocalePackFilter,
    /// 经筛选后可见的语言包数量。
    pub visible_pack_count: usize,
    /// 当前未提交变更所需的热更新范围。
    pub pending_reload_scope: LocaleHotReloadScope,
    /// 按规范标签字典序排列的可见语言包列表。
    pub packs: Vec<LocalePackViewItem>,
    /// 域隔离 BLAKE3 快照指纹。
    pub digest_blake3: [u8; 32],
}

impl LocaleSwitchViewSnapshot {
    /// 以小写十六进制返回快照 BLAKE3 指纹。
    #[must_use]
    pub fn digest_hex(&self) -> String {
        let mut out = String::with_capacity(64);
        self.digest_hex_into(&mut out);
        out
    }

    /// 将快照 BLAKE3 指纹写入复用缓冲区（清空后输出 64 字符小写十六进制）。
    pub fn digest_hex_into(&self, out: &mut String) {
        write_hex_32_into(&self.digest_blake3, out);
    }

    fn compute_digest(&mut self) {
        let mut hasher = Blake3Hasher::new();
        hasher.write_str(I18N_LOCALE_SWITCH_SNAPSHOT_DIGEST_DOMAIN);
        hasher.write_u32(self.schema_version);
        hasher.write_u64(self.committed_revision);
        hasher.write_bool(self.has_active_draft);
        hasher.write_bool(self.is_dirty);
        hasher.write_str(&self.active_locale);
        hasher.write_str(&self.base_fallback_locale);
        write_str_slice_hash(&mut hasher, &self.explicit_fallback_chain);
        write_debug_settings_hash(&mut hasher, &self.debug_settings);
        write_fallback_chain_hash(&mut hasher, &self.fallback_chain);
        hasher.write_u32(self.coverage_warning_threshold_permille);
        write_coverage_summary_hash(&mut hasher, &self.coverage_summary);
        write_opt_str_hash(&mut hasher, self.filter.region_code.as_deref());
        hasher.write_u32(self.filter.direction.discriminant());
        hasher.write_bool(self.filter.missing_only);
        write_opt_u32_hash(&mut hasher, self.filter.min_coverage_permille);
        hasher.write_str(&self.filter.keyword);
        hasher.write_u64(self.visible_pack_count as u64);
        hasher.write_u32(self.pending_reload_scope.discriminant());
        hasher.write_u64(self.packs.len() as u64);
        for item in &self.packs {
            hasher.write_str(&item.locale_tag);
            hasher.write_str(&item.display_name);
            hasher.write_str(&item.native_name);
            hasher.write_str(&item.region_code);
            hasher.write_u32(item.direction.discriminant());
            hasher.write_u32(item.availability.discriminant());
            hasher.write_u64(item.total_required_keys as u64);
            hasher.write_u64(item.translated_key_count as u64);
            hasher.write_u64(item.missing_key_count as u64);
            hasher.write_u32(item.coverage_permille);
            hasher.write_bool(item.has_missing_warning);
            hasher.write_bool(item.is_active);
            hasher.write_bool(item.is_effective_resolved);
            hasher.write_bool(item.in_fallback_chain);
            hasher.write_bool(item.is_base_fallback);
            write_str_slice_hash(&mut hasher, &item.fallback_hints);
            write_str_set_hash(&mut hasher, &item.missing_keys);
            write_str_set_hash(&mut hasher, &item.tags);
        }
        self.digest_blake3 = hasher.finalize();
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct LocaleSwitchConfigState {
    active_locale: String,
    base_fallback_locale: String,
    explicit_fallback_chain: Vec<String>,
    debug_settings: LocaleDebugSettings,
}

/// UI 层运行时语言热切换、回退链解析与伪翻译调试视图状态机。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocaleSwitchViewState {
    packs: BTreeMap<String, LocalePackDescriptor>,
    committed: LocaleSwitchConfigState,
    draft: Option<LocaleSwitchConfigState>,
    committed_revision: u64,
    coverage_warning_threshold_permille: u32,
}

impl LocaleSwitchViewState {
    /// 由语言包描述符列表与初始活跃/基准回退语言构造视图状态。
    ///
    /// 输入描述符的顺序不会影响内部状态、指纹或快照输出；若出现重复的规范化语言标签，保留字典序更小显示名或后者覆盖后的规范副本（按规范化标签插入 `BTreeMap` 并统一规范化）。
    #[must_use]
    pub fn from_descriptors(
        descriptors: &[LocalePackDescriptor],
        active_locale: impl AsRef<str>,
        base_fallback_locale: impl AsRef<str>,
    ) -> Self {
        let mut packs = BTreeMap::new();
        for desc in descriptors {
            let mut normalized = desc.clone();
            normalized.locale_tag = normalize_locale_tag_canonical(&desc.locale_tag);
            if normalized.locale_tag.is_empty() {
                continue;
            }
            if normalized.region_code.is_empty() {
                normalized.region_code = extract_region_code(&normalized.locale_tag);
            } else {
                normalized.region_code = normalized.region_code.trim().to_ascii_uppercase();
            }
            let mut canonical_hints = Vec::new();
            let mut seen_hints = BTreeSet::new();
            for hint in &normalized.fallback_hints {
                let h = normalize_locale_tag_canonical(hint);
                if !h.is_empty() && h != normalized.locale_tag && seen_hints.insert(h.clone()) {
                    canonical_hints.push(h);
                }
            }
            normalized.fallback_hints = canonical_hints;
            packs.insert(normalized.locale_tag.clone(), normalized);
        }

        let base_norm = {
            let candidate = normalize_locale_tag_canonical(base_fallback_locale.as_ref());
            if candidate.is_empty() {
                DEFAULT_LOCALE_FALLBACK_TAG.to_owned()
            } else {
                candidate
            }
        };
        let active_norm = {
            let candidate = normalize_locale_tag_canonical(active_locale.as_ref());
            if candidate.is_empty() {
                base_norm.clone()
            } else {
                candidate
            }
        };

        Self {
            packs,
            committed: LocaleSwitchConfigState {
                active_locale: active_norm,
                base_fallback_locale: base_norm,
                explicit_fallback_chain: Vec::new(),
                debug_settings: LocaleDebugSettings::default(),
            },
            draft: None,
            committed_revision: 0,
            coverage_warning_threshold_permille: DEFAULT_COVERAGE_WARNING_THRESHOLD_PERMILLE,
        }
    }

    /// 配置缺词/低覆盖率告警阈值（千分比，自动钳制到 `0..=1000`）。
    #[must_use]
    pub const fn with_coverage_warning_threshold_permille(
        mut self,
        threshold_permille: u32,
    ) -> Self {
        self.coverage_warning_threshold_permille = if threshold_permille > 1000 {
            1000
        } else {
            threshold_permille
        };
        self
    }

    /// 返回已注册语言包数量。
    #[must_use]
    pub fn len(&self) -> usize {
        self.packs.len()
    }

    /// 若尚未注册任何语言包则返回 `true`。
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.packs.is_empty()
    }

    /// 返回当前已提交修订号。
    #[must_use]
    pub const fn committed_revision(&self) -> u64 {
        self.committed_revision
    }

    /// 返回当前是否处于草稿编辑事务中。
    #[must_use]
    pub const fn has_active_draft(&self) -> bool {
        self.draft.is_some()
    }

    /// 返回当前活动配置（草稿优先）中的活跃语言标签。
    #[must_use]
    pub fn active_locale(&self) -> &str {
        &self.active_config().active_locale
    }

    /// 返回已提交配置中的活跃语言标签。
    #[must_use]
    pub fn committed_active_locale(&self) -> &str {
        &self.committed.active_locale
    }

    /// 返回当前活动配置中的基准回退语言标签。
    #[must_use]
    pub fn base_fallback_locale(&self) -> &str {
        &self.active_config().base_fallback_locale
    }

    /// 返回当前活动配置中的伪翻译与缺词高亮调试开关。
    #[must_use]
    pub fn debug_settings(&self) -> &LocaleDebugSettings {
        &self.active_config().debug_settings
    }

    /// 开启草稿编辑事务（若已有草稿则保持幂等）。
    pub fn begin_draft(&mut self) {
        if self.draft.is_none() {
            self.draft = Some(self.committed.clone());
        }
    }

    /// 在当前草稿事务中应用单项编辑操作；返回 `Ok(true)` 表示状态发生变化，`Ok(false)` 表示幂等无变化。
    pub fn apply_edit(&mut self, op: LocaleSwitchEditOp) -> Result<bool, LocaleSwitchEditError> {
        let Some(draft) = self.draft.as_mut() else {
            return Err(LocaleSwitchEditError::NoActiveDraft);
        };

        match op {
            LocaleSwitchEditOp::SetActiveLocale { locale_tag } => {
                let normalized = normalize_locale_tag_canonical(&locale_tag);
                if normalized.is_empty() {
                    return Err(LocaleSwitchEditError::EmptyLocaleTag);
                }
                if draft.active_locale == normalized {
                    Ok(false)
                } else {
                    draft.active_locale = normalized;
                    Ok(true)
                }
            }
            LocaleSwitchEditOp::SetBaseFallbackLocale { locale_tag } => {
                let normalized = normalize_locale_tag_canonical(&locale_tag);
                if normalized.is_empty() {
                    return Err(LocaleSwitchEditError::EmptyLocaleTag);
                }
                if draft.base_fallback_locale == normalized {
                    Ok(false)
                } else {
                    draft.base_fallback_locale = normalized;
                    Ok(true)
                }
            }
            LocaleSwitchEditOp::SetExplicitFallbackChain { locale_tags } => {
                let mut canonical = Vec::new();
                let mut seen = BTreeSet::new();
                for tag in locale_tags {
                    let normalized = normalize_locale_tag_canonical(&tag);
                    if normalized.is_empty() {
                        return Err(LocaleSwitchEditError::EmptyLocaleTag);
                    }
                    if seen.insert(normalized.clone()) {
                        canonical.push(normalized);
                    }
                }
                if draft.explicit_fallback_chain == canonical {
                    Ok(false)
                } else {
                    draft.explicit_fallback_chain = canonical;
                    Ok(true)
                }
            }
            LocaleSwitchEditOp::SetPseudoMode { mode } => {
                let target_expansion = match mode {
                    PseudoTranslationMode::Custom
                        if draft.debug_settings.pseudo_expansion_percent > 0 =>
                    {
                        draft.debug_settings.pseudo_expansion_percent
                    }
                    _ => mode.default_expansion_percent(),
                };
                if draft.debug_settings.pseudo_mode == mode
                    && draft.debug_settings.pseudo_expansion_percent == target_expansion
                {
                    Ok(false)
                } else {
                    draft.debug_settings.pseudo_mode = mode;
                    draft.debug_settings.pseudo_expansion_percent = target_expansion;
                    Ok(true)
                }
            }
            LocaleSwitchEditOp::SetPseudoExpansionPercent { expansion_percent } => {
                if expansion_percent > MAX_PSEUDO_EXPANSION_PERCENT {
                    return Err(LocaleSwitchEditError::ExpansionPercentOutOfRange {
                        value: expansion_percent,
                        max: MAX_PSEUDO_EXPANSION_PERCENT,
                    });
                }
                if draft.debug_settings.pseudo_expansion_percent == expansion_percent {
                    Ok(false)
                } else {
                    draft.debug_settings.pseudo_expansion_percent = expansion_percent;
                    Ok(true)
                }
            }
            LocaleSwitchEditOp::SetHighlightMissingKeys { enabled } => {
                if draft.debug_settings.highlight_missing_keys == enabled {
                    Ok(false)
                } else {
                    draft.debug_settings.highlight_missing_keys = enabled;
                    Ok(true)
                }
            }
            LocaleSwitchEditOp::SetMissingKeyMarker { marker } => {
                let trimmed = marker.trim().to_owned();
                if trimmed.is_empty() {
                    return Err(LocaleSwitchEditError::EmptyMissingKeyMarker);
                }
                if draft.debug_settings.missing_key_marker == trimmed {
                    Ok(false)
                } else {
                    draft.debug_settings.missing_key_marker = trimmed;
                    Ok(true)
                }
            }
            LocaleSwitchEditOp::SetSimulateBidiMirror { enabled } => {
                if draft.debug_settings.simulate_bidi_mirror == enabled {
                    Ok(false)
                } else {
                    draft.debug_settings.simulate_bidi_mirror = enabled;
                    Ok(true)
                }
            }
            LocaleSwitchEditOp::SetForceFallbackPreview { enabled } => {
                if draft.debug_settings.force_fallback_preview == enabled {
                    Ok(false)
                } else {
                    draft.debug_settings.force_fallback_preview = enabled;
                    Ok(true)
                }
            }
            LocaleSwitchEditOp::ResetDebugSettings => {
                let defaults = LocaleDebugSettings::default();
                if draft.debug_settings == defaults {
                    Ok(false)
                } else {
                    draft.debug_settings = defaults;
                    Ok(true)
                }
            }
        }
    }

    /// 预览当前活动状态相对已提交状态的确定性变更差分与热更新范围。
    #[must_use]
    pub fn diff_against_committed(&self) -> LocaleSwitchDraftDiff {
        let committed_chain = self.resolve_fallback_chain_for(&self.committed);
        let active_cfg = self.active_config();
        let draft_chain = self.resolve_fallback_chain_for(active_cfg);

        let mut changes = Vec::new();
        let mut reload_scope = LocaleHotReloadScope::None;

        if self.committed.active_locale != active_cfg.active_locale {
            let scope = LocaleHotReloadScope::FullLocaleReload;
            reload_scope = reload_scope.max_requirement(scope);
            changes.push(LocaleSwitchChangeEntry {
                kind: LocaleSwitchChangeKind::ActiveLocaleChanged,
                before: self.committed.active_locale.clone(),
                after: active_cfg.active_locale.clone(),
                reload_scope: scope,
            });
        }

        if self.committed.base_fallback_locale != active_cfg.base_fallback_locale {
            let scope = LocaleHotReloadScope::FullLocaleReload;
            reload_scope = reload_scope.max_requirement(scope);
            changes.push(LocaleSwitchChangeEntry {
                kind: LocaleSwitchChangeKind::BaseFallbackLocaleChanged,
                before: self.committed.base_fallback_locale.clone(),
                after: active_cfg.base_fallback_locale.clone(),
                reload_scope: scope,
            });
        }

        if self.committed.explicit_fallback_chain != active_cfg.explicit_fallback_chain {
            let scope = LocaleHotReloadScope::FullLocaleReload;
            reload_scope = reload_scope.max_requirement(scope);
            changes.push(LocaleSwitchChangeEntry {
                kind: LocaleSwitchChangeKind::ExplicitFallbackChainChanged,
                before: self.committed.explicit_fallback_chain.join(" -> "),
                after: active_cfg.explicit_fallback_chain.join(" -> "),
                reload_scope: scope,
            });
        }

        if self.committed.debug_settings.pseudo_mode != active_cfg.debug_settings.pseudo_mode {
            let scope = LocaleHotReloadScope::LayoutReflow;
            reload_scope = reload_scope.max_requirement(scope);
            changes.push(LocaleSwitchChangeEntry {
                kind: LocaleSwitchChangeKind::PseudoModeChanged,
                before: self
                    .committed
                    .debug_settings
                    .pseudo_mode
                    .as_str()
                    .to_owned(),
                after: active_cfg.debug_settings.pseudo_mode.as_str().to_owned(),
                reload_scope: scope,
            });
        }

        if self.committed.debug_settings.pseudo_expansion_percent
            != active_cfg.debug_settings.pseudo_expansion_percent
        {
            let scope = LocaleHotReloadScope::LayoutReflow;
            reload_scope = reload_scope.max_requirement(scope);
            changes.push(LocaleSwitchChangeEntry {
                kind: LocaleSwitchChangeKind::PseudoExpansionChanged,
                before: self
                    .committed
                    .debug_settings
                    .pseudo_expansion_percent
                    .to_string(),
                after: active_cfg
                    .debug_settings
                    .pseudo_expansion_percent
                    .to_string(),
                reload_scope: scope,
            });
        }

        if self.committed.debug_settings.highlight_missing_keys
            != active_cfg.debug_settings.highlight_missing_keys
        {
            let scope = LocaleHotReloadScope::DebugOverlayOnly;
            reload_scope = reload_scope.max_requirement(scope);
            changes.push(LocaleSwitchChangeEntry {
                kind: LocaleSwitchChangeKind::HighlightMissingKeysChanged,
                before: self
                    .committed
                    .debug_settings
                    .highlight_missing_keys
                    .to_string(),
                after: active_cfg.debug_settings.highlight_missing_keys.to_string(),
                reload_scope: scope,
            });
        }

        if self.committed.debug_settings.missing_key_marker
            != active_cfg.debug_settings.missing_key_marker
        {
            let scope = LocaleHotReloadScope::DebugOverlayOnly;
            reload_scope = reload_scope.max_requirement(scope);
            changes.push(LocaleSwitchChangeEntry {
                kind: LocaleSwitchChangeKind::MissingKeyMarkerChanged,
                before: self.committed.debug_settings.missing_key_marker.clone(),
                after: active_cfg.debug_settings.missing_key_marker.clone(),
                reload_scope: scope,
            });
        }

        if self.committed.debug_settings.simulate_bidi_mirror
            != active_cfg.debug_settings.simulate_bidi_mirror
        {
            let scope = LocaleHotReloadScope::LayoutReflow;
            reload_scope = reload_scope.max_requirement(scope);
            changes.push(LocaleSwitchChangeEntry {
                kind: LocaleSwitchChangeKind::BidiMirrorSimulationChanged,
                before: self
                    .committed
                    .debug_settings
                    .simulate_bidi_mirror
                    .to_string(),
                after: active_cfg.debug_settings.simulate_bidi_mirror.to_string(),
                reload_scope: scope,
            });
        }

        if self.committed.debug_settings.force_fallback_preview
            != active_cfg.debug_settings.force_fallback_preview
        {
            let scope = LocaleHotReloadScope::TextOnly;
            reload_scope = reload_scope.max_requirement(scope);
            changes.push(LocaleSwitchChangeEntry {
                kind: LocaleSwitchChangeKind::ForceFallbackPreviewChanged,
                before: self
                    .committed
                    .debug_settings
                    .force_fallback_preview
                    .to_string(),
                after: active_cfg.debug_settings.force_fallback_preview.to_string(),
                reload_scope: scope,
            });
        }

        if committed_chain.effective_direction != draft_chain.effective_direction {
            let scope = LocaleHotReloadScope::LayoutReflow;
            reload_scope = reload_scope.max_requirement(scope);
            changes.push(LocaleSwitchChangeEntry {
                kind: LocaleSwitchChangeKind::EffectiveDirectionChanged,
                before: committed_chain.effective_direction.as_str().to_owned(),
                after: draft_chain.effective_direction.as_str().to_owned(),
                reload_scope: scope,
            });
        }

        if committed_chain.effective_locale != draft_chain.effective_locale {
            let scope = LocaleHotReloadScope::FullLocaleReload;
            reload_scope = reload_scope.max_requirement(scope);
            changes.push(LocaleSwitchChangeEntry {
                kind: LocaleSwitchChangeKind::EffectiveLocaleChanged,
                before: committed_chain
                    .effective_locale
                    .clone()
                    .unwrap_or_else(|| "none".to_owned()),
                after: draft_chain
                    .effective_locale
                    .clone()
                    .unwrap_or_else(|| "none".to_owned()),
                reload_scope: scope,
            });
        }

        changes.sort_by_key(|entry| entry.kind.discriminant());

        let has_changes = !changes.is_empty();
        let committed_fallback_chain = committed_chain
            .hops
            .iter()
            .map(|hop| hop.locale_tag.clone())
            .collect();
        let draft_fallback_chain = draft_chain
            .hops
            .iter()
            .map(|hop| hop.locale_tag.clone())
            .collect();

        let mut diff = LocaleSwitchDraftDiff {
            schema_version: I18N_LOCALE_SWITCH_VIEW_SCHEMA_VERSION,
            committed_revision: self.committed_revision,
            has_active_draft: self.draft.is_some(),
            has_changes,
            reload_scope,
            requires_layout_reflow: reload_scope.requires_layout_reflow(),
            committed_active_locale: self.committed.active_locale.clone(),
            draft_active_locale: active_cfg.active_locale.clone(),
            committed_effective_locale: committed_chain.effective_locale,
            draft_effective_locale: draft_chain.effective_locale,
            committed_effective_direction: committed_chain.effective_direction,
            draft_effective_direction: draft_chain.effective_direction,
            committed_fallback_chain,
            draft_fallback_chain,
            changes,
            digest_blake3: [0_u8; 32],
        };
        diff.compute_digest();
        diff
    }

    /// 提交当前草稿事务为新的已提交状态，返回变更集与新状态哈希。
    pub fn commit(&mut self) -> Result<LocaleSwitchCommitOutcome, LocaleSwitchEditError> {
        if self.draft.is_none() {
            return Err(LocaleSwitchEditError::NoActiveDraft);
        }
        let diff = self.diff_against_committed();
        let previous_revision = self.committed_revision;
        let applied_changes = diff.has_changes;

        if let Some(draft) = self.draft.take() {
            self.committed = draft;
        }
        if applied_changes {
            self.committed_revision = self.committed_revision.saturating_add(1);
        }

        let state_hash_blake3 = self.state_hash();
        Ok(LocaleSwitchCommitOutcome {
            previous_revision,
            new_revision: self.committed_revision,
            applied_changes,
            diff,
            state_hash_blake3,
        })
    }

    /// 放弃当前草稿并回滚至已提交状态；若存在活动草稿则返回 `true`，否则返回 `false`。
    pub fn discard(&mut self) -> bool {
        self.draft.take().is_some()
    }

    /// 解析当前活动配置（草稿优先）的完整确定性语言回退链。
    #[must_use]
    pub fn resolve_fallback_chain(&self) -> ResolvedFallbackChain {
        self.resolve_fallback_chain_for(self.active_config())
    }

    /// 计算全部已注册语言包与当前生效语言的覆盖率及缺词告警汇总。
    #[must_use]
    pub fn coverage_summary(&self) -> LocaleCoverageSummary {
        let chain = self.resolve_fallback_chain();
        self.compute_coverage_summary(&chain)
    }

    /// 按当前活动配置的伪翻译、缺词高亮与双向镜像调试设置生成预览文本。
    #[must_use]
    pub fn preview_sample_text(
        &self,
        key: &str,
        source_text: Option<&str>,
        translated_text: Option<&str>,
    ) -> String {
        let mut out = String::new();
        self.preview_sample_text_into(key, source_text, translated_text, &mut out);
        out
    }

    /// 将预览文本写入复用缓冲区 `out`（清空后填充，确保缓冲复用逐字节一致）。
    pub fn preview_sample_text_into(
        &self,
        key: &str,
        source_text: Option<&str>,
        translated_text: Option<&str>,
        out: &mut String,
    ) {
        out.clear();
        let cfg = self.active_config();
        let debug = &cfg.debug_settings;
        let chain = self.resolve_fallback_chain_for(cfg);

        let mut body = String::new();
        let active_translated = if debug.force_fallback_preview {
            None
        } else {
            translated_text.filter(|text| !text.is_empty())
        };

        if let Some(text) = active_translated {
            if debug.pseudo_mode.is_enabled() {
                pseudolocalize_text_into(text, &debug.to_pseudo_locale_config(), &mut body);
            } else {
                body.push_str(text);
            }
        } else if debug.highlight_missing_keys {
            body.push_str(&debug.missing_key_marker);
            body.push(' ');
            body.push_str(key);
            if let Some(src) = source_text.filter(|text| !text.is_empty()) {
                body.push_str(": ");
                if debug.pseudo_mode.is_enabled() {
                    let mut pseudo_src = String::new();
                    pseudolocalize_text_into(
                        src,
                        &debug.to_pseudo_locale_config(),
                        &mut pseudo_src,
                    );
                    body.push_str(&pseudo_src);
                } else {
                    body.push_str(src);
                }
            }
        } else if let Some(src) = source_text.filter(|text| !text.is_empty()) {
            if debug.pseudo_mode.is_enabled() {
                pseudolocalize_text_into(src, &debug.to_pseudo_locale_config(), &mut body);
            } else {
                body.push_str(src);
            }
        } else {
            body.push_str(key);
        }

        if debug.effective_bidi_mirror() {
            let isolate = match chain.effective_direction {
                ResolvedTextDirection::Rtl => BIDI_RLI,
                ResolvedTextDirection::Ltr => BIDI_LRI,
            };
            out.push(isolate);
            out.push_str(&body);
            out.push(BIDI_PDI);
        } else {
            out.push_str(&body);
        }
    }

    /// 生成经区域/书写方向/缺词告警/覆盖率/关键词筛选后的确定性视图快照。
    #[must_use]
    pub fn view_snapshot(&self, filter: &LocalePackFilter) -> LocaleSwitchViewSnapshot {
        let cfg = self.active_config();
        let diff = self.diff_against_committed();
        let fallback_chain = self.resolve_fallback_chain_for(cfg);
        let coverage_summary = self.compute_coverage_summary(&fallback_chain);

        let chain_tags: BTreeSet<&str> = fallback_chain
            .hops
            .iter()
            .map(|hop| hop.locale_tag.as_str())
            .collect();
        let keyword_lower = filter.keyword.trim().to_lowercase();
        let region_filter = filter
            .region_code
            .as_deref()
            .map(|r| r.trim().to_ascii_uppercase())
            .filter(|r| !r.is_empty());

        let mut packs = Vec::new();
        for desc in self.packs.values() {
            let coverage_permille = desc.coverage_permille();
            let missing_key_count = desc.missing_key_count();
            let has_missing_warning =
                desc.has_missing_warning(self.coverage_warning_threshold_permille);

            if let Some(region) = region_filter.as_deref()
                && desc.region_code != region
            {
                continue;
            }
            if !filter.direction.matches(desc.direction) {
                continue;
            }
            if filter.missing_only && !has_missing_warning {
                continue;
            }
            if let Some(min_cov) = filter.min_coverage_permille
                && coverage_permille < min_cov
            {
                continue;
            }
            if !keyword_lower.is_empty() && !matches_pack_keyword(desc, &keyword_lower) {
                continue;
            }

            packs.push(LocalePackViewItem {
                locale_tag: desc.locale_tag.clone(),
                display_name: desc.display_name.clone(),
                native_name: desc.native_name.clone(),
                region_code: desc.region_code.clone(),
                direction: desc.direction,
                availability: desc.availability,
                total_required_keys: desc.total_required_keys,
                translated_key_count: desc.effective_translated_count(),
                missing_key_count,
                coverage_permille,
                has_missing_warning,
                is_active: desc.locale_tag == cfg.active_locale,
                is_effective_resolved: fallback_chain.effective_locale.as_deref()
                    == Some(desc.locale_tag.as_str()),
                in_fallback_chain: chain_tags.contains(desc.locale_tag.as_str()),
                is_base_fallback: desc.locale_tag == cfg.base_fallback_locale,
                fallback_hints: desc.fallback_hints.clone(),
                missing_keys: desc.missing_keys.clone(),
                tags: desc.tags.clone(),
            });
        }

        let visible_pack_count = packs.len();
        let mut snapshot = LocaleSwitchViewSnapshot {
            schema_version: I18N_LOCALE_SWITCH_VIEW_SCHEMA_VERSION,
            committed_revision: self.committed_revision,
            has_active_draft: self.draft.is_some(),
            is_dirty: diff.has_changes,
            active_locale: cfg.active_locale.clone(),
            base_fallback_locale: cfg.base_fallback_locale.clone(),
            explicit_fallback_chain: cfg.explicit_fallback_chain.clone(),
            debug_settings: cfg.debug_settings.clone(),
            fallback_chain,
            coverage_warning_threshold_permille: self.coverage_warning_threshold_permille,
            coverage_summary,
            filter: filter.clone(),
            visible_pack_count,
            pending_reload_scope: diff.reload_scope,
            packs,
            digest_blake3: [0_u8; 32],
        };
        snapshot.compute_digest();
        snapshot
    }

    /// 计算当前完整视图状态（语言包目录、已提交配置与草稿状态）的域隔离 BLAKE3 指纹。
    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_str(I18N_LOCALE_SWITCH_STATE_DIGEST_DOMAIN);
        hasher.write_u32(I18N_LOCALE_SWITCH_VIEW_SCHEMA_VERSION);
        hasher.write_u64(self.committed_revision);
        hasher.write_u32(self.coverage_warning_threshold_permille);

        hasher.write_u64(self.packs.len() as u64);
        for desc in self.packs.values() {
            hasher.write_str(&desc.locale_tag);
            hasher.write_str(&desc.display_name);
            hasher.write_str(&desc.native_name);
            hasher.write_str(&desc.region_code);
            hasher.write_u32(desc.direction.discriminant());
            hasher.write_u32(desc.availability.discriminant());
            hasher.write_u64(desc.total_required_keys as u64);
            hasher.write_u64(desc.translated_key_count as u64);
            write_str_set_hash(&mut hasher, &desc.missing_keys);
            write_str_slice_hash(&mut hasher, &desc.fallback_hints);
            write_str_set_hash(&mut hasher, &desc.tags);
        }

        write_config_state_hash(&mut hasher, &self.committed);
        hasher.write_bool(self.draft.is_some());
        if let Some(draft) = &self.draft {
            write_config_state_hash(&mut hasher, draft);
        }

        hasher.finalize()
    }

    /// 以小写十六进制返回当前完整状态指纹。
    #[must_use]
    pub fn state_hash_hex(&self) -> String {
        let mut out = String::with_capacity(64);
        self.state_hash_hex_into(&mut out);
        out
    }

    /// 将当前完整状态指纹写入复用缓冲区（清空后输出 64 字符小写十六进制）。
    pub fn state_hash_hex_into(&self, out: &mut String) {
        let hash = self.state_hash();
        write_hex_32_into(&hash, out);
    }

    fn active_config(&self) -> &LocaleSwitchConfigState {
        self.draft.as_ref().unwrap_or(&self.committed)
    }

    fn resolve_fallback_chain_for(&self, cfg: &LocaleSwitchConfigState) -> ResolvedFallbackChain {
        let mut candidates: Vec<(String, &'static str)> = Vec::new();
        let mut seen = BTreeSet::new();

        // 1. 活跃语言及其父级子标签截断链
        for (idx, tag) in expand_bcp47_parents(&cfg.active_locale)
            .into_iter()
            .enumerate()
        {
            let reason = if idx == 0 {
                "requested_active_locale"
            } else {
                "bcp47_parent_fallback"
            };
            push_fallback_candidate(&mut candidates, &mut seen, tag, reason);
        }

        // 2. 已匹配活跃语言或父级语言包声明的回退提示
        let initial_tags: Vec<String> = candidates.iter().map(|(tag, _)| tag.clone()).collect();
        for tag in initial_tags {
            if let Some(pack) = self.packs.get(&tag) {
                for hint in &pack.fallback_hints {
                    push_fallback_candidate(
                        &mut candidates,
                        &mut seen,
                        hint.clone(),
                        "pack_fallback_hint",
                    );
                }
            }
        }

        // 3. 显式回退链覆盖
        for tag in &cfg.explicit_fallback_chain {
            for parent in expand_bcp47_parents(tag) {
                push_fallback_candidate(
                    &mut candidates,
                    &mut seen,
                    parent,
                    "explicit_fallback_chain",
                );
            }
        }

        // 4. 基准回退语言及其父级
        for (idx, tag) in expand_bcp47_parents(&cfg.base_fallback_locale)
            .into_iter()
            .enumerate()
        {
            let reason = if idx == 0 {
                "base_fallback_locale"
            } else {
                "base_fallback_parent"
            };
            push_fallback_candidate(&mut candidates, &mut seen, tag, reason);
        }

        let force_skip_first = cfg.debug_settings.force_fallback_preview
            && candidates.len() > 1
            && candidates
                .iter()
                .skip(1)
                .any(|(tag, _)| self.packs.contains_key(tag));

        let mut hops = Vec::new();
        let mut effective_locale: Option<String> = None;
        let mut missing_hop_count = 0_usize;

        for (step_index, (tag, base_reason)) in candidates.into_iter().enumerate() {
            let pack = self.packs.get(&tag);
            let direction = pack.map_or_else(
                || {
                    if is_rtl_locale_tag(&tag) {
                        ResolvedTextDirection::Rtl
                    } else {
                        ResolvedTextDirection::Ltr
                    }
                },
                |desc| desc.direction,
            );

            if step_index == 0 && force_skip_first {
                missing_hop_count += 1;
                hops.push(LocaleFallbackHop {
                    step_index,
                    locale_tag: tag,
                    direction,
                    status: LocaleFallbackHopStatus::SkippedMissingPack,
                    coverage_permille: pack.map(LocalePackDescriptor::coverage_permille),
                    missing_key_count: pack.map(LocalePackDescriptor::missing_key_count),
                    reason: "forced_fallback_preview".to_owned(),
                });
                continue;
            }

            match pack {
                Some(desc) => {
                    let status = if effective_locale.is_none() {
                        effective_locale = Some(desc.locale_tag.clone());
                        LocaleFallbackHopStatus::ResolvedPack
                    } else {
                        LocaleFallbackHopStatus::FallbackCandidate
                    };
                    hops.push(LocaleFallbackHop {
                        step_index,
                        locale_tag: desc.locale_tag.clone(),
                        direction: desc.direction,
                        status,
                        coverage_permille: Some(desc.coverage_permille()),
                        missing_key_count: Some(desc.missing_key_count()),
                        reason: base_reason.to_owned(),
                    });
                }
                None => {
                    missing_hop_count += 1;
                    hops.push(LocaleFallbackHop {
                        step_index,
                        locale_tag: tag,
                        direction,
                        status: LocaleFallbackHopStatus::SkippedMissingPack,
                        coverage_permille: None,
                        missing_key_count: None,
                        reason: format!("{base_reason}_pack_missing"),
                    });
                }
            }
        }

        if effective_locale.is_none() {
            hops.push(LocaleFallbackHop {
                step_index: hops.len(),
                locale_tag: cfg.base_fallback_locale.clone(),
                direction: if is_rtl_locale_tag(&cfg.base_fallback_locale) {
                    ResolvedTextDirection::Rtl
                } else {
                    ResolvedTextDirection::Ltr
                },
                status: LocaleFallbackHopStatus::FallbackExhausted,
                coverage_permille: None,
                missing_key_count: None,
                reason: "no_registered_pack_matched".to_owned(),
            });
        }

        let base_direction = effective_locale
            .as_deref()
            .and_then(|tag| self.packs.get(tag))
            .map_or_else(
                || {
                    if is_rtl_locale_tag(&cfg.active_locale) {
                        ResolvedTextDirection::Rtl
                    } else {
                        ResolvedTextDirection::Ltr
                    }
                },
                |desc| desc.direction,
            );

        let bidi_mirrored = cfg.debug_settings.effective_bidi_mirror();
        let effective_direction = if bidi_mirrored {
            flip_direction(base_direction)
        } else {
            base_direction
        };

        if cfg.debug_settings.pseudo_mode.is_enabled() {
            let pseudo_tag = if bidi_mirrored {
                "ar-XB".to_owned()
            } else {
                "en-XA".to_owned()
            };
            hops.push(LocaleFallbackHop {
                step_index: hops.len(),
                locale_tag: pseudo_tag,
                direction: effective_direction,
                status: LocaleFallbackHopStatus::PseudoOverlay,
                coverage_permille: effective_locale
                    .as_deref()
                    .and_then(|tag| self.packs.get(tag))
                    .map(LocalePackDescriptor::coverage_permille),
                missing_key_count: effective_locale
                    .as_deref()
                    .and_then(|tag| self.packs.get(tag))
                    .map(LocalePackDescriptor::missing_key_count),
                reason: format!(
                    "pseudo_overlay_{}_plus_{}pct",
                    cfg.debug_settings.pseudo_mode.as_str(),
                    cfg.debug_settings.effective_expansion_percent()
                ),
            });
        }

        let used_fallback = effective_locale.as_deref() != Some(cfg.active_locale.as_str());

        ResolvedFallbackChain {
            requested_locale: cfg.active_locale.clone(),
            effective_locale,
            base_direction,
            effective_direction,
            bidi_mirrored,
            hops,
            used_fallback,
            missing_hop_count,
        }
    }

    fn compute_coverage_summary(&self, chain: &ResolvedFallbackChain) -> LocaleCoverageSummary {
        let total_pack_count = self.packs.len();
        let mut ltr_pack_count = 0_usize;
        let mut rtl_pack_count = 0_usize;
        let mut complete_pack_count = 0_usize;
        let mut missing_warning_pack_count = 0_usize;
        let mut total_missing_key_warnings = 0_usize;
        let mut coverage_sum = 0_u64;

        for desc in self.packs.values() {
            match desc.direction {
                ResolvedTextDirection::Ltr => ltr_pack_count += 1,
                ResolvedTextDirection::Rtl => rtl_pack_count += 1,
            }
            let cov = desc.coverage_permille();
            let missing = desc.missing_key_count();
            coverage_sum += u64::from(cov);
            total_missing_key_warnings = total_missing_key_warnings.saturating_add(missing);
            if cov == 1000 && missing == 0 {
                complete_pack_count += 1;
            }
            if desc.has_missing_warning(self.coverage_warning_threshold_permille) {
                missing_warning_pack_count += 1;
            }
        }

        let average_coverage_permille = if total_pack_count == 0 {
            1000
        } else {
            (coverage_sum / (total_pack_count as u64)) as u32
        };

        let (active_coverage_permille, active_missing_key_count) = chain
            .effective_locale
            .as_deref()
            .and_then(|tag| self.packs.get(tag))
            .map_or((0, 0), |desc| {
                (desc.coverage_permille(), desc.missing_key_count())
            });

        LocaleCoverageSummary {
            total_pack_count,
            ltr_pack_count,
            rtl_pack_count,
            complete_pack_count,
            missing_warning_pack_count,
            total_missing_key_warnings,
            average_coverage_permille,
            active_coverage_permille,
            active_missing_key_count,
        }
    }
}

/// 将 [`LocaleSwitchViewSnapshot`] 格式化为确定性 LF 换行 JSON 字符串。
#[must_use]
pub fn format_locale_switch_snapshot_json(snapshot: &LocaleSwitchViewSnapshot) -> String {
    let mut out = String::new();
    format_locale_switch_snapshot_json_into(snapshot, &mut out);
    out
}

/// 将 [`LocaleSwitchViewSnapshot`] 写入复用缓冲区 `out`（清空后输出确定性 LF JSON）。
pub fn format_locale_switch_snapshot_json_into(
    snapshot: &LocaleSwitchViewSnapshot,
    out: &mut String,
) {
    out.clear();
    out.push_str("{\n");

    out.push_str("  \"schema_version\": ");
    push_u32_into(out, snapshot.schema_version);
    out.push_str(",\n");

    out.push_str("  \"committed_revision\": ");
    push_u64_into(out, snapshot.committed_revision);
    out.push_str(",\n");

    out.push_str("  \"has_active_draft\": ");
    push_bool_into(out, snapshot.has_active_draft);
    out.push_str(",\n");

    out.push_str("  \"is_dirty\": ");
    push_bool_into(out, snapshot.is_dirty);
    out.push_str(",\n");

    out.push_str("  \"active_locale\": ");
    push_json_str(out, &snapshot.active_locale);
    out.push_str(",\n");

    out.push_str("  \"base_fallback_locale\": ");
    push_json_str(out, &snapshot.base_fallback_locale);
    out.push_str(",\n");

    out.push_str("  \"explicit_fallback_chain\": ");
    push_json_str_array(out, &snapshot.explicit_fallback_chain);
    out.push_str(",\n");

    out.push_str("  \"coverage_warning_threshold_permille\": ");
    push_u32_into(out, snapshot.coverage_warning_threshold_permille);
    out.push_str(",\n");

    out.push_str("  \"pending_reload_scope\": ");
    push_json_str(out, snapshot.pending_reload_scope.as_str());
    out.push_str(",\n");

    out.push_str("  \"visible_pack_count\": ");
    push_usize_into(out, snapshot.visible_pack_count);
    out.push_str(",\n");

    out.push_str("  \"digest_blake3\": ");
    push_json_hex_32(out, &snapshot.digest_blake3);
    out.push_str(",\n");

    out.push_str("  \"debug_settings\": {\n");
    out.push_str("    \"pseudo_mode\": ");
    push_json_str(out, snapshot.debug_settings.pseudo_mode.as_str());
    out.push_str(",\n");
    out.push_str("    \"pseudo_expansion_percent\": ");
    push_u32_into(
        out,
        u32::from(snapshot.debug_settings.pseudo_expansion_percent),
    );
    out.push_str(",\n");
    out.push_str("    \"highlight_missing_keys\": ");
    push_bool_into(out, snapshot.debug_settings.highlight_missing_keys);
    out.push_str(",\n");
    out.push_str("    \"missing_key_marker\": ");
    push_json_str(out, &snapshot.debug_settings.missing_key_marker);
    out.push_str(",\n");
    out.push_str("    \"simulate_bidi_mirror\": ");
    push_bool_into(out, snapshot.debug_settings.simulate_bidi_mirror);
    out.push_str(",\n");
    out.push_str("    \"effective_bidi_mirror\": ");
    push_bool_into(out, snapshot.debug_settings.effective_bidi_mirror());
    out.push_str(",\n");
    out.push_str("    \"force_fallback_preview\": ");
    push_bool_into(out, snapshot.debug_settings.force_fallback_preview);
    out.push_str("\n  },\n");

    out.push_str("  \"filter\": {\n");
    out.push_str("    \"region_code\": ");
    push_opt_json_str(out, snapshot.filter.region_code.as_deref());
    out.push_str(",\n");
    out.push_str("    \"direction\": ");
    push_json_str(out, snapshot.filter.direction.as_str());
    out.push_str(",\n");
    out.push_str("    \"missing_only\": ");
    push_bool_into(out, snapshot.filter.missing_only);
    out.push_str(",\n");
    out.push_str("    \"min_coverage_permille\": ");
    push_opt_u32(out, snapshot.filter.min_coverage_permille);
    out.push_str(",\n");
    out.push_str("    \"keyword\": ");
    push_json_str(out, &snapshot.filter.keyword);
    out.push_str("\n  },\n");

    out.push_str("  \"coverage_summary\": {\n");
    out.push_str("    \"total_pack_count\": ");
    push_usize_into(out, snapshot.coverage_summary.total_pack_count);
    out.push_str(",\n");
    out.push_str("    \"ltr_pack_count\": ");
    push_usize_into(out, snapshot.coverage_summary.ltr_pack_count);
    out.push_str(",\n");
    out.push_str("    \"rtl_pack_count\": ");
    push_usize_into(out, snapshot.coverage_summary.rtl_pack_count);
    out.push_str(",\n");
    out.push_str("    \"complete_pack_count\": ");
    push_usize_into(out, snapshot.coverage_summary.complete_pack_count);
    out.push_str(",\n");
    out.push_str("    \"missing_warning_pack_count\": ");
    push_usize_into(out, snapshot.coverage_summary.missing_warning_pack_count);
    out.push_str(",\n");
    out.push_str("    \"total_missing_key_warnings\": ");
    push_usize_into(out, snapshot.coverage_summary.total_missing_key_warnings);
    out.push_str(",\n");
    out.push_str("    \"average_coverage_permille\": ");
    push_u32_into(out, snapshot.coverage_summary.average_coverage_permille);
    out.push_str(",\n");
    out.push_str("    \"active_coverage_permille\": ");
    push_u32_into(out, snapshot.coverage_summary.active_coverage_permille);
    out.push_str(",\n");
    out.push_str("    \"active_missing_key_count\": ");
    push_usize_into(out, snapshot.coverage_summary.active_missing_key_count);
    out.push_str("\n  },\n");

    out.push_str("  \"fallback_chain\": {\n");
    out.push_str("    \"requested_locale\": ");
    push_json_str(out, &snapshot.fallback_chain.requested_locale);
    out.push_str(",\n");
    out.push_str("    \"effective_locale\": ");
    push_opt_json_str(out, snapshot.fallback_chain.effective_locale.as_deref());
    out.push_str(",\n");
    out.push_str("    \"base_direction\": ");
    push_json_str(out, snapshot.fallback_chain.base_direction.as_str());
    out.push_str(",\n");
    out.push_str("    \"effective_direction\": ");
    push_json_str(out, snapshot.fallback_chain.effective_direction.as_str());
    out.push_str(",\n");
    out.push_str("    \"bidi_mirrored\": ");
    push_bool_into(out, snapshot.fallback_chain.bidi_mirrored);
    out.push_str(",\n");
    out.push_str("    \"used_fallback\": ");
    push_bool_into(out, snapshot.fallback_chain.used_fallback);
    out.push_str(",\n");
    out.push_str("    \"missing_hop_count\": ");
    push_usize_into(out, snapshot.fallback_chain.missing_hop_count);
    out.push_str(",\n");
    out.push_str("    \"hops\": [");
    if !snapshot.fallback_chain.hops.is_empty() {
        out.push('\n');
        for (idx, hop) in snapshot.fallback_chain.hops.iter().enumerate() {
            if idx > 0 {
                out.push_str(",\n");
            }
            out.push_str("      {\n");
            out.push_str("        \"step_index\": ");
            push_usize_into(out, hop.step_index);
            out.push_str(",\n");
            out.push_str("        \"locale_tag\": ");
            push_json_str(out, &hop.locale_tag);
            out.push_str(",\n");
            out.push_str("        \"direction\": ");
            push_json_str(out, hop.direction.as_str());
            out.push_str(",\n");
            out.push_str("        \"status\": ");
            push_json_str(out, hop.status.as_str());
            out.push_str(",\n");
            out.push_str("        \"coverage_permille\": ");
            push_opt_u32(out, hop.coverage_permille);
            out.push_str(",\n");
            out.push_str("        \"missing_key_count\": ");
            push_opt_usize(out, hop.missing_key_count);
            out.push_str(",\n");
            out.push_str("        \"reason\": ");
            push_json_str(out, &hop.reason);
            out.push_str("\n      }");
        }
        out.push_str("\n    ");
    }
    out.push_str("]\n  },\n");

    out.push_str("  \"packs\": [");
    if !snapshot.packs.is_empty() {
        out.push('\n');
        for (idx, item) in snapshot.packs.iter().enumerate() {
            if idx > 0 {
                out.push_str(",\n");
            }
            out.push_str("    {\n");
            out.push_str("      \"locale_tag\": ");
            push_json_str(out, &item.locale_tag);
            out.push_str(",\n");
            out.push_str("      \"display_name\": ");
            push_json_str(out, &item.display_name);
            out.push_str(",\n");
            out.push_str("      \"native_name\": ");
            push_json_str(out, &item.native_name);
            out.push_str(",\n");
            out.push_str("      \"region_code\": ");
            push_json_str(out, &item.region_code);
            out.push_str(",\n");
            out.push_str("      \"direction\": ");
            push_json_str(out, item.direction.as_str());
            out.push_str(",\n");
            out.push_str("      \"availability\": ");
            push_json_str(out, item.availability.as_str());
            out.push_str(",\n");
            out.push_str("      \"total_required_keys\": ");
            push_usize_into(out, item.total_required_keys);
            out.push_str(",\n");
            out.push_str("      \"translated_key_count\": ");
            push_usize_into(out, item.translated_key_count);
            out.push_str(",\n");
            out.push_str("      \"missing_key_count\": ");
            push_usize_into(out, item.missing_key_count);
            out.push_str(",\n");
            out.push_str("      \"coverage_permille\": ");
            push_u32_into(out, item.coverage_permille);
            out.push_str(",\n");
            out.push_str("      \"has_missing_warning\": ");
            push_bool_into(out, item.has_missing_warning);
            out.push_str(",\n");
            out.push_str("      \"is_active\": ");
            push_bool_into(out, item.is_active);
            out.push_str(",\n");
            out.push_str("      \"is_effective_resolved\": ");
            push_bool_into(out, item.is_effective_resolved);
            out.push_str(",\n");
            out.push_str("      \"in_fallback_chain\": ");
            push_bool_into(out, item.in_fallback_chain);
            out.push_str(",\n");
            out.push_str("      \"is_base_fallback\": ");
            push_bool_into(out, item.is_base_fallback);
            out.push_str(",\n");
            out.push_str("      \"fallback_hints\": ");
            push_json_str_array(out, &item.fallback_hints);
            out.push_str(",\n");
            out.push_str("      \"missing_keys\": ");
            push_json_str_set(out, &item.missing_keys);
            out.push_str(",\n");
            out.push_str("      \"tags\": ");
            push_json_str_set(out, &item.tags);
            out.push_str("\n    }");
        }
        out.push_str("\n  ");
    }
    out.push_str("]\n}\n");
}

/// 将 [`LocaleSwitchDraftDiff`] 格式化为确定性 LF 换行 JSON 字符串。
#[must_use]
pub fn format_locale_switch_diff_json(diff: &LocaleSwitchDraftDiff) -> String {
    let mut out = String::new();
    format_locale_switch_diff_json_into(diff, &mut out);
    out
}

/// 将 [`LocaleSwitchDraftDiff`] 写入复用缓冲区 `out`（清空后输出确定性 LF JSON）。
pub fn format_locale_switch_diff_json_into(diff: &LocaleSwitchDraftDiff, out: &mut String) {
    out.clear();
    out.push_str("{\n");

    out.push_str("  \"schema_version\": ");
    push_u32_into(out, diff.schema_version);
    out.push_str(",\n");

    out.push_str("  \"committed_revision\": ");
    push_u64_into(out, diff.committed_revision);
    out.push_str(",\n");

    out.push_str("  \"has_active_draft\": ");
    push_bool_into(out, diff.has_active_draft);
    out.push_str(",\n");

    out.push_str("  \"has_changes\": ");
    push_bool_into(out, diff.has_changes);
    out.push_str(",\n");

    out.push_str("  \"reload_scope\": ");
    push_json_str(out, diff.reload_scope.as_str());
    out.push_str(",\n");

    out.push_str("  \"requires_layout_reflow\": ");
    push_bool_into(out, diff.requires_layout_reflow);
    out.push_str(",\n");

    out.push_str("  \"committed_active_locale\": ");
    push_json_str(out, &diff.committed_active_locale);
    out.push_str(",\n");

    out.push_str("  \"draft_active_locale\": ");
    push_json_str(out, &diff.draft_active_locale);
    out.push_str(",\n");

    out.push_str("  \"committed_effective_locale\": ");
    push_opt_json_str(out, diff.committed_effective_locale.as_deref());
    out.push_str(",\n");

    out.push_str("  \"draft_effective_locale\": ");
    push_opt_json_str(out, diff.draft_effective_locale.as_deref());
    out.push_str(",\n");

    out.push_str("  \"committed_effective_direction\": ");
    push_json_str(out, diff.committed_effective_direction.as_str());
    out.push_str(",\n");

    out.push_str("  \"draft_effective_direction\": ");
    push_json_str(out, diff.draft_effective_direction.as_str());
    out.push_str(",\n");

    out.push_str("  \"committed_fallback_chain\": ");
    push_json_str_array(out, &diff.committed_fallback_chain);
    out.push_str(",\n");

    out.push_str("  \"draft_fallback_chain\": ");
    push_json_str_array(out, &diff.draft_fallback_chain);
    out.push_str(",\n");

    out.push_str("  \"digest_blake3\": ");
    push_json_hex_32(out, &diff.digest_blake3);
    out.push_str(",\n");

    out.push_str("  \"changes\": [");
    if !diff.changes.is_empty() {
        out.push('\n');
        for (idx, change) in diff.changes.iter().enumerate() {
            if idx > 0 {
                out.push_str(",\n");
            }
            out.push_str("    {\n");
            out.push_str("      \"kind\": ");
            push_json_str(out, change.kind.as_str());
            out.push_str(",\n");
            out.push_str("      \"before\": ");
            push_json_str(out, &change.before);
            out.push_str(",\n");
            out.push_str("      \"after\": ");
            push_json_str(out, &change.after);
            out.push_str(",\n");
            out.push_str("      \"reload_scope\": ");
            push_json_str(out, change.reload_scope.as_str());
            out.push_str("\n    }");
        }
        out.push_str("\n  ");
    }
    out.push_str("]\n}\n");
}

/// 将任意 BCP-47 语言标签规范化为标准大小写格式（如 `zh_hans_cn` -> `zh-Hans-CN`）。
#[must_use]
pub fn normalize_locale_tag_canonical(tag: &str) -> String {
    let trimmed = tag.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let normalized = normalize_bcp47_tag(trimmed);
    let mut out = String::with_capacity(normalized.len());
    for (idx, subtag) in normalized.split('-').enumerate() {
        if subtag.is_empty() {
            continue;
        }
        if !out.is_empty() {
            out.push('-');
        }
        if idx == 0 {
            out.push_str(&subtag.to_ascii_lowercase());
        } else if subtag.len() == 4 && subtag.bytes().all(|b| b.is_ascii_alphabetic()) {
            let mut chars = subtag.chars();
            if let Some(first) = chars.next() {
                out.push(first.to_ascii_uppercase());
                for ch in chars {
                    out.push(ch.to_ascii_lowercase());
                }
            }
        } else if subtag.len() == 2 && subtag.bytes().all(|b| b.is_ascii_alphabetic()) {
            out.push_str(&subtag.to_ascii_uppercase());
        } else {
            out.push_str(&subtag.to_ascii_lowercase());
        }
    }
    out
}

/// 从规范化 BCP-47 标签中提取大写区域子标签（如 `zh-Hans-CN` -> `"CN"`，`es-419` -> `"419"`）。
#[must_use]
pub fn extract_region_code(locale_tag: &str) -> String {
    let canonical = normalize_locale_tag_canonical(locale_tag);
    for (idx, subtag) in canonical.split('-').enumerate() {
        if idx == 0 {
            continue;
        }
        if (subtag.len() == 2 && subtag.bytes().all(|b| b.is_ascii_alphabetic()))
            || (subtag.len() == 3 && subtag.bytes().all(|b| b.is_ascii_digit()))
        {
            return subtag.to_ascii_uppercase();
        }
    }
    String::new()
}

fn push_fallback_candidate(
    candidates: &mut Vec<(String, &'static str)>,
    seen: &mut BTreeSet<String>,
    tag: String,
    reason: &'static str,
) {
    if !tag.is_empty() && seen.insert(tag.clone()) {
        candidates.push((tag, reason));
    }
}

fn expand_bcp47_parents(locale_tag: &str) -> Vec<String> {
    let canonical = normalize_locale_tag_canonical(locale_tag);
    if canonical.is_empty() {
        return Vec::new();
    }
    let parts: Vec<&str> = canonical.split('-').collect();
    let mut out = Vec::with_capacity(parts.len());
    for len in (1..=parts.len()).rev() {
        out.push(parts[..len].join("-"));
    }
    out
}

const fn flip_direction(direction: ResolvedTextDirection) -> ResolvedTextDirection {
    match direction {
        ResolvedTextDirection::Ltr => ResolvedTextDirection::Rtl,
        ResolvedTextDirection::Rtl => ResolvedTextDirection::Ltr,
    }
}

fn matches_pack_keyword(desc: &LocalePackDescriptor, keyword_lower: &str) -> bool {
    desc.locale_tag.to_lowercase().contains(keyword_lower)
        || desc.display_name.to_lowercase().contains(keyword_lower)
        || desc.native_name.to_lowercase().contains(keyword_lower)
        || desc.region_code.to_lowercase().contains(keyword_lower)
        || desc
            .tags
            .iter()
            .any(|tag| tag.to_lowercase().contains(keyword_lower))
}

fn write_config_state_hash(hasher: &mut Blake3Hasher, cfg: &LocaleSwitchConfigState) {
    hasher.write_str(&cfg.active_locale);
    hasher.write_str(&cfg.base_fallback_locale);
    write_str_slice_hash(hasher, &cfg.explicit_fallback_chain);
    write_debug_settings_hash(hasher, &cfg.debug_settings);
}

fn write_debug_settings_hash(hasher: &mut Blake3Hasher, debug: &LocaleDebugSettings) {
    hasher.write_u32(debug.pseudo_mode.discriminant());
    hasher.write_u32(u32::from(debug.pseudo_expansion_percent));
    hasher.write_bool(debug.highlight_missing_keys);
    hasher.write_str(&debug.missing_key_marker);
    hasher.write_bool(debug.simulate_bidi_mirror);
    hasher.write_bool(debug.force_fallback_preview);
}

fn write_fallback_chain_hash(hasher: &mut Blake3Hasher, chain: &ResolvedFallbackChain) {
    hasher.write_str(&chain.requested_locale);
    write_opt_str_hash(hasher, chain.effective_locale.as_deref());
    hasher.write_u32(chain.base_direction.discriminant());
    hasher.write_u32(chain.effective_direction.discriminant());
    hasher.write_bool(chain.bidi_mirrored);
    hasher.write_bool(chain.used_fallback);
    hasher.write_u64(chain.missing_hop_count as u64);
    hasher.write_u64(chain.hops.len() as u64);
    for hop in &chain.hops {
        hasher.write_u64(hop.step_index as u64);
        hasher.write_str(&hop.locale_tag);
        hasher.write_u32(hop.direction.discriminant());
        hasher.write_u32(hop.status.discriminant());
        write_opt_u32_hash(hasher, hop.coverage_permille);
        write_opt_usize_hash(hasher, hop.missing_key_count);
        hasher.write_str(&hop.reason);
    }
}

fn write_coverage_summary_hash(hasher: &mut Blake3Hasher, summary: &LocaleCoverageSummary) {
    hasher.write_u64(summary.total_pack_count as u64);
    hasher.write_u64(summary.ltr_pack_count as u64);
    hasher.write_u64(summary.rtl_pack_count as u64);
    hasher.write_u64(summary.complete_pack_count as u64);
    hasher.write_u64(summary.missing_warning_pack_count as u64);
    hasher.write_u64(summary.total_missing_key_warnings as u64);
    hasher.write_u32(summary.average_coverage_permille);
    hasher.write_u32(summary.active_coverage_permille);
    hasher.write_u64(summary.active_missing_key_count as u64);
}

fn write_str_set_hash(hasher: &mut Blake3Hasher, set: &BTreeSet<String>) {
    hasher.write_u64(set.len() as u64);
    for item in set {
        hasher.write_str(item);
    }
}

fn write_str_slice_hash(hasher: &mut Blake3Hasher, slice: &[String]) {
    hasher.write_u64(slice.len() as u64);
    for item in slice {
        hasher.write_str(item);
    }
}

fn write_opt_str_hash(hasher: &mut Blake3Hasher, opt: Option<&str>) {
    match opt {
        Some(value) => {
            hasher.write_bool(true);
            hasher.write_str(value);
        }
        None => hasher.write_bool(false),
    }
}

fn write_opt_u32_hash(hasher: &mut Blake3Hasher, opt: Option<u32>) {
    match opt {
        Some(value) => {
            hasher.write_bool(true);
            hasher.write_u32(value);
        }
        None => hasher.write_bool(false),
    }
}

fn write_opt_usize_hash(hasher: &mut Blake3Hasher, opt: Option<usize>) {
    match opt {
        Some(value) => {
            hasher.write_bool(true);
            hasher.write_u64(value as u64);
        }
        None => hasher.write_bool(false),
    }
}

fn write_hex_32_into(bytes: &[u8; 32], out: &mut String) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    out.clear();
    out.reserve(64);
    for &byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
}

fn push_json_hex_32(out: &mut String, bytes: &[u8; 32]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    out.push('"');
    for &byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out.push('"');
}

fn push_json_str(out: &mut String, value: &str) {
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn push_opt_json_str(out: &mut String, value: Option<&str>) {
    match value {
        Some(s) => push_json_str(out, s),
        None => out.push_str("null"),
    }
}

fn push_json_str_array(out: &mut String, items: &[String]) {
    out.push('[');
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        push_json_str(out, item);
    }
    out.push(']');
}

fn push_json_str_set(out: &mut String, items: &BTreeSet<String>) {
    out.push('[');
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        push_json_str(out, item);
    }
    out.push(']');
}

fn push_bool_into(out: &mut String, value: bool) {
    out.push_str(if value { "true" } else { "false" });
}

fn push_u32_into(out: &mut String, value: u32) {
    let _ = write!(out, "{value}");
}

fn push_u64_into(out: &mut String, value: u64) {
    let _ = write!(out, "{value}");
}

fn push_usize_into(out: &mut String, value: usize) {
    let _ = write!(out, "{value}");
}

fn push_opt_u32(out: &mut String, value: Option<u32>) {
    match value {
        Some(v) => push_u32_into(out, v),
        None => out.push_str("null"),
    }
}

fn push_opt_usize(out: &mut String, value: Option<usize>) {
    match value {
        Some(v) => push_usize_into(out, v),
        None => out.push_str("null"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_packs() -> Vec<LocalePackDescriptor> {
        vec![
            LocalePackDescriptor::new("en_us", "English (US)")
                .with_native_name("English")
                .with_key_counts(100, 100)
                .with_tags(["default", "latin"]),
            LocalePackDescriptor::new("zh_hans_cn", "Chinese (Simplified)")
                .with_native_name("简体中文")
                .with_key_counts(100, 96)
                .with_missing_keys(["ui.hud.beta_badge", "ui.quest.epilogue"])
                .with_tags(["cjk", "asia"]),
            LocalePackDescriptor::new("ar_sa", "Arabic (Saudi Arabia)")
                .with_native_name("العربية")
                .with_key_counts(100, 82)
                .with_missing_keys(["ui.menu.credits", "ui.hud.fps"])
                .with_tags(["rtl", "mena"]),
        ]
    }

    #[test]
    fn fallback_chain_resolves_parent_and_explicit_hints_deterministically() {
        let mut packs = sample_packs();
        packs.push(
            LocalePackDescriptor::new("zh-Hant-TW", "Chinese (Traditional)")
                .with_key_counts(100, 90)
                .with_fallback_hints(["zh-Hans-CN"]),
        );

        let mut state = LocaleSwitchViewState::from_descriptors(&packs, "zh-Hant-HK", "en-US");
        let chain = state.resolve_fallback_chain();
        assert_eq!(chain.requested_locale, "zh-Hant-HK");
        assert_eq!(chain.effective_locale.as_deref(), Some("en-US"));
        assert!(chain.used_fallback);
        assert_eq!(chain.base_direction, ResolvedTextDirection::Ltr);

        state.begin_draft();
        assert_eq!(
            state.apply_edit(LocaleSwitchEditOp::SetExplicitFallbackChain {
                locale_tags: vec!["zh-Hant-TW".to_owned(), "zh-Hans-CN".to_owned()],
            }),
            Ok(true)
        );
        let chain_after = state.resolve_fallback_chain();
        assert_eq!(chain_after.effective_locale.as_deref(), Some("zh-Hant-TW"));
        assert_eq!(
            chain_after.hops[0].status,
            LocaleFallbackHopStatus::SkippedMissingPack
        );
        assert!(
            chain_after
                .hops
                .iter()
                .any(|hop| hop.locale_tag == "zh-Hant-TW"
                    && hop.status == LocaleFallbackHopStatus::ResolvedPack)
        );
    }

    #[test]
    fn direction_and_region_filters_and_coverage_permille_are_exact() {
        let state = LocaleSwitchViewState::from_descriptors(&sample_packs(), "ar-SA", "en-US");
        let rtl_snap = state
            .view_snapshot(&LocalePackFilter::all().with_direction(LocaleDirectionFilter::RtlOnly));
        assert_eq!(rtl_snap.visible_pack_count, 1);
        assert_eq!(rtl_snap.packs[0].locale_tag, "ar-SA");
        assert_eq!(rtl_snap.packs[0].region_code, "SA");
        assert_eq!(rtl_snap.packs[0].coverage_permille, 820);
        assert_eq!(rtl_snap.packs[0].missing_key_count, 18);
        assert!(rtl_snap.packs[0].has_missing_warning);
        assert_eq!(rtl_snap.coverage_summary.total_pack_count, 3);
        assert_eq!(rtl_snap.coverage_summary.rtl_pack_count, 1);
        assert_eq!(rtl_snap.coverage_summary.ltr_pack_count, 2);
        assert_eq!(rtl_snap.coverage_summary.complete_pack_count, 1);
        assert_eq!(rtl_snap.coverage_summary.missing_warning_pack_count, 2);
        assert_eq!(rtl_snap.coverage_summary.total_missing_key_warnings, 22);

        let cn_snap = state.view_snapshot(&LocalePackFilter::all().with_region("cn"));
        assert_eq!(cn_snap.visible_pack_count, 1);
        assert_eq!(cn_snap.packs[0].locale_tag, "zh-Hans-CN");
    }

    #[test]
    fn pseudo_debug_transaction_diff_preview_and_discard_rollback() {
        let mut state = LocaleSwitchViewState::from_descriptors(&sample_packs(), "en-US", "en-US");
        let initial_hash = state.state_hash();

        assert_eq!(
            state.apply_edit(LocaleSwitchEditOp::SetPseudoMode {
                mode: PseudoTranslationMode::Expanded,
            }),
            Err(LocaleSwitchEditError::NoActiveDraft)
        );

        state.begin_draft();
        assert_eq!(
            state.apply_edit(LocaleSwitchEditOp::SetPseudoMode {
                mode: PseudoTranslationMode::BidiMirror,
            }),
            Ok(true)
        );
        assert_eq!(
            state.apply_edit(LocaleSwitchEditOp::SetHighlightMissingKeys { enabled: true }),
            Ok(true)
        );

        let diff = state.diff_against_committed();
        assert!(diff.has_changes);
        assert!(diff.requires_layout_reflow);
        assert_eq!(
            diff.committed_effective_direction,
            ResolvedTextDirection::Ltr
        );
        assert_eq!(diff.draft_effective_direction, ResolvedTextDirection::Rtl);

        let mut preview_buf = "DIRTY_BUFFER".to_owned();
        state.preview_sample_text_into("ui.play", Some("Play Game"), None, &mut preview_buf);
        assert!(preview_buf.starts_with(BIDI_RLI));
        assert!(preview_buf.ends_with(BIDI_PDI));
        assert!(preview_buf.contains("[MISSING] ui.play:"));

        assert!(state.discard());
        assert!(!state.has_active_draft());
        assert_eq!(state.state_hash(), initial_hash);
        assert_eq!(state.committed_revision(), 0);
    }

    #[test]
    fn input_order_independence_and_buffer_reuse_are_byte_identical() {
        let packs_a = sample_packs();
        let mut packs_b = sample_packs();
        packs_b.reverse();

        let state_a = LocaleSwitchViewState::from_descriptors(&packs_a, "zh-Hans-CN", "en-US");
        let state_b = LocaleSwitchViewState::from_descriptors(&packs_b, "zh-Hans-CN", "en-US");
        assert_eq!(state_a.state_hash(), state_b.state_hash());

        let snap_a = state_a.view_snapshot(&LocalePackFilter::all());
        let snap_b = state_b.view_snapshot(&LocalePackFilter::all());
        assert_eq!(snap_a.digest_blake3, snap_b.digest_blake3);

        let json_fresh = format_locale_switch_snapshot_json(&snap_a);
        let mut reused = "GARBAGE\r\nOLD".to_owned();
        format_locale_switch_snapshot_json_into(&snap_b, &mut reused);
        assert_eq!(json_fresh, reused);
        assert!(!reused.contains("\r\n"));

        let mut hex_a = "DIRTY".to_owned();
        state_a.state_hash_hex_into(&mut hex_a);
        assert_eq!(hex_a, state_b.state_hash_hex());
        assert_eq!(hex_a.len(), 64);
    }
}
