//! 确定性 CLDR 整数复数规则引擎与 BiDi/RTL 文本方向隔离及布局镜像辅助模块。
//!
//! 提供纯整数、跨平台确定性的本地化基础设施：
//! - 覆盖东亚、西欧、法语、斯拉夫与阿拉伯语系的 CLDR 整数复数分类器。
//! - [`PluralMessageSet`] 模板选择与 `{count}` 占位符确定性渲染（缺失分支安全回退至 `Other` 并记录结构化诊断）。
//! - 基于语言标签与首强方向字符的 BiDi/RTL 方向检测，以及 `FSI`/`LRI`/`RLI` + `PDI` 隔离封装。
//! - 纯确定性水平镜像坐标辅助函数 [`mirror_span_horizontal`]。
//! - 规范化审计摘要与域隔离 BLAKE3 摘要的确定性 LF JSON 导出。

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use unbound_engine_core::Blake3Hasher;

use crate::localization::PluralForms;

/// [`PluralBidiAuditReport`] 导出 JSON 的模式版本号。
pub const I18N_PLURAL_BIDI_REPORT_SCHEMA_VERSION: u32 = 1;

/// [`PluralBidiAuditReport`] BLAKE3 摘要的域隔离前缀。
pub const I18N_PLURAL_BIDI_DIGEST_DOMAIN: &str = "unbound-engine-ui.i18n-plural-bidi.v1";

/// Unicode 从左到右隔离控制符 `LRI`（`U+2066`）。
pub const BIDI_LRI: char = '\u{2066}';
/// Unicode 从右到左隔离控制符 `RLI`（`U+2067`）。
pub const BIDI_RLI: char = '\u{2067}';
/// Unicode 首强字符隔离控制符 `FSI`（`U+2068`）。
pub const BIDI_FSI: char = '\u{2068}';
/// Unicode 弹出方向隔离控制符 `PDI`（`U+2069`）。
pub const BIDI_PDI: char = '\u{2069}';

/// CLDR 整数基数复数分类枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PluralCategory {
    /// 零值专用分支（如阿拉伯语）。
    Zero,
    /// 单数分支。
    One,
    /// 双数分支（如阿拉伯语）。
    Two,
    /// 少数分支（如俄语、乌克兰语、波兰语、阿拉伯语）。
    Few,
    /// 多数分支（如俄语、乌克兰语、波兰语、阿拉伯语）。
    Many,
    /// 所有语系必须具备的默认回退分支。
    Other,
}

impl PluralCategory {
    /// 按规范顺序排列的全部 CLDR 复数分类列表。
    pub const ALL: [Self; 6] = [
        Self::Zero,
        Self::One,
        Self::Two,
        Self::Few,
        Self::Many,
        Self::Other,
    ];

    /// 返回该分类的小写 CLDR 关键字。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Zero => "zero",
            Self::One => "one",
            Self::Two => "two",
            Self::Few => "few",
            Self::Many => "many",
            Self::Other => "other",
        }
    }

    /// 返回用于哈希与规范排序的稳定整数判别值。
    #[must_use]
    pub const fn discriminant(self) -> u32 {
        match self {
            Self::Zero => 1,
            Self::One => 2,
            Self::Two => 3,
            Self::Few => 4,
            Self::Many => 5,
            Self::Other => 6,
        }
    }
}

/// 支持的 CLDR 整数复数规则语系族。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PluralRuleFamily {
    /// 东亚等无复数区分语系（`zh`、`ja`、`ko` 等）。
    Invariant,
    /// 西欧 `n == 1 => One`，其余 `Other`（`en`、`de`、`es`、`it` 等）。
    Germanic,
    /// 法语 `n == 0 || n == 1 => One`，其余 `Other`（`fr`）。
    French,
    /// 东斯拉夫语系（`ru`、`uk`、`be`）整数复数规则。
    EastSlavic,
    /// 波兰语（`pl`）整数复数规则。
    Polish,
    /// 阿拉伯语（`ar`）六分类整数复数规则。
    Arabic,
}

impl PluralRuleFamily {
    /// 返回该语系族的规范名称字符串。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Invariant => "invariant",
            Self::Germanic => "germanic",
            Self::French => "french",
            Self::EastSlavic => "east_slavic",
            Self::Polish => "polish",
            Self::Arabic => "arabic",
        }
    }

    /// 返回该语系整数规则可能产出的必需复数分类切片。
    #[must_use]
    pub const fn required_categories(self) -> &'static [PluralCategory] {
        match self {
            Self::Invariant => &[PluralCategory::Other],
            Self::Germanic | Self::French => &[PluralCategory::One, PluralCategory::Other],
            Self::EastSlavic | Self::Polish => &[
                PluralCategory::One,
                PluralCategory::Few,
                PluralCategory::Many,
            ],
            Self::Arabic => &[
                PluralCategory::Zero,
                PluralCategory::One,
                PluralCategory::Two,
                PluralCategory::Few,
                PluralCategory::Many,
                PluralCategory::Other,
            ],
        }
    }

    /// 按纯整数 CLDR 规则对无符号计数值进行复数分类。
    #[must_use]
    pub const fn classify_u64(self, n: u64) -> PluralCategory {
        match self {
            Self::Invariant => PluralCategory::Other,
            Self::Germanic => {
                if n == 1 {
                    PluralCategory::One
                } else {
                    PluralCategory::Other
                }
            }
            Self::French => {
                if n == 0 || n == 1 {
                    PluralCategory::One
                } else {
                    PluralCategory::Other
                }
            }
            Self::EastSlavic => {
                let mod10 = n % 10;
                let mod100 = n % 100;
                if mod10 == 1 && mod100 != 11 {
                    PluralCategory::One
                } else if matches!(mod10, 2..=4) && !matches!(mod100, 12..=14) {
                    PluralCategory::Few
                } else {
                    PluralCategory::Many
                }
            }
            Self::Polish => {
                let mod10 = n % 10;
                let mod100 = n % 100;
                if n == 1 {
                    PluralCategory::One
                } else if matches!(mod10, 2..=4) && !matches!(mod100, 12..=14) {
                    PluralCategory::Few
                } else {
                    PluralCategory::Many
                }
            }
            Self::Arabic => {
                if n == 0 {
                    PluralCategory::Zero
                } else if n == 1 {
                    PluralCategory::One
                } else if n == 2 {
                    PluralCategory::Two
                } else {
                    let mod100 = n % 100;
                    if matches!(mod100, 3..=10) {
                        PluralCategory::Few
                    } else if matches!(mod100, 11..=99) {
                        PluralCategory::Many
                    } else {
                        PluralCategory::Other
                    }
                }
            }
        }
    }
}

/// 从 BCP-47 语言标签中提取并小写化主语言子标签。
#[must_use]
pub fn normalize_language_subtag(locale_tag: &str) -> String {
    let trimmed = locale_tag.trim();
    let primary = trimmed.split(['-', '_']).next().unwrap_or("");
    primary.to_ascii_lowercase()
}

/// 根据 BCP-47 语言标签解析对应的 CLDR 整数复数规则语系族。
#[must_use]
pub fn plural_rule_family_for_tag(locale_tag: &str) -> PluralRuleFamily {
    let lang = normalize_language_subtag(locale_tag);
    match lang.as_str() {
        "zh" | "ja" | "ko" | "vi" | "th" | "id" | "ms" | "lo" | "km" | "my" => {
            PluralRuleFamily::Invariant
        }
        "fr" => PluralRuleFamily::French,
        "ru" | "uk" | "be" => PluralRuleFamily::EastSlavic,
        "pl" => PluralRuleFamily::Polish,
        "ar" => PluralRuleFamily::Arabic,
        "en" | "de" | "es" | "it" | "nl" | "sv" | "da" | "no" | "nb" | "nn" | "fi" | "el"
        | "he" | "iw" | "pt" => PluralRuleFamily::Germanic,
        _ => PluralRuleFamily::Germanic,
    }
}

/// 按 CLDR 纯整数规则计算 `locale_tag` 下 `count` 对应的 [`PluralCategory`]。
#[must_use]
pub fn classify_cldr_plural_int(locale_tag: &str, count: i64) -> PluralCategory {
    let family = plural_rule_family_for_tag(locale_tag);
    family.classify_u64(count.unsigned_abs())
}

/// 返回 `locale_tag` 所需的全部 CLDR 整数复数分类。
#[must_use]
pub fn required_plural_categories(locale_tag: &str) -> &'static [PluralCategory] {
    plural_rule_family_for_tag(locale_tag).required_categories()
}

/// 复数模板选择发生回退时的结构化原因枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PluralFallbackReason {
    /// 缺失目标复数分支，已安全回退至 `Other`。
    MissingRequestedCategory,
    /// 目标分支与 `Other` 均缺失。
    MissingOtherTemplate,
}

impl PluralFallbackReason {
    /// 返回稳定的机器可读诊断码。
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::MissingRequestedCategory => "W_I18N_PLURAL_FALLBACK_OTHER",
            Self::MissingOtherTemplate => "E_I18N_PLURAL_MISSING_OTHER",
        }
    }

    /// 返回用于 JSON 导出的蛇形标识符。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MissingRequestedCategory => "missing_requested_category",
            Self::MissingOtherTemplate => "missing_other_template",
        }
    }

    /// 返回用于哈希的稳定整数判别值。
    #[must_use]
    pub const fn discriminant(self) -> u32 {
        match self {
            Self::MissingRequestedCategory => 1,
            Self::MissingOtherTemplate => 2,
        }
    }
}

/// 当 [`PluralMessageSet`] 无法精确命中目标复数分支时产出的结构化诊断记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluralDiagnostic {
    /// 规范化后的语言标签。
    pub locale_tag: String,
    /// 关联的本地化键名。
    pub key: String,
    /// 触发回退的整数计数值。
    pub count: i64,
    /// CLDR 分类器计算出的目标复数分类。
    pub requested_category: PluralCategory,
    /// 实际使用的回退分类；若 `Other` 也缺失则为 `None`。
    pub resolved_category: Option<PluralCategory>,
    /// 回退原因枚举。
    pub reason: PluralFallbackReason,
    /// 确定性可读诊断说明。
    pub detail: String,
}

impl PluralDiagnostic {
    /// 返回该诊断对应的稳定诊断码字符串。
    #[must_use]
    pub const fn code(&self) -> &'static str {
        self.reason.code()
    }
}

/// 复数模板选择与渲染的结果封装。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluralRenderOutcome {
    /// 渲染完成的最终文本。
    pub text: String,
    /// CLDR 分类器请求的复数分类。
    pub requested_category: PluralCategory,
    /// 实际渲染的复数分类；无可用模板时为 `None`。
    pub resolved_category: Option<PluralCategory>,
    /// 是否触发了回退逻辑。
    pub used_fallback: bool,
    /// 触发回退时附带的结构化诊断。
    pub diagnostic: Option<PluralDiagnostic>,
}

/// 按 CLDR [`PluralCategory`] 索引的确定性复数模板集合。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PluralMessageSet {
    templates: BTreeMap<PluralCategory, String>,
}

impl PluralMessageSet {
    /// 创建空的 [`PluralMessageSet`]。
    #[must_use]
    pub fn new() -> Self {
        Self {
            templates: BTreeMap::new(),
        }
    }

    /// 创建包含默认 `Other` 分支的 [`PluralMessageSet`]。
    #[must_use]
    pub fn with_other(other: impl Into<String>) -> Self {
        let mut set = Self::new();
        set.insert(PluralCategory::Other, other);
        set
    }

    /// 从现有 [`PluralForms`] 构造 [`PluralMessageSet`]。
    #[must_use]
    pub fn from_plural_forms(forms: &PluralForms) -> Self {
        let mut set = Self::with_other(forms.other.clone());
        set.insert(PluralCategory::One, forms.one.clone());
        if let Some(zero) = &forms.zero {
            set.insert(PluralCategory::Zero, zero.clone());
        }
        set
    }

    /// 链式写入指定复数分类的模板。
    #[must_use]
    pub fn with_category(mut self, category: PluralCategory, template: impl Into<String>) -> Self {
        self.insert(category, template);
        self
    }

    /// 插入或覆盖指定复数分类的模板。
    pub fn insert(&mut self, category: PluralCategory, template: impl Into<String>) {
        self.templates.insert(category, template.into());
    }

    /// 读取指定复数分类对应的模板。
    #[must_use]
    pub fn get(&self, category: PluralCategory) -> Option<&str> {
        self.templates.get(&category).map(String::as_str)
    }

    /// 返回底层有序模板映射表的只读引用。
    #[must_use]
    pub const fn templates(&self) -> &BTreeMap<PluralCategory, String> {
        &self.templates
    }

    /// 选择模板并确定性渲染 `{count}` / `{count:int}` 占位符，返回完整 [`PluralRenderOutcome`]。
    #[must_use]
    pub fn render(&self, locale_tag: &str, key: &str, count: i64) -> PluralRenderOutcome {
        let mut text = String::new();
        let (requested_category, resolved_category, diagnostic) =
            self.render_internal(locale_tag, key, count, None, &mut text);
        let used_fallback = diagnostic.is_some();
        PluralRenderOutcome {
            text,
            requested_category,
            resolved_category,
            used_fallback,
            diagnostic,
        }
    }

    /// 复用调用方缓冲区 `out` 渲染复数模板，发生回退时返回 [`PluralDiagnostic`]。
    pub fn render_into(
        &self,
        locale_tag: &str,
        key: &str,
        count: i64,
        out: &mut String,
    ) -> Option<PluralDiagnostic> {
        let (_, _, diagnostic) = self.render_internal(locale_tag, key, count, None, out);
        diagnostic
    }

    /// 复用调用方缓冲区 `out` 渲染复数模板，并对替换后的 `{count}` 自动包裹 BiDi 隔离符。
    pub fn render_with_bidi_into(
        &self,
        locale_tag: &str,
        key: &str,
        count: i64,
        mode: BidiIsolateMode,
        out: &mut String,
    ) -> Option<PluralDiagnostic> {
        let (_, _, diagnostic) = self.render_internal(locale_tag, key, count, Some(mode), out);
        diagnostic
    }

    fn render_internal(
        &self,
        locale_tag: &str,
        key: &str,
        count: i64,
        bidi_mode: Option<BidiIsolateMode>,
        out: &mut String,
    ) -> (
        PluralCategory,
        Option<PluralCategory>,
        Option<PluralDiagnostic>,
    ) {
        out.clear();
        let requested = classify_cldr_plural_int(locale_tag, count);
        let (resolved, template, diagnostic) = if let Some(exact) = self.get(requested) {
            (Some(requested), Some(exact), None)
        } else if let Some(other) = self.get(PluralCategory::Other) {
            let diag = PluralDiagnostic {
                locale_tag: canonicalize_locale_tag(locale_tag),
                key: key.to_owned(),
                count,
                requested_category: requested,
                resolved_category: Some(PluralCategory::Other),
                reason: PluralFallbackReason::MissingRequestedCategory,
                detail: format!(
                    "missing plural branch '{}' for locale '{}' (count={count}); fell back to 'other'",
                    requested.as_str(),
                    canonicalize_locale_tag(locale_tag),
                ),
            };
            (Some(PluralCategory::Other), Some(other), Some(diag))
        } else {
            let diag = PluralDiagnostic {
                locale_tag: canonicalize_locale_tag(locale_tag),
                key: key.to_owned(),
                count,
                requested_category: requested,
                resolved_category: None,
                reason: PluralFallbackReason::MissingOtherTemplate,
                detail: format!(
                    "missing plural branch '{}' and required 'other' fallback for locale '{}' (count={count})",
                    requested.as_str(),
                    canonicalize_locale_tag(locale_tag),
                ),
            };
            (None, None, Some(diag))
        };

        if let Some(tpl) = template {
            let mut count_buf = String::new();
            let _ = write!(count_buf, "{count}");
            render_count_template_into(tpl, &count_buf, bidi_mode, out);
        }

        (requested, resolved, diagnostic)
    }
}

/// 配置的文本排版方向策略。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum TextDirection {
    /// 强制从左到右。
    Ltr,
    /// 强制从右到左。
    Rtl,
    /// 根据语言标签与首强方向字符自动判定。
    #[default]
    Auto,
}

impl TextDirection {
    /// 返回小写方向标识符。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ltr => "ltr",
            Self::Rtl => "rtl",
            Self::Auto => "auto",
        }
    }

    /// 返回用于哈希的稳定整数判别值。
    #[must_use]
    pub const fn discriminant(self) -> u32 {
        match self {
            Self::Ltr => 1,
            Self::Rtl => 2,
            Self::Auto => 3,
        }
    }
}

/// 解析后的确定性段落方向（仅包含 `Ltr` 或 `Rtl`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ResolvedTextDirection {
    /// 从左到右。
    Ltr,
    /// 从右到左。
    Rtl,
}

impl ResolvedTextDirection {
    /// 返回小写标识符（`"ltr"` 或 `"rtl"`）。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ltr => "ltr",
            Self::Rtl => "rtl",
        }
    }

    /// 当方向为从右到左时返回 `true`。
    #[must_use]
    pub const fn is_rtl(self) -> bool {
        matches!(self, Self::Rtl)
    }

    /// 返回用于哈希的稳定整数判别值。
    #[must_use]
    pub const fn discriminant(self) -> u32 {
        match self {
            Self::Ltr => 1,
            Self::Rtl => 2,
        }
    }
}

/// 混排变量的 Unicode BiDi 隔离封装策略。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum BidiIsolateMode {
    /// 始终使用 `FSI`（`U+2068`）.. `PDI`（`U+2069`）包裹。
    #[default]
    FirstStrong,
    /// 始终使用 `LRI`（`U+2066`）.. `PDI`（`U+2069`）包裹。
    LeftToRight,
    /// 始终使用 `RLI`（`U+2067`）.. `PDI`（`U+2069`）包裹。
    RightToLeft,
    /// 强 LTR 或 ASCII 数字使用 `LRI`，强 RTL 使用 `RLI`，其余中性文本使用 `FSI`。
    Auto,
}

impl BidiIsolateMode {
    /// 返回该隔离模式的小写标识符。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FirstStrong => "fsi",
            Self::LeftToRight => "lri",
            Self::RightToLeft => "rli",
            Self::Auto => "auto",
        }
    }
}

/// 判断 BCP-47 语言标签是否属于从右到左（RTL）语言或脚本。
#[must_use]
pub fn is_rtl_locale_tag(locale_tag: &str) -> bool {
    let trimmed = locale_tag.trim();
    if trimmed.is_empty() {
        return false;
    }

    let mut subtags = trimmed.split(['-', '_']);
    let primary = subtags.next().unwrap_or("").to_ascii_lowercase();
    if matches!(
        primary.as_str(),
        "ar" | "he" | "iw" | "fa" | "ur" | "ps" | "sd" | "ug" | "yi" | "dv" | "ckb" | "syr"
    ) {
        return true;
    }

    for subtag in subtags {
        if subtag.eq_ignore_ascii_case("arab")
            || subtag.eq_ignore_ascii_case("hebr")
            || subtag.eq_ignore_ascii_case("syrc")
            || subtag.eq_ignore_ascii_case("thaa")
        {
            return true;
        }
    }

    false
}

/// 检测 `text` 中首个强方向字符的排版方向；纯中性或数字文本返回 `None`。
#[must_use]
pub fn detect_first_strong_direction(text: &str) -> Option<ResolvedTextDirection> {
    for ch in text.chars() {
        if is_bidi_format_control(ch) {
            continue;
        }
        if is_strong_rtl_char(ch) {
            return Some(ResolvedTextDirection::Rtl);
        }
        if is_strong_ltr_char(ch) {
            return Some(ResolvedTextDirection::Ltr);
        }
    }
    None
}

/// 综合方向提示 `hint`、语言标签 `locale_tag` 与文本首强字符解析最终方向。
#[must_use]
pub fn resolve_text_direction(
    locale_tag: &str,
    text: &str,
    hint: TextDirection,
) -> ResolvedTextDirection {
    match hint {
        TextDirection::Ltr => ResolvedTextDirection::Ltr,
        TextDirection::Rtl => ResolvedTextDirection::Rtl,
        TextDirection::Auto => {
            if is_rtl_locale_tag(locale_tag) {
                ResolvedTextDirection::Rtl
            } else if let Some(strong) = detect_first_strong_direction(text) {
                strong
            } else {
                ResolvedTextDirection::Ltr
            }
        }
    }
}

/// 按 `mode` 为文本片段包裹 Unicode BiDi 隔离控制符。
#[must_use]
pub fn isolate_bidi_segment(segment: &str, mode: BidiIsolateMode) -> String {
    let mut out = String::with_capacity(segment.len() + 6);
    isolate_bidi_segment_into(segment, mode, &mut out);
    out
}

/// 复用缓冲区 `out` 为文本片段包裹 Unicode BiDi 隔离控制符。
pub fn isolate_bidi_segment_into(segment: &str, mode: BidiIsolateMode, out: &mut String) {
    out.clear();
    push_bidi_isolated(out, segment, mode);
}

/// 渲染模板中的 `{name}` / `{name:int}` 占位符，并按方向上下文自动包裹 BiDi 隔离控制符。
#[must_use]
pub fn render_template_with_bidi_isolates(
    template: &str,
    args: &[(&str, &str)],
    base_direction: ResolvedTextDirection,
    mode: BidiIsolateMode,
) -> String {
    let mut out = String::with_capacity(template.len() + 16);
    render_template_with_bidi_isolates_into(template, args, base_direction, mode, &mut out);
    out
}

/// 复用缓冲区 `out` 渲染带 BiDi 隔离封装的模板文本。
pub fn render_template_with_bidi_isolates_into(
    template: &str,
    args: &[(&str, &str)],
    base_direction: ResolvedTextDirection,
    mode: BidiIsolateMode,
    out: &mut String,
) {
    out.clear();
    let bytes = template.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        let ch = template[i..].chars().next().unwrap_or('\0');
        let ch_len = ch.len_utf8();

        if ch == '{' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'{' {
                out.push('{');
                i += 2;
                continue;
            }
            if let Some(rel_end) = template[i + 1..].find('}') {
                let spec = &template[i + 1..i + 1 + rel_end];
                let arg_name = spec.split(':').next().unwrap_or(spec).trim();
                if let Some((_, value)) = args.iter().find(|(k, _)| *k == arg_name) {
                    if should_isolate_argument(value, base_direction, mode) {
                        push_bidi_isolated(out, value, mode);
                    } else {
                        out.push_str(value);
                    }
                    i += 1 + rel_end + 1;
                    continue;
                }
            }
            out.push('{');
            i += 1;
            continue;
        }

        if ch == '}' && i + 1 < bytes.len() && bytes[i + 1] == b'}' {
            out.push('}');
            i += 2;
            continue;
        }

        out.push(ch);
        i += ch_len;
    }
}

/// 用于 UI 布局水平镜像的确定性整数水平区间（`x`, `width`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct HorizontalSpan {
    /// 相对容器左边界的起始水平偏移。
    pub x: i64,
    /// 非负区间宽度。
    pub width: i64,
}

impl HorizontalSpan {
    /// 构造新的 [`HorizontalSpan`]，负宽度自动钳制为 `0`。
    #[must_use]
    pub const fn new(x: i64, width: i64) -> Self {
        Self {
            x,
            width: if width < 0 { 0 } else { width },
        }
    }

    /// 使用饱和加法返回区间的右边界 `x + width`。
    #[must_use]
    pub const fn end(self) -> i64 {
        self.x.saturating_add(self.width)
    }
}

/// 按排版方向对容器内的 [`HorizontalSpan`] 执行确定性水平镜像。
#[must_use]
pub const fn mirror_span_horizontal(
    container_width: i64,
    span: HorizontalSpan,
    direction: ResolvedTextDirection,
) -> HorizontalSpan {
    let clamped_width = if span.width < 0 { 0 } else { span.width };
    match direction {
        ResolvedTextDirection::Ltr => HorizontalSpan {
            x: span.x,
            width: clamped_width,
        },
        ResolvedTextDirection::Rtl => {
            let right_edge = span.x.saturating_add(clamped_width);
            HorizontalSpan {
                x: container_width.saturating_sub(right_edge),
                width: clamped_width,
            }
        }
    }
}

/// 对浮点水平区间 `(x, width)` 执行清洗非有限值与规范化 `-0.0` 的确定性水平镜像。
#[must_use]
pub fn mirror_span_horizontal_f32(
    container_width: f32,
    x: f32,
    width: f32,
    direction: ResolvedTextDirection,
) -> (f32, f32) {
    let cw = sanitize_finite_f32(container_width);
    let sx = sanitize_finite_f32(x);
    let sw = sanitize_finite_f32(width).max(0.0);
    match direction {
        ResolvedTextDirection::Ltr => (normalize_zero_f32(sx), normalize_zero_f32(sw)),
        ResolvedTextDirection::Rtl => {
            let mirrored_x = normalize_zero_f32(cw - (sx + sw));
            (mirrored_x, normalize_zero_f32(sw))
        }
    }
}

/// 待审计的复数与 BiDi 条目输入。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluralBidiAuditEntry {
    /// BCP-47 语言标签（审计时自动规范化）。
    pub locale_tag: String,
    /// 本地化键名。
    pub key: String,
    /// 该条目对应的复数模板集合。
    pub messages: PluralMessageSet,
    /// 参与确定性求值的有序样本计数值集合。
    pub sample_counts: BTreeSet<i64>,
    /// 该条目配置的方向提示。
    pub direction_hint: TextDirection,
}

impl PluralBidiAuditEntry {
    /// 构造新的 [`PluralBidiAuditEntry`]。
    #[must_use]
    pub fn new(
        locale_tag: impl Into<String>,
        key: impl Into<String>,
        messages: PluralMessageSet,
        sample_counts: impl IntoIterator<Item = i64>,
        direction_hint: TextDirection,
    ) -> Self {
        Self {
            locale_tag: locale_tag.into(),
            key: key.into(),
            messages,
            sample_counts: sample_counts.into_iter().collect(),
            direction_hint,
        }
    }
}

/// 规范化 CLDR 复数与 BiDi 方向审计摘要报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluralBidiAuditReport {
    /// 报告 JSON 模式版本号。
    pub schema_version: u32,
    /// 参与审计的有序规范语言标签集合。
    pub locales: BTreeSet<String>,
    /// 审计条目总数。
    pub entry_count: usize,
    /// 样本求值总次数。
    pub sample_evaluation_count: usize,
    /// 解析为 RTL 的语言数量。
    pub rtl_locale_count: usize,
    /// 记录到的回退诊断总数。
    pub fallback_count: usize,
    /// 按规范语言标签排序的解析方向映射。
    pub direction_by_locale: BTreeMap<String, ResolvedTextDirection>,
    /// 按复数分类统计的请求频次直方图。
    pub category_counts: BTreeMap<PluralCategory, usize>,
    /// 按规范序排列的回退诊断明细列表。
    pub diagnostics: Vec<PluralDiagnostic>,
    /// 域隔离 BLAKE3 规范摘要。
    pub digest_blake3: [u8; 32],
}

impl PluralBidiAuditReport {
    /// 无任何回退诊断时返回 `true`。
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.diagnostics.is_empty()
    }

    /// 返回 [`Self::digest_blake3`] 的 64 位小写十六进制字符串。
    #[must_use]
    pub fn digest_hex(&self) -> String {
        unbound_engine_core::hash_to_hex(&self.digest_blake3)
    }

    /// 导出确定性 LF 换行 JSON 字符串。
    #[must_use]
    pub fn to_json(&self) -> String {
        format_plural_bidi_audit_json(self)
    }

    /// 复用缓冲区 `out` 导出确定性 LF 换行 JSON。
    pub fn to_json_into(&self, out: &mut String) {
        format_plural_bidi_audit_json_into(self, out);
    }

    fn compute_digest(&mut self) {
        let mut hasher = Blake3Hasher::new();
        hasher.write_str(I18N_PLURAL_BIDI_DIGEST_DOMAIN);
        hasher.write_u32(self.schema_version);
        hasher.write_u64(self.locales.len() as u64);
        for locale in &self.locales {
            hasher.write_str(locale);
        }
        hasher.write_u64(self.entry_count as u64);
        hasher.write_u64(self.sample_evaluation_count as u64);
        hasher.write_u64(self.rtl_locale_count as u64);
        hasher.write_u64(self.fallback_count as u64);

        hasher.write_u64(self.direction_by_locale.len() as u64);
        for (locale, dir) in &self.direction_by_locale {
            hasher.write_str(locale);
            hasher.write_u32(dir.discriminant());
        }

        hasher.write_u64(self.category_counts.len() as u64);
        for (cat, count) in &self.category_counts {
            hasher.write_u32(cat.discriminant());
            hasher.write_u64(*count as u64);
        }

        hasher.write_u64(self.diagnostics.len() as u64);
        for diag in &self.diagnostics {
            hasher.write_str(&diag.locale_tag);
            hasher.write_str(&diag.key);
            hasher.write_i64(diag.count);
            hasher.write_u32(diag.requested_category.discriminant());
            hasher.write_u32(
                diag.resolved_category
                    .map_or(0, PluralCategory::discriminant),
            );
            hasher.write_u32(diag.reason.discriminant());
            hasher.write_str(&diag.detail);
        }

        self.digest_blake3 = hasher.finalize();
    }
}

/// 对 `entries` 执行与输入顺序无关的确定性 CLDR 复数与 BiDi 审计。
#[must_use]
pub fn audit_plural_bidi(entries: &[PluralBidiAuditEntry]) -> PluralBidiAuditReport {
    let mut ordered_indices: Vec<(String, &str, usize)> = entries
        .iter()
        .enumerate()
        .map(|(idx, entry)| {
            (
                canonicalize_locale_tag(&entry.locale_tag),
                entry.key.as_str(),
                idx,
            )
        })
        .collect();
    ordered_indices.sort_by(|a, b| (a.0.as_str(), a.1).cmp(&(b.0.as_str(), b.1)));

    let mut locales = BTreeSet::new();
    let mut direction_by_locale: BTreeMap<String, ResolvedTextDirection> = BTreeMap::new();
    let mut category_counts: BTreeMap<PluralCategory, usize> = BTreeMap::new();
    let mut diagnostics: Vec<PluralDiagnostic> = Vec::new();
    let mut sample_evaluation_count = 0usize;
    let mut scratch = String::new();

    for (canonical_locale, _, idx) in ordered_indices {
        let entry = &entries[idx];
        locales.insert(canonical_locale.clone());

        let probe_text = entry
            .messages
            .get(PluralCategory::Other)
            .or_else(|| {
                entry
                    .messages
                    .templates()
                    .values()
                    .next()
                    .map(String::as_str)
            })
            .unwrap_or("");
        let resolved_dir =
            resolve_text_direction(&canonical_locale, probe_text, entry.direction_hint);
        direction_by_locale
            .entry(canonical_locale.clone())
            .and_modify(|existing| {
                if resolved_dir.is_rtl() {
                    *existing = ResolvedTextDirection::Rtl;
                }
            })
            .or_insert(resolved_dir);

        for &count in &entry.sample_counts {
            sample_evaluation_count += 1;
            let requested = classify_cldr_plural_int(&canonical_locale, count);
            *category_counts.entry(requested).or_insert(0) += 1;
            if let Some(diag) =
                entry
                    .messages
                    .render_into(&canonical_locale, &entry.key, count, &mut scratch)
            {
                diagnostics.push(diag);
            }
        }
    }

    diagnostics.sort_by(|a, b| {
        (
            a.locale_tag.as_str(),
            a.key.as_str(),
            a.count,
            a.requested_category,
            a.reason,
            a.detail.as_str(),
        )
            .cmp(&(
                b.locale_tag.as_str(),
                b.key.as_str(),
                b.count,
                b.requested_category,
                b.reason,
                b.detail.as_str(),
            ))
    });

    let rtl_locale_count = direction_by_locale
        .values()
        .filter(|dir| dir.is_rtl())
        .count();
    let fallback_count = diagnostics.len();

    let mut report = PluralBidiAuditReport {
        schema_version: I18N_PLURAL_BIDI_REPORT_SCHEMA_VERSION,
        locales,
        entry_count: entries.len(),
        sample_evaluation_count,
        rtl_locale_count,
        fallback_count,
        direction_by_locale,
        category_counts,
        diagnostics,
        digest_blake3: [0u8; 32],
    };
    report.compute_digest();
    report
}

/// 执行 [`audit_plural_bidi`] 并导出确定性 LF 换行 JSON 字符串。
#[must_use]
pub fn export_plural_bidi_audit_json(entries: &[PluralBidiAuditEntry]) -> String {
    let mut out = String::new();
    export_plural_bidi_audit_json_into(entries, &mut out);
    out
}

/// 执行 [`audit_plural_bidi`] 并复用缓冲区 `out` 写入确定性 LF 换行 JSON。
pub fn export_plural_bidi_audit_json_into(entries: &[PluralBidiAuditEntry], out: &mut String) {
    let report = audit_plural_bidi(entries);
    format_plural_bidi_audit_json_into(&report, out);
}

/// 将已有 [`PluralBidiAuditReport`] 格式化为确定性 LF 换行 JSON 字符串。
#[must_use]
pub fn format_plural_bidi_audit_json(report: &PluralBidiAuditReport) -> String {
    let mut out = String::new();
    format_plural_bidi_audit_json_into(report, &mut out);
    out
}

/// 将已有 [`PluralBidiAuditReport`] 写入复用缓冲区 `out`（清空后输出确定性 LF JSON）。
pub fn format_plural_bidi_audit_json_into(report: &PluralBidiAuditReport, out: &mut String) {
    out.clear();
    out.push_str("{\n");

    out.push_str("  \"schema_version\": ");
    push_usize_into(out, report.schema_version as usize);
    out.push_str(",\n");

    out.push_str("  \"digest_blake3\": ");
    push_json_hex_32(out, &report.digest_blake3);
    out.push_str(",\n");

    out.push_str("  \"summary\": {\n");
    out.push_str("    \"is_clean\": ");
    out.push_str(if report.is_clean() { "true" } else { "false" });
    out.push_str(",\n");
    out.push_str("    \"entry_count\": ");
    push_usize_into(out, report.entry_count);
    out.push_str(",\n");
    out.push_str("    \"sample_evaluation_count\": ");
    push_usize_into(out, report.sample_evaluation_count);
    out.push_str(",\n");
    out.push_str("    \"rtl_locale_count\": ");
    push_usize_into(out, report.rtl_locale_count);
    out.push_str(",\n");
    out.push_str("    \"fallback_count\": ");
    push_usize_into(out, report.fallback_count);
    out.push_str("\n  },\n");

    out.push_str("  \"locales\": [");
    if !report.locales.is_empty() {
        out.push('\n');
        for (idx, locale) in report.locales.iter().enumerate() {
            out.push_str("    ");
            push_json_str(out, locale);
            if idx + 1 < report.locales.len() {
                out.push(',');
            }
            out.push('\n');
        }
        out.push_str("  ");
    }
    out.push_str("],\n");

    out.push_str("  \"direction_by_locale\": {");
    if !report.direction_by_locale.is_empty() {
        out.push('\n');
        for (idx, (locale, dir)) in report.direction_by_locale.iter().enumerate() {
            out.push_str("    ");
            push_json_str(out, locale);
            out.push_str(": ");
            push_json_str(out, dir.as_str());
            if idx + 1 < report.direction_by_locale.len() {
                out.push(',');
            }
            out.push('\n');
        }
        out.push_str("  ");
    }
    out.push_str("},\n");

    out.push_str("  \"category_counts\": {\n");
    for (idx, cat) in PluralCategory::ALL.iter().enumerate() {
        let count = report.category_counts.get(cat).copied().unwrap_or(0);
        out.push_str("    ");
        push_json_str(out, cat.as_str());
        out.push_str(": ");
        push_usize_into(out, count);
        if idx + 1 < PluralCategory::ALL.len() {
            out.push(',');
        }
        out.push('\n');
    }
    out.push_str("  },\n");

    out.push_str("  \"diagnostics\": [");
    if !report.diagnostics.is_empty() {
        out.push('\n');
        for (idx, diag) in report.diagnostics.iter().enumerate() {
            out.push_str("    {\n      \"code\": ");
            push_json_str(out, diag.code());
            out.push_str(",\n      \"reason\": ");
            push_json_str(out, diag.reason.as_str());
            out.push_str(",\n      \"locale\": ");
            push_json_str(out, &diag.locale_tag);
            out.push_str(",\n      \"key\": ");
            push_json_str(out, &diag.key);
            out.push_str(",\n      \"count\": ");
            push_i64_into(out, diag.count);
            out.push_str(",\n      \"requested_category\": ");
            push_json_str(out, diag.requested_category.as_str());
            out.push_str(",\n      \"resolved_category\": ");
            match diag.resolved_category {
                Some(cat) => push_json_str(out, cat.as_str()),
                None => out.push_str("null"),
            }
            out.push_str(",\n      \"detail\": ");
            push_json_str(out, &diag.detail);
            out.push_str("\n    }");
            if idx + 1 < report.diagnostics.len() {
                out.push(',');
            }
            out.push('\n');
        }
        out.push_str("  ");
    }
    out.push_str("]\n}\n");
}

fn canonicalize_locale_tag(locale_tag: &str) -> String {
    let trimmed = locale_tag.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let mut out = String::with_capacity(trimmed.len());
    for (idx, part) in trimmed.split(['-', '_']).enumerate() {
        if idx > 0 {
            out.push('-');
        }
        if idx == 0 {
            out.push_str(&part.to_ascii_lowercase());
        } else if part.len() == 2 && part.chars().all(|c| c.is_ascii_alphabetic()) {
            out.push_str(&part.to_ascii_uppercase());
        } else if part.len() == 4 && part.chars().all(|c| c.is_ascii_alphabetic()) {
            let mut chars = part.chars();
            if let Some(first) = chars.next() {
                out.push(first.to_ascii_uppercase());
                for rest in chars {
                    out.push(rest.to_ascii_lowercase());
                }
            }
        } else {
            out.push_str(&part.to_ascii_lowercase());
        }
    }
    out
}

fn render_count_template_into(
    template: &str,
    count_str: &str,
    bidi_mode: Option<BidiIsolateMode>,
    out: &mut String,
) {
    let bytes = template.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        let ch = template[i..].chars().next().unwrap_or('\0');
        let ch_len = ch.len_utf8();

        if ch == '{' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'{' {
                out.push('{');
                i += 2;
                continue;
            }
            if let Some(rel_end) = template[i + 1..].find('}') {
                let spec = &template[i + 1..i + 1 + rel_end];
                if spec == "count" || spec == "count:int" {
                    if let Some(mode) = bidi_mode {
                        push_bidi_isolated(out, count_str, mode);
                    } else {
                        out.push_str(count_str);
                    }
                    i += 1 + rel_end + 1;
                    continue;
                }
            }
            out.push('{');
            i += 1;
            continue;
        }

        if ch == '}' && i + 1 < bytes.len() && bytes[i + 1] == b'}' {
            out.push('}');
            i += 2;
            continue;
        }

        out.push(ch);
        i += ch_len;
    }
}

fn should_isolate_argument(
    value: &str,
    base_direction: ResolvedTextDirection,
    mode: BidiIsolateMode,
) -> bool {
    if value.is_empty() {
        return false;
    }
    match mode {
        BidiIsolateMode::FirstStrong
        | BidiIsolateMode::LeftToRight
        | BidiIsolateMode::RightToLeft => true,
        BidiIsolateMode::Auto => {
            if base_direction.is_rtl() {
                true
            } else {
                matches!(
                    detect_first_strong_direction(value),
                    Some(ResolvedTextDirection::Rtl)
                )
            }
        }
    }
}

fn push_bidi_isolated(out: &mut String, segment: &str, mode: BidiIsolateMode) {
    let open = match mode {
        BidiIsolateMode::FirstStrong => BIDI_FSI,
        BidiIsolateMode::LeftToRight => BIDI_LRI,
        BidiIsolateMode::RightToLeft => BIDI_RLI,
        BidiIsolateMode::Auto => match detect_first_strong_direction(segment) {
            Some(ResolvedTextDirection::Ltr) => BIDI_LRI,
            Some(ResolvedTextDirection::Rtl) => BIDI_RLI,
            None => {
                if segment.chars().any(|c| c.is_ascii_digit()) {
                    BIDI_LRI
                } else {
                    BIDI_FSI
                }
            }
        },
    };
    out.push(open);
    out.push_str(segment);
    out.push(BIDI_PDI);
}

const fn is_bidi_format_control(ch: char) -> bool {
    matches!(
        ch,
        '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}'
    )
}

const fn is_strong_rtl_char(ch: char) -> bool {
    let cp = ch as u32;
    matches!(
        cp,
        0x0590..=0x05FF
            | 0x0600..=0x06FF
            | 0x0700..=0x074F
            | 0x0750..=0x077F
            | 0x0780..=0x07BF
            | 0x07C0..=0x07FF
            | 0x0800..=0x085F
            | 0x08A0..=0x08FF
            | 0x200F
            | 0xFB1D..=0xFB4F
            | 0xFB50..=0xFDFF
            | 0xFE70..=0xFEFF
    )
}

fn is_strong_ltr_char(ch: char) -> bool {
    if ch == '\u{200E}' {
        return true;
    }
    if ch.is_ascii_alphabetic() {
        return true;
    }
    let cp = ch as u32;
    if matches!(
        cp,
        0x3040..=0x30FF
            | 0x3400..=0x4DBF
            | 0x4E00..=0x9FFF
            | 0xAC00..=0xD7AF
            | 0xF900..=0xFAFF
    ) {
        return true;
    }
    !is_strong_rtl_char(ch) && ch.is_alphabetic()
}

fn sanitize_finite_f32(value: f32) -> f32 {
    if value.is_finite() { value } else { 0.0 }
}

fn normalize_zero_f32(value: f32) -> f32 {
    if value == 0.0 { 0.0 } else { value }
}

fn push_json_str(out: &mut String, value: &str) {
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let code = c as u32;
                let hex = b"0123456789abcdef";
                out.push_str("\\u00");
                out.push(hex[((code >> 4) & 0xF) as usize] as char);
                out.push(hex[(code & 0xF) as usize] as char);
            }
            other => out.push(other),
        }
    }
    out.push('"');
}

fn push_json_hex_32(out: &mut String, bytes: &[u8; 32]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    out.push('"');
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out.push('"');
}

fn push_usize_into(out: &mut String, mut value: usize) {
    if value == 0 {
        out.push('0');
        return;
    }
    let mut buf = [0u8; 24];
    let mut pos = buf.len();
    while value > 0 {
        pos -= 1;
        buf[pos] = b'0' + (value % 10) as u8;
        value /= 10;
    }
    if let Ok(text) = std::str::from_utf8(&buf[pos..]) {
        out.push_str(text);
    }
}

fn push_i64_into(out: &mut String, value: i64) {
    if value < 0 {
        out.push('-');
    }
    let mut mag = value.unsigned_abs();
    if mag == 0 {
        out.push('0');
        return;
    }
    let mut buf = [0u8; 24];
    let mut pos = buf.len();
    while mag > 0 {
        pos -= 1;
        buf[pos] = b'0' + (mag % 10) as u8;
        mag /= 10;
    }
    if let Ok(text) = std::str::from_utf8(&buf[pos..]) {
        out.push_str(text);
    }
}

#[cfg(test)]
mod tests {
    use super::{
        BIDI_FSI, BIDI_LRI, BIDI_PDI, BIDI_RLI, BidiIsolateMode, HorizontalSpan,
        I18N_PLURAL_BIDI_REPORT_SCHEMA_VERSION, PluralBidiAuditEntry, PluralCategory,
        PluralFallbackReason, PluralMessageSet, PluralRuleFamily, ResolvedTextDirection,
        TextDirection, audit_plural_bidi, classify_cldr_plural_int, detect_first_strong_direction,
        export_plural_bidi_audit_json, export_plural_bidi_audit_json_into, is_rtl_locale_tag,
        isolate_bidi_segment, isolate_bidi_segment_into, mirror_span_horizontal,
        mirror_span_horizontal_f32, plural_rule_family_for_tag, render_template_with_bidi_isolates,
        resolve_text_direction,
    };

    #[test]
    fn cldr_plural_classifier_covers_major_language_families() {
        let samples = [0, 1, 2, 3, 4, 5, 11, 21, 100, 102];

        for locale in ["zh-CN", "ja-JP", "ko-KR"] {
            assert_eq!(
                plural_rule_family_for_tag(locale),
                PluralRuleFamily::Invariant
            );
            for count in samples {
                assert_eq!(
                    classify_cldr_plural_int(locale, count),
                    PluralCategory::Other
                );
            }
        }

        for locale in ["en-US", "de-DE", "es-ES", "it-IT"] {
            assert_eq!(
                plural_rule_family_for_tag(locale),
                PluralRuleFamily::Germanic
            );
            assert_eq!(classify_cldr_plural_int(locale, 0), PluralCategory::Other);
            assert_eq!(classify_cldr_plural_int(locale, 1), PluralCategory::One);
            assert_eq!(classify_cldr_plural_int(locale, 2), PluralCategory::Other);
            assert_eq!(classify_cldr_plural_int(locale, 21), PluralCategory::Other);
        }

        assert_eq!(
            plural_rule_family_for_tag("fr-FR"),
            PluralRuleFamily::French
        );
        assert_eq!(classify_cldr_plural_int("fr-FR", 0), PluralCategory::One);
        assert_eq!(classify_cldr_plural_int("fr-FR", 1), PluralCategory::One);
        assert_eq!(classify_cldr_plural_int("fr-FR", 2), PluralCategory::Other);

        for locale in ["ru-RU", "uk-UA"] {
            assert_eq!(
                plural_rule_family_for_tag(locale),
                PluralRuleFamily::EastSlavic
            );
            assert_eq!(classify_cldr_plural_int(locale, 0), PluralCategory::Many);
            assert_eq!(classify_cldr_plural_int(locale, 1), PluralCategory::One);
            assert_eq!(classify_cldr_plural_int(locale, 2), PluralCategory::Few);
            assert_eq!(classify_cldr_plural_int(locale, 3), PluralCategory::Few);
            assert_eq!(classify_cldr_plural_int(locale, 4), PluralCategory::Few);
            assert_eq!(classify_cldr_plural_int(locale, 5), PluralCategory::Many);
            assert_eq!(classify_cldr_plural_int(locale, 11), PluralCategory::Many);
            assert_eq!(classify_cldr_plural_int(locale, 21), PluralCategory::One);
            assert_eq!(classify_cldr_plural_int(locale, 100), PluralCategory::Many);
            assert_eq!(classify_cldr_plural_int(locale, 102), PluralCategory::Few);
        }

        assert_eq!(
            plural_rule_family_for_tag("pl-PL"),
            PluralRuleFamily::Polish
        );
        assert_eq!(classify_cldr_plural_int("pl-PL", 1), PluralCategory::One);
        assert_eq!(classify_cldr_plural_int("pl-PL", 2), PluralCategory::Few);
        assert_eq!(classify_cldr_plural_int("pl-PL", 21), PluralCategory::Many);
        assert_eq!(classify_cldr_plural_int("pl-PL", 102), PluralCategory::Few);

        assert_eq!(
            plural_rule_family_for_tag("ar-SA"),
            PluralRuleFamily::Arabic
        );
        assert_eq!(classify_cldr_plural_int("ar-SA", 0), PluralCategory::Zero);
        assert_eq!(classify_cldr_plural_int("ar-SA", 1), PluralCategory::One);
        assert_eq!(classify_cldr_plural_int("ar-SA", 2), PluralCategory::Two);
        assert_eq!(classify_cldr_plural_int("ar-SA", 3), PluralCategory::Few);
        assert_eq!(classify_cldr_plural_int("ar-SA", 11), PluralCategory::Many);
        assert_eq!(classify_cldr_plural_int("ar-SA", 21), PluralCategory::Many);
        assert_eq!(
            classify_cldr_plural_int("ar-SA", 100),
            PluralCategory::Other
        );
        assert_eq!(
            classify_cldr_plural_int("ar-SA", 102),
            PluralCategory::Other
        );

        assert_eq!(classify_cldr_plural_int("en-US", -1), PluralCategory::One);
        assert_eq!(
            classify_cldr_plural_int("ar-SA", i64::MIN),
            PluralCategory::Few
        );
    }

    #[test]
    fn plural_message_set_falls_back_to_other_with_diagnostic() {
        let set = PluralMessageSet::with_other("{count} items")
            .with_category(PluralCategory::One, "{count} item");

        let exact = set.render("en-US", "inv.items", 1);
        assert_eq!(exact.text, "1 item");
        assert!(!exact.used_fallback);
        assert!(exact.diagnostic.is_none());

        let fallback = set.render("ru-RU", "inv.items", 3);
        assert_eq!(fallback.text, "3 items");
        assert!(fallback.used_fallback);
        assert_eq!(fallback.requested_category, PluralCategory::Few);
        assert_eq!(fallback.resolved_category, Some(PluralCategory::Other));
        let diag = fallback.diagnostic.expect("fallback diagnostic expected");
        assert_eq!(diag.reason, PluralFallbackReason::MissingRequestedCategory);
        assert_eq!(diag.code(), "W_I18N_PLURAL_FALLBACK_OTHER");

        let empty = PluralMessageSet::new();
        let missing = empty.render("en-US", "inv.empty", 2);
        assert_eq!(missing.text, "");
        assert_eq!(missing.resolved_category, None);
        assert_eq!(
            missing.diagnostic.expect("missing other").reason,
            PluralFallbackReason::MissingOtherTemplate
        );
    }

    #[test]
    fn bidi_detection_isolation_and_horizontal_mirroring_are_deterministic() {
        assert!(is_rtl_locale_tag("ar-SA"));
        assert!(is_rtl_locale_tag("he-IL"));
        assert!(is_rtl_locale_tag("fa_IR"));
        assert!(is_rtl_locale_tag("ks-Arab-IN"));
        assert!(!is_rtl_locale_tag("en-US"));
        assert!(!is_rtl_locale_tag("zh-CN"));

        assert_eq!(
            detect_first_strong_direction("123 مرحبا"),
            Some(ResolvedTextDirection::Rtl)
        );
        assert_eq!(
            detect_first_strong_direction("42 Hero"),
            Some(ResolvedTextDirection::Ltr)
        );
        assert_eq!(detect_first_strong_direction("12345 !!!"), None);

        assert_eq!(
            resolve_text_direction("ar-SA", "42 Hero", TextDirection::Auto),
            ResolvedTextDirection::Rtl
        );
        assert_eq!(
            resolve_text_direction("", "שלום 123", TextDirection::Auto),
            ResolvedTextDirection::Rtl
        );
        assert_eq!(
            resolve_text_direction("ar-SA", "مرحبا", TextDirection::Ltr),
            ResolvedTextDirection::Ltr
        );

        let fsi = isolate_bidi_segment("Player_01", BidiIsolateMode::FirstStrong);
        assert_eq!(fsi, format!("{BIDI_FSI}Player_01{BIDI_PDI}"));

        let mut scratch = String::from("dirty");
        isolate_bidi_segment_into("42", BidiIsolateMode::Auto, &mut scratch);
        assert_eq!(scratch, format!("{BIDI_LRI}42{BIDI_PDI}"));
        isolate_bidi_segment_into("أحمد", BidiIsolateMode::Auto, &mut scratch);
        assert_eq!(scratch, format!("{BIDI_RLI}أحمد{BIDI_PDI}"));

        let rendered = render_template_with_bidi_isolates(
            "مرحبا {player}، نقاطك: {score:int}",
            &[("player", "Alex_99"), ("score", "1500")],
            ResolvedTextDirection::Rtl,
            BidiIsolateMode::Auto,
        );
        assert_eq!(
            rendered,
            format!("مرحبا {BIDI_LRI}Alex_99{BIDI_PDI}، نقاطك: {BIDI_LRI}1500{BIDI_PDI}")
        );

        let span = HorizontalSpan::new(120, 240);
        let ltr = mirror_span_horizontal(1280, span, ResolvedTextDirection::Ltr);
        assert_eq!(ltr, span);
        let rtl = mirror_span_horizontal(1280, span, ResolvedTextDirection::Rtl);
        assert_eq!(rtl, HorizontalSpan::new(920, 240));
        assert_eq!(
            mirror_span_horizontal(1280, rtl, ResolvedTextDirection::Rtl),
            span
        );

        let (mx, mw) = mirror_span_horizontal_f32(100.0, 100.0, 0.0, ResolvedTextDirection::Rtl);
        assert_eq!(mx, 0.0);
        assert!(!mx.is_sign_negative());
        assert_eq!(mw, 0.0);
    }

    #[test]
    fn audit_report_and_json_are_order_and_buffer_independent() {
        let e1 = PluralBidiAuditEntry::new(
            "ar-SA",
            "hud.gems",
            PluralMessageSet::with_other("{count} جوهرة")
                .with_category(PluralCategory::Zero, "لا توجد جواهر"),
            [0, 1, 2, 3, 11, 100],
            TextDirection::Auto,
        );
        let e2 = PluralBidiAuditEntry::new(
            "ru-RU",
            "hud.gems",
            PluralMessageSet::with_other("{count} камней")
                .with_category(PluralCategory::One, "{count} камень"),
            [1, 2, 5, 21],
            TextDirection::Auto,
        );

        let r_ab = audit_plural_bidi(&[e1.clone(), e2.clone()]);
        let r_ba = audit_plural_bidi(&[e2.clone(), e1.clone()]);
        assert_eq!(r_ab.schema_version, I18N_PLURAL_BIDI_REPORT_SCHEMA_VERSION);
        assert_eq!(r_ab, r_ba);
        assert_eq!(r_ab.digest_blake3, r_ba.digest_blake3);
        assert_eq!(r_ab.rtl_locale_count, 1);

        let json_ab = export_plural_bidi_audit_json(&[e1.clone(), e2.clone()]);
        let mut reuse = String::from("stale-prefix");
        export_plural_bidi_audit_json_into(&[e2, e1], &mut reuse);
        assert_eq!(json_ab, reuse);
        assert!(!json_ab.contains('\r'));
        assert!(json_ab.ends_with('\n'));
    }
}
