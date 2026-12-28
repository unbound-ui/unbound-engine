//! 确定性本地化富文本解析、CJK/拉丁/RTL 混合断行与 BiDi 双向游标布局引擎。
//!
//! 面向多语言对话、任务字幕与 HUD 文本的无头确定性测试与渲染前布局，提供纯整数、
//! 跨平台一致、零 Panic 的无头富文本排版管线：
//! - **受控内联富文本解析**：支持 `[b]...[/b]`（加粗）、`[color=...]...[/color]`（颜色）、
//!   `[highlight]...[/highlight]` / `[highlight=...]` / `[hl]...[/hl]`（高亮区间）与
//!   `[icon=id]` / `[icon=id width=...]`（内联图标占位），以及 `[[` / `]]` 转义；对未闭合、
//!   未知、属性非法、交叉嵌套与超深嵌套标签安全降级并输出结构化诊断。
//! - **确定性按宽度断行**：采用纯整数宽度单位（milli-em），内置 CJK 行首/行尾禁则（避头点、
//!   避尾点）及超宽词安全字符级回退，杜绝死循环与溢出。
//! - **LTR/RTL 混合 BiDi Run 视觉重排**：联动 [`crate::i18n_plural_bidi`] 解析段落基础方向，
//!   按 UAX #9 L2 规则对行内 LTR/RTL/数字/隔离控制符进行确定性视觉重排，产出有序视觉 Run
//!   与逐字形视觉矩形。
//! - **双向游标与命中映射**：提供 `logical_to_visual_cursor`（逻辑索引 -> 视觉游标坐标）与
//!   `visual_to_logical_hit`（视觉坐标 -> 逻辑命中与插入点），以及选区视觉矩形计算。
//! - **域隔离 BLAKE3 摘要与双跑校验**：全量使用 `BTreeMap`/`BTreeSet` 与纯整数状态，
//!   提供 [`RichTextLayout::layout_hash`] 与 [`verify_rich_text_layout_determinism`]，
//!   完整兼容 `--no-default-features`。

use std::collections::{BTreeMap, BTreeSet};

use unbound_engine_core::{Blake3Hasher, hash_to_hex};

use crate::i18n_plural_bidi::{
    BIDI_FSI, BIDI_LRI, BIDI_PDI, BIDI_RLI, ResolvedTextDirection, TextDirection,
    resolve_text_direction,
};

/// [`RichTextLayout::layout_hash`] 使用的域隔离 BLAKE3 前缀。
pub const RICH_TEXT_BIDI_HASH_DOMAIN: &str = "unbound-engine-ui.rich-text-bidi.v1";

/// 内联富文本标签允许的最大嵌套深度，超出后安全降级并记录诊断。
pub const MAX_RICH_TEXT_NESTING_DEPTH: usize = 32;

/// 默认单行最大排版宽度（milli-em，100 = 1 个窄字符）。
pub const DEFAULT_RICH_TEXT_MAX_WIDTH_UNITS: u32 = 2400;

/// 默认行高（milli-em）。
pub const DEFAULT_RICH_TEXT_LINE_HEIGHT_UNITS: u32 = 200;

/// 默认窄字符（拉丁字母、数字、常见半角标点）宽度（milli-em）。
pub const DEFAULT_RICH_TEXT_NARROW_CHAR_UNITS: u32 = 100;

/// 默认宽字符（中日韩表意文字、全角符号、表意绘文字）宽度（milli-em）。
pub const DEFAULT_RICH_TEXT_WIDE_CHAR_UNITS: u32 = 200;

/// 默认 RTL 脚本字符（阿拉伯文、希伯来文等）宽度（milli-em）。
pub const DEFAULT_RICH_TEXT_RTL_CHAR_UNITS: u32 = 110;

/// 默认加粗字形附加宽度（milli-em）。
pub const DEFAULT_RICH_TEXT_BOLD_EXTRA_UNITS: u32 = 10;

/// 默认内联图标占位宽度（milli-em）。
pub const DEFAULT_RICH_TEXT_ICON_WIDTH_UNITS: u32 = 200;

/// 内联图标在逻辑纯文本流中占据的 Unicode 对象替换占位符（`U+FFFC`）。
pub const RICH_TEXT_ICON_PLACEHOLDER_CHAR: char = '\u{FFFC}';

/// 默认高亮区间背景色（柔和琥珀黄 `#FFE066FF`）。
pub const DEFAULT_RICH_TEXT_HIGHLIGHT_COLOR: RichTextColor = RichTextColor {
    r: 0xFF,
    g: 0xE0,
    b: 0x66,
    a: 0xFF,
};

/// 确定性 RGBA8 富文本颜色值。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct RichTextColor {
    /// 红色通道（0..=255）。
    pub r: u8,
    /// 绿色通道（0..=255）。
    pub g: u8,
    /// 蓝色通道（0..=255）。
    pub b: u8,
    /// 透明度通道（0..=255，255 为完全不透明）。
    pub a: u8,
}

impl RichTextColor {
    /// 构造 RGBA8 颜色。
    #[must_use]
    pub const fn new(r: u8, g: u8, b: u8, a: u8) -> Self {
        Self { r, g, b, a }
    }

    /// 构造完全不透明的 RGB 颜色（`a = 255`）。
    #[must_use]
    pub const fn rgb(r: u8, g: u8, b: u8) -> Self {
        Self { r, g, b, a: 255 }
    }

    /// 解析 `#RGB`、`#RGBA`、`#RRGGBB`、`#RRGGBBAA` 或受控命名颜色。
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if let Some(hex) = trimmed.strip_prefix('#') {
            return parse_hex_color(hex);
        }
        match trimmed.to_ascii_lowercase().as_str() {
            "white" => Some(Self::rgb(0xFF, 0xFF, 0xFF)),
            "black" => Some(Self::rgb(0x00, 0x00, 0x00)),
            "red" => Some(Self::rgb(0xE5, 0x39, 0x35)),
            "green" => Some(Self::rgb(0x43, 0xA0, 0x47)),
            "blue" => Some(Self::rgb(0x1E, 0x88, 0xE5)),
            "yellow" => Some(Self::rgb(0xFD, 0xD8, 0x35)),
            "gold" => Some(Self::rgb(0xFF, 0xC1, 0x07)),
            "cyan" => Some(Self::rgb(0x00, 0xAC, 0xC1)),
            "magenta" => Some(Self::rgb(0xD8, 0x1B, 0x60)),
            "orange" => Some(Self::rgb(0xFB, 0x8C, 0x00)),
            "gray" | "grey" => Some(Self::rgb(0x9E, 0x9E, 0x9E)),
            _ => None,
        }
    }

    /// 打包为大端 `u32`（`0xRRGGBBAA`），用于确定性哈希与比较。
    #[must_use]
    pub const fn to_u32(self) -> u32 {
        ((self.r as u32) << 24) | ((self.g as u32) << 16) | ((self.b as u32) << 8) | (self.a as u32)
    }
}

/// 受控内联富文本标签类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RichTextTagKind {
    /// 加粗标签 `[b]...[/b]`。
    Bold,
    /// 前景色标签 `[color=...]...[/color]`。
    Color,
    /// 高亮区间标签 `[highlight]...[/highlight]` 或 `[hl]...[/hl]`。
    Highlight,
    /// 内联图标占位自闭合标签 `[icon=id]` / `[icon=id width=...]`。
    Icon,
}

impl RichTextTagKind {
    /// 返回规范标签名。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Bold => "b",
            Self::Color => "color",
            Self::Highlight => "highlight",
            Self::Icon => "icon",
        }
    }

    /// 返回用于哈希的稳定整数判别值。
    #[must_use]
    pub const fn discriminant(self) -> u32 {
        match self {
            Self::Bold => 1,
            Self::Color => 2,
            Self::Highlight => 3,
            Self::Icon => 4,
        }
    }
}

/// 富文本解析阶段产出的结构化诊断分类。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RichTextDiagnosticKind {
    /// 遇到未闭合的标签方括号 `[...`，已安全降级为普通文本。
    UnterminatedTagBracket,
    /// 遇到不在受控白名单内的标签名，已安全降级为普通文本。
    UnknownTag,
    /// 标签属性缺失或格式非法，已安全回退默认样式或降级为普通文本。
    InvalidAttribute,
    /// 遇到没有对应开始标签的闭合标签 `[/...]`，已安全忽略。
    UnmatchedClosingTag,
    /// 遇到交叉嵌套的闭合标签，已按确定性栈规则自动回退并继续解析。
    MismatchedClosingTag,
    /// 文本结束时仍有未闭合的开始标签，已自动在末尾闭合。
    UnclosedTag,
    /// 标签嵌套深度超过 [`MAX_RICH_TEXT_NESTING_DEPTH`]，已安全忽略超深标签。
    MaxNestingDepthExceeded,
}

impl RichTextDiagnosticKind {
    /// 返回稳定的机器可读诊断码。
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::UnterminatedTagBracket => "W_UI_RICH_TEXT_UNTERMINATED_BRACKET",
            Self::UnknownTag => "W_UI_RICH_TEXT_UNKNOWN_TAG",
            Self::InvalidAttribute => "W_UI_RICH_TEXT_INVALID_ATTR",
            Self::UnmatchedClosingTag => "W_UI_RICH_TEXT_UNMATCHED_CLOSE",
            Self::MismatchedClosingTag => "W_UI_RICH_TEXT_MISMATCHED_CLOSE",
            Self::UnclosedTag => "W_UI_RICH_TEXT_UNCLOSED_TAG",
            Self::MaxNestingDepthExceeded => "W_UI_RICH_TEXT_MAX_DEPTH",
        }
    }

    /// 返回用于哈希的稳定整数判别值。
    #[must_use]
    pub const fn discriminant(self) -> u32 {
        match self {
            Self::UnterminatedTagBracket => 1,
            Self::UnknownTag => 2,
            Self::InvalidAttribute => 3,
            Self::UnmatchedClosingTag => 4,
            Self::MismatchedClosingTag => 5,
            Self::UnclosedTag => 6,
            Self::MaxNestingDepthExceeded => 7,
        }
    }
}

/// 单条富文本解析诊断记录。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RichTextDiagnostic {
    /// 诊断分类。
    pub kind: RichTextDiagnosticKind,
    /// 触发该诊断的源文本 UTF-8 字节偏移。
    pub byte_offset: usize,
    /// 关联的标签名称（若无法提取则为空串）。
    pub tag_name: String,
    /// 确定性可读诊断描述。
    pub detail: String,
}

impl RichTextDiagnostic {
    /// 返回稳定的机器可读诊断码。
    #[must_use]
    pub const fn code(&self) -> &'static str {
        self.kind.code()
    }
}

/// 单个逻辑字符或内联图标的生效样式快照。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct RichTextStyle {
    /// 是否启用加粗。
    pub bold: bool,
    /// 可选前景色覆盖（`None` 表示继承默认文字颜色）。
    pub color: Option<RichTextColor>,
    /// 可选高亮背景色覆盖（`None` 表示无高亮）。
    pub highlight_color: Option<RichTextColor>,
}

/// 逻辑文本中的连续同样式片段。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RichTextSpan {
    /// 起始逻辑字符索引（含）。
    pub logical_start: usize,
    /// 结束逻辑字符索引（不含）。
    pub logical_end: usize,
    /// 对应的纯文本切片内容。
    pub text: String,
    /// 该片段生效的富文本样式。
    pub style: RichTextStyle,
}

/// 解析出的高亮区间元数据。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RichTextHighlightRange {
    /// 起始逻辑字符索引（含）。
    pub logical_start: usize,
    /// 结束逻辑字符索引（不含）。
    pub logical_end: usize,
    /// 高亮颜色。
    pub color: RichTextColor,
}

/// 解析出的内联图标占位元数据。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RichTextIconPlaceholder {
    /// 该图标在逻辑纯文本流中的字符索引（对应 `U+FFFC`）。
    pub logical_index: usize,
    /// 图标标识符（如 `"coin"`、`"gamepad_a"`）。
    pub icon_id: String,
    /// 可选自定义宽度（milli-em；`None` 时使用布局配置默认图标宽度）。
    pub width_units: Option<u32>,
    /// 该图标位置继承的富文本样式。
    pub style: RichTextStyle,
}

/// 受控内联富文本解析结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedRichText {
    /// 去除标签并处理转义后的逻辑纯文本（内联图标以 `U+FFFC` 占位）。
    pub plain_text: String,
    /// 逻辑字符（含内联图标占位符）总数。
    pub logical_len: usize,
    /// 按逻辑顺序排列的样式片段列表。
    pub spans: Vec<RichTextSpan>,
    /// 按逻辑顺序排列的高亮区间列表。
    pub highlights: Vec<RichTextHighlightRange>,
    /// 按逻辑索引索引的内联图标占位表（使用 `BTreeMap` 保证确定性）。
    pub icons: BTreeMap<usize, RichTextIconPlaceholder>,
    /// 按标签类型统计的有效标签计数（使用 `BTreeMap` 保证确定性）。
    pub tag_counts: BTreeMap<RichTextTagKind, usize>,
    /// 解析过程中发现的全部结构化诊断（零 Panic 降级记录）。
    pub diagnostics: Vec<RichTextDiagnostic>,
}

impl ParsedRichText {
    /// 无任何解析诊断时返回 `true`。
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.diagnostics.is_empty()
    }
}

/// 水平对齐方式。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum RichTextAlignment {
    /// 随段落基础方向起始侧对齐（LTR 左对齐，RTL 右对齐）。
    #[default]
    Start,
    /// 水平居中对齐。
    Center,
    /// 随段落基础方向末尾侧对齐（LTR 右对齐，RTL 左对齐）。
    End,
    /// 强制左对齐。
    Left,
    /// 强制右对齐。
    Right,
}

impl RichTextAlignment {
    /// 返回用于哈希的稳定整数判别值。
    #[must_use]
    pub const fn discriminant(self) -> u32 {
        match self {
            Self::Start => 1,
            Self::Center => 2,
            Self::End => 3,
            Self::Left => 4,
            Self::Right => 5,
        }
    }
}

/// 富文本无头断行与 BiDi 布局配置。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RichTextLayoutConfig {
    /// 容器最大行宽（milli-em，至少为 1）。
    pub max_width_units: u32,
    /// 单行行高（milli-em，至少为 1）。
    pub line_height_units: u32,
    /// 窄字符宽度（milli-em）。
    pub narrow_char_units: u32,
    /// 宽字符（CJK、全角符号、绘文字）宽度（milli-em）。
    pub wide_char_units: u32,
    /// RTL 脚本字符宽度（milli-em）。
    pub rtl_char_units: u32,
    /// 加粗字形附加宽度（milli-em）。
    pub bold_extra_units: u32,
    /// 未指定宽度的内联图标默认宽度（milli-em）。
    pub default_icon_width_units: u32,
    /// 语言标签（如 `"zh-CN"`、`"ar-SA"`、`"en-US"`），用于自动方向判定。
    pub locale_tag: String,
    /// 段落方向提示（默认 [`TextDirection::Auto`]）。
    pub direction_hint: TextDirection,
    /// 水平对齐策略（默认 [`RichTextAlignment::Start`]）。
    pub alignment: RichTextAlignment,
    /// 是否启用 CJK 行首/行尾禁则断行（默认 `true`）。
    pub enable_cjk_kinsoku: bool,
}

impl Default for RichTextLayoutConfig {
    fn default() -> Self {
        Self {
            max_width_units: DEFAULT_RICH_TEXT_MAX_WIDTH_UNITS,
            line_height_units: DEFAULT_RICH_TEXT_LINE_HEIGHT_UNITS,
            narrow_char_units: DEFAULT_RICH_TEXT_NARROW_CHAR_UNITS,
            wide_char_units: DEFAULT_RICH_TEXT_WIDE_CHAR_UNITS,
            rtl_char_units: DEFAULT_RICH_TEXT_RTL_CHAR_UNITS,
            bold_extra_units: DEFAULT_RICH_TEXT_BOLD_EXTRA_UNITS,
            default_icon_width_units: DEFAULT_RICH_TEXT_ICON_WIDTH_UNITS,
            locale_tag: String::from("en-US"),
            direction_hint: TextDirection::Auto,
            alignment: RichTextAlignment::Start,
            enable_cjk_kinsoku: true,
        }
    }
}

impl RichTextLayoutConfig {
    /// 设置最大行宽（自动钳制至少为 `1`）。
    #[must_use]
    pub const fn with_max_width_units(mut self, width: u32) -> Self {
        self.max_width_units = if width == 0 { 1 } else { width };
        self
    }

    /// 设置单行行高（自动钳制至少为 `1`）。
    #[must_use]
    pub const fn with_line_height_units(mut self, height: u32) -> Self {
        self.line_height_units = if height == 0 { 1 } else { height };
        self
    }

    /// 设置语言标签。
    #[must_use]
    pub fn with_locale_tag(mut self, locale_tag: impl Into<String>) -> Self {
        self.locale_tag = locale_tag.into();
        self
    }

    /// 设置段落方向提示。
    #[must_use]
    pub const fn with_direction_hint(mut self, hint: TextDirection) -> Self {
        self.direction_hint = hint;
        self
    }

    /// 设置水平对齐方式。
    #[must_use]
    pub const fn with_alignment(mut self, alignment: RichTextAlignment) -> Self {
        self.alignment = alignment;
        self
    }

    /// 设置是否启用 CJK 禁则断行。
    #[must_use]
    pub const fn with_cjk_kinsoku(mut self, enabled: bool) -> Self {
        self.enable_cjk_kinsoku = enabled;
        self
    }

    /// 设置加粗附加宽度。
    #[must_use]
    pub const fn with_bold_extra_units(mut self, extra: u32) -> Self {
        self.bold_extra_units = extra;
        self
    }
}

/// 单个已排版字形（或内联图标）的确定性视觉几何信息。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RichTextLayoutGlyph {
    /// 在逻辑纯文本流中的字符索引。
    pub logical_index: usize,
    /// 所在行索引（0-based）。
    pub line_index: usize,
    /// 对应字符（内联图标时为 `U+FFFC`）。
    pub ch: char,
    /// 若为内联图标占位，记录图标标识符。
    pub icon_id: Option<String>,
    /// 视觉左边界 X 坐标（milli-em，向左为负、向右为正）。
    pub visual_x: i64,
    /// 视觉上边界 Y 坐标（milli-em）。
    pub visual_y: i64,
    /// 视觉占用宽度（milli-em）。
    pub width: u32,
    /// 视觉占用高度（milli-em）。
    pub height: u32,
    /// UAX #9 解析得到的 BiDi 嵌入层级（偶数为 LTR，奇数为 RTL）。
    pub bidi_level: u8,
    /// 该字形的实际方向（由 `bidi_level` 奇偶性决定）。
    pub direction: ResolvedTextDirection,
    /// 生效富文本样式。
    pub style: RichTextStyle,
}

/// 视觉顺序下的同方向同样式连续 BiDi Run。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RichTextBidiRun {
    /// 所在行索引（0-based）。
    pub line_index: usize,
    /// 该 Run 在行内视觉重排后的起始 X 坐标。
    pub visual_x: i64,
    /// 该 Run 的视觉总宽度。
    pub width: u32,
    /// 该 Run 覆盖的最小逻辑字符索引（含）。
    pub logical_start: usize,
    /// 该 Run 覆盖的最大逻辑字符索引 + 1（不含）。
    pub logical_end: usize,
    /// BiDi 嵌入层级。
    pub bidi_level: u8,
    /// Run 方向。
    pub direction: ResolvedTextDirection,
    /// 视觉顺序拼接后的文本（用于无头快照断言）。
    pub visual_text: String,
    /// 逻辑顺序拼接后的文本。
    pub logical_text: String,
    /// 若该 Run 为单个内联图标占位，携带图标标识符。
    pub icon_id: Option<String>,
    /// 生效富文本样式。
    pub style: RichTextStyle,
}

/// 单行确定性排版结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RichTextLayoutLine {
    /// 行索引（0-based）。
    pub line_index: usize,
    /// 逻辑起始字符索引（含）。
    pub logical_start: usize,
    /// 逻辑结束字符索引（不含）。
    pub logical_end: usize,
    /// 视觉起始 X 偏移（由对齐策略与基础方向决定）。
    pub visual_x: i64,
    /// 视觉上边界 Y 坐标。
    pub visual_y: i64,
    /// 行内容总宽度（milli-em）。
    pub width: u32,
    /// 行高（milli-em）。
    pub height: u32,
    /// 按视觉从左到右排列的 BiDi Run 列表。
    pub runs: Vec<RichTextBidiRun>,
    /// 按视觉从左到右排列的字形几何列表。
    pub glyphs: Vec<RichTextLayoutGlyph>,
}

/// 逻辑游标映射到视觉平面的结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RichTextVisualCursor {
    /// 钳制后的有效逻辑游标索引（`0..=logical_len`）。
    pub logical_index: usize,
    /// 所在行索引（0-based）。
    pub line_index: usize,
    /// 游标竖线的视觉 X 坐标。
    pub visual_x: i64,
    /// 游标顶部的视觉 Y 坐标。
    pub visual_y: i64,
    /// 游标高度（等于所在行高）。
    pub height: u32,
    /// 游标所在位置的局部排版方向。
    pub direction: ResolvedTextDirection,
    /// 是否落在该行逻辑末尾的尾随边缘。
    pub is_trailing_edge: bool,
}

/// 视觉坐标命中某个字形时的左右（逻辑前导/尾随）侧判定。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RichTextHitSide {
    /// 命中字形逻辑前导半侧（LTR 左半侧，RTL 右半侧）。
    Leading,
    /// 命中字形逻辑尾随半侧（LTR 右半侧，RTL 左半侧）。
    Trailing,
}

impl RichTextHitSide {
    /// 返回用于哈希的稳定整数判别值。
    #[must_use]
    pub const fn discriminant(self) -> u32 {
        match self {
            Self::Leading => 1,
            Self::Trailing => 2,
        }
    }
}

/// 视觉坐标反查逻辑位置的命中结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RichTextVisualHit {
    /// 命中的行索引（0-based）。
    pub line_index: usize,
    /// 命中的字形逻辑索引（空行时为该行 `logical_start`）。
    pub logical_index: usize,
    /// 推荐的逻辑插入点索引（`0..=logical_len`）。
    pub caret_index: usize,
    /// 命中的行内视觉字形下标（空行时为 `None`）。
    pub hit_visual_glyph_index: Option<usize>,
    /// 命中字形的前导/尾随半侧。
    pub side: RichTextHitSide,
    /// 查询坐标是否超出文本边界而被钳制。
    pub clamped: bool,
    /// 吸附后的游标视觉 X 坐标。
    pub snapped_x: i64,
    /// 吸附后的游标视觉 Y 坐标。
    pub snapped_y: i64,
}

/// 逻辑选区在视觉平面上的单个连续高亮矩形。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RichTextSelectionRect {
    /// 所在行索引（0-based）。
    pub line_index: usize,
    /// 矩形左边界 X 坐标。
    pub x: i64,
    /// 矩形上边界 Y 坐标。
    pub y: i64,
    /// 矩形宽度。
    pub width: u32,
    /// 矩形高度。
    pub height: u32,
}

/// 确定性双跑校验结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RichTextDeterminismCheck {
    /// 首次布局的域隔离 BLAKE3 摘要。
    pub hash_first: [u8; 32],
    /// 二次独立布局的域隔离 BLAKE3 摘要。
    pub hash_second: [u8; 32],
    /// 两次布局是否逐位完全一致。
    pub is_deterministic: bool,
    /// 布局产出的总行数。
    pub line_count: usize,
    /// 解析产出的诊断总数。
    pub diagnostic_count: usize,
}

/// 完整的无头富文本与 BiDi 排版结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RichTextLayout {
    /// 解析后的富文本结构与诊断。
    pub parsed: ParsedRichText,
    /// 解析得到的段落基础方向。
    pub base_direction: ResolvedTextDirection,
    /// 生效的布局配置快照。
    pub config: RichTextLayoutConfig,
    /// 按行序排列的排版行列表（至少包含 1 行）。
    pub lines: Vec<RichTextLayoutLine>,
    /// 所有行中的最大内容宽度（milli-em）。
    pub max_line_width: u32,
    /// 布局总高度（milli-em）。
    pub total_height: u32,
    /// 逻辑字符索引 -> `(line_index, visual_glyph_index)` 确定性映射表。
    logical_to_glyph: BTreeMap<usize, (usize, usize)>,
}

impl RichTextLayout {
    /// 计算本布局结果的域隔离 BLAKE3 规范摘要。
    #[must_use]
    pub fn layout_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_str(RICH_TEXT_BIDI_HASH_DOMAIN);
        hasher.write_u32(self.base_direction.discriminant());
        hasher.write_u32(self.config.max_width_units);
        hasher.write_u32(self.config.line_height_units);
        hasher.write_u32(self.config.narrow_char_units);
        hasher.write_u32(self.config.wide_char_units);
        hasher.write_u32(self.config.rtl_char_units);
        hasher.write_u32(self.config.bold_extra_units);
        hasher.write_u32(self.config.default_icon_width_units);
        hasher.write_str(&self.config.locale_tag);
        hasher.write_u32(self.config.direction_hint.discriminant());
        hasher.write_u32(self.config.alignment.discriminant());
        hasher.write_bool(self.config.enable_cjk_kinsoku);

        hasher.write_str(&self.parsed.plain_text);
        hasher.write_u64(self.parsed.logical_len as u64);
        hasher.write_u32(self.max_line_width);
        hasher.write_u32(self.total_height);

        hasher.write_u64(self.parsed.tag_counts.len() as u64);
        for (kind, count) in &self.parsed.tag_counts {
            hasher.write_u32(kind.discriminant());
            hasher.write_u64(*count as u64);
        }

        hasher.write_u64(self.parsed.highlights.len() as u64);
        for hl in &self.parsed.highlights {
            hasher.write_u64(hl.logical_start as u64);
            hasher.write_u64(hl.logical_end as u64);
            hasher.write_u32(hl.color.to_u32());
        }

        hasher.write_u64(self.parsed.icons.len() as u64);
        for (idx, icon) in &self.parsed.icons {
            hasher.write_u64(*idx as u64);
            hasher.write_str(&icon.icon_id);
            hasher.write_u32(icon.width_units.unwrap_or(0));
            write_style_hash(&mut hasher, icon.style);
        }

        hasher.write_u64(self.parsed.diagnostics.len() as u64);
        for diag in &self.parsed.diagnostics {
            hasher.write_u32(diag.kind.discriminant());
            hasher.write_u64(diag.byte_offset as u64);
            hasher.write_str(&diag.tag_name);
            hasher.write_str(&diag.detail);
        }

        hasher.write_u64(self.lines.len() as u64);
        for line in &self.lines {
            hasher.write_u64(line.line_index as u64);
            hasher.write_u64(line.logical_start as u64);
            hasher.write_u64(line.logical_end as u64);
            hasher.write_i64(line.visual_x);
            hasher.write_i64(line.visual_y);
            hasher.write_u32(line.width);
            hasher.write_u32(line.height);

            hasher.write_u64(line.runs.len() as u64);
            for run in &line.runs {
                hasher.write_i64(run.visual_x);
                hasher.write_u32(run.width);
                hasher.write_u64(run.logical_start as u64);
                hasher.write_u64(run.logical_end as u64);
                hasher.write_u32(u32::from(run.bidi_level));
                hasher.write_u32(run.direction.discriminant());
                hasher.write_str(&run.visual_text);
                hasher.write_str(&run.logical_text);
                match &run.icon_id {
                    Some(id) => {
                        hasher.write_bool(true);
                        hasher.write_str(id);
                    }
                    None => hasher.write_bool(false),
                }
                write_style_hash(&mut hasher, run.style);
            }

            hasher.write_u64(line.glyphs.len() as u64);
            for glyph in &line.glyphs {
                hasher.write_u64(glyph.logical_index as u64);
                hasher.write_u32(glyph.ch as u32);
                hasher.write_i64(glyph.visual_x);
                hasher.write_i64(glyph.visual_y);
                hasher.write_u32(glyph.width);
                hasher.write_u32(glyph.height);
                hasher.write_u32(u32::from(glyph.bidi_level));
                write_style_hash(&mut hasher, glyph.style);
            }
        }

        hasher.finalize()
    }

    /// 返回 [`Self::layout_hash`] 的 64 位小写十六进制字符串。
    #[must_use]
    pub fn layout_hash_hex(&self) -> String {
        hash_to_hex(&self.layout_hash())
    }

    /// 将逻辑游标索引（`0..=logical_len`）映射为视觉平面上的精确游标坐标。
    ///
    /// 超出 `logical_len` 的输入将安全钳制至 `logical_len`（零 Panic）。
    #[must_use]
    pub fn logical_to_visual_cursor(&self, logical_index: usize) -> RichTextVisualCursor {
        let clamped = logical_index.min(self.parsed.logical_len);
        if let Some(&(line_idx, glyph_idx)) = self.logical_to_glyph.get(&clamped) {
            let line = &self.lines[line_idx];
            let glyph = &line.glyphs[glyph_idx];
            let visual_x = match glyph.direction {
                ResolvedTextDirection::Ltr => glyph.visual_x,
                ResolvedTextDirection::Rtl => glyph.visual_x.saturating_add(i64::from(glyph.width)),
            };
            return RichTextVisualCursor {
                logical_index: clamped,
                line_index: line_idx,
                visual_x,
                visual_y: glyph.visual_y,
                height: glyph.height,
                direction: glyph.direction,
                is_trailing_edge: false,
            };
        }

        if clamped > 0
            && let Some(&(line_idx, glyph_idx)) = self.logical_to_glyph.get(&(clamped - 1))
        {
            let line = &self.lines[line_idx];
            let glyph = &line.glyphs[glyph_idx];
            // 若紧随其后是显式换行符产生的新空行，优先定位到新行起始点
            if let Some(next_line) = self.lines.get(line_idx + 1)
                && next_line.logical_start == clamped
                && next_line.glyphs.is_empty()
            {
                let start_x = line_logical_start_x(next_line, self.base_direction);
                return RichTextVisualCursor {
                    logical_index: clamped,
                    line_index: next_line.line_index,
                    visual_x: start_x,
                    visual_y: next_line.visual_y,
                    height: next_line.height,
                    direction: self.base_direction,
                    is_trailing_edge: false,
                };
            }
            let visual_x = match glyph.direction {
                ResolvedTextDirection::Ltr => glyph.visual_x.saturating_add(i64::from(glyph.width)),
                ResolvedTextDirection::Rtl => glyph.visual_x,
            };
            return RichTextVisualCursor {
                logical_index: clamped,
                line_index: line_idx,
                visual_x,
                visual_y: glyph.visual_y,
                height: glyph.height,
                direction: glyph.direction,
                is_trailing_edge: true,
            };
        }

        // 空文本或空行回退：定位到对应行的逻辑起点
        let target_line = self
            .lines
            .iter()
            .find(|line| clamped >= line.logical_start && clamped <= line.logical_end)
            .or_else(|| self.lines.last());
        if let Some(line) = target_line {
            let visual_x = line_logical_start_x(line, self.base_direction);
            RichTextVisualCursor {
                logical_index: clamped,
                line_index: line.line_index,
                visual_x,
                visual_y: line.visual_y,
                height: line.height,
                direction: self.base_direction,
                is_trailing_edge: false,
            }
        } else {
            RichTextVisualCursor {
                logical_index: 0,
                line_index: 0,
                visual_x: 0,
                visual_y: 0,
                height: self.config.line_height_units,
                direction: self.base_direction,
                is_trailing_edge: false,
            }
        }
    }

    /// 将视觉坐标 `(visual_x, visual_y)` 反查为逻辑命中与推荐插入点（零 Panic）。
    #[must_use]
    pub fn visual_to_logical_hit(&self, visual_x: i64, visual_y: i64) -> RichTextVisualHit {
        if self.lines.is_empty() {
            return RichTextVisualHit {
                line_index: 0,
                logical_index: 0,
                caret_index: 0,
                hit_visual_glyph_index: None,
                side: RichTextHitSide::Leading,
                clamped: true,
                snapped_x: 0,
                snapped_y: 0,
            };
        }

        let (line_idx, y_clamped) = if visual_y < 0 {
            (0, true)
        } else {
            let lh = i64::from(self.config.line_height_units.max(1));
            let raw_idx = (visual_y / lh) as usize;
            if raw_idx >= self.lines.len() {
                (self.lines.len() - 1, true)
            } else {
                (raw_idx, false)
            }
        };

        let line = &self.lines[line_idx];
        if line.glyphs.is_empty() {
            let start_x = line_logical_start_x(line, self.base_direction);
            return RichTextVisualHit {
                line_index: line_idx,
                logical_index: line.logical_start,
                caret_index: line.logical_start,
                hit_visual_glyph_index: None,
                side: RichTextHitSide::Leading,
                clamped: y_clamped || visual_x != start_x,
                snapped_x: start_x,
                snapped_y: line.visual_y,
            };
        }

        let first = &line.glyphs[0];
        let last = &line.glyphs[line.glyphs.len() - 1];
        let left_bound = first.visual_x;
        let right_bound = last.visual_x.saturating_add(i64::from(last.width));

        if visual_x < left_bound {
            let (caret_index, side) = match first.direction {
                ResolvedTextDirection::Ltr => (first.logical_index, RichTextHitSide::Leading),
                ResolvedTextDirection::Rtl => (first.logical_index + 1, RichTextHitSide::Trailing),
            };
            return RichTextVisualHit {
                line_index: line_idx,
                logical_index: first.logical_index,
                caret_index: caret_index.min(self.parsed.logical_len),
                hit_visual_glyph_index: Some(0),
                side,
                clamped: true,
                snapped_x: left_bound,
                snapped_y: line.visual_y,
            };
        }

        if visual_x >= right_bound {
            let (caret_index, side) = match last.direction {
                ResolvedTextDirection::Ltr => (last.logical_index + 1, RichTextHitSide::Trailing),
                ResolvedTextDirection::Rtl => (last.logical_index, RichTextHitSide::Leading),
            };
            return RichTextVisualHit {
                line_index: line_idx,
                logical_index: last.logical_index,
                caret_index: caret_index.min(self.parsed.logical_len),
                hit_visual_glyph_index: Some(line.glyphs.len() - 1),
                side,
                clamped: true,
                snapped_x: right_bound,
                snapped_y: line.visual_y,
            };
        }

        for (v_idx, glyph) in line.glyphs.iter().enumerate() {
            let g_left = glyph.visual_x;
            let g_right = g_left.saturating_add(i64::from(glyph.width));
            if visual_x >= g_left && visual_x < g_right {
                let mid = g_left.saturating_add(i64::from(glyph.width / 2));
                let (caret_index, side, snapped_x) = match glyph.direction {
                    ResolvedTextDirection::Ltr => {
                        if visual_x < mid {
                            (glyph.logical_index, RichTextHitSide::Leading, g_left)
                        } else {
                            (glyph.logical_index + 1, RichTextHitSide::Trailing, g_right)
                        }
                    }
                    ResolvedTextDirection::Rtl => {
                        if visual_x >= mid {
                            (glyph.logical_index, RichTextHitSide::Leading, g_right)
                        } else {
                            (glyph.logical_index + 1, RichTextHitSide::Trailing, g_left)
                        }
                    }
                };
                return RichTextVisualHit {
                    line_index: line_idx,
                    logical_index: glyph.logical_index,
                    caret_index: caret_index.min(self.parsed.logical_len),
                    hit_visual_glyph_index: Some(v_idx),
                    side,
                    clamped: y_clamped,
                    snapped_x,
                    snapped_y: line.visual_y,
                };
            }
        }

        // 零宽字形或间隙兜底：吸附至最右端字形
        let (caret_index, side) = match last.direction {
            ResolvedTextDirection::Ltr => (last.logical_index + 1, RichTextHitSide::Trailing),
            ResolvedTextDirection::Rtl => (last.logical_index, RichTextHitSide::Leading),
        };
        RichTextVisualHit {
            line_index: line_idx,
            logical_index: last.logical_index,
            caret_index: caret_index.min(self.parsed.logical_len),
            hit_visual_glyph_index: Some(line.glyphs.len() - 1),
            side,
            clamped: true,
            snapped_x: right_bound,
            snapped_y: line.visual_y,
        }
    }

    /// 计算逻辑区间 `[start_logical, end_logical)` 在视觉平面上的选区矩形列表（自动合并同行相邻字形）。
    #[must_use]
    pub fn visual_selection_rects(
        &self,
        start_logical: usize,
        end_logical: usize,
    ) -> Vec<RichTextSelectionRect> {
        let lo = start_logical.min(end_logical).min(self.parsed.logical_len);
        let hi = start_logical.max(end_logical).min(self.parsed.logical_len);
        if lo == hi {
            return Vec::new();
        }

        let mut rects: Vec<RichTextSelectionRect> = Vec::new();
        for line in &self.lines {
            let mut active: Option<RichTextSelectionRect> = None;
            for glyph in &line.glyphs {
                let selected = glyph.logical_index >= lo && glyph.logical_index < hi;
                if selected && glyph.width > 0 {
                    match active {
                        Some(ref mut rect)
                            if rect.x.saturating_add(i64::from(rect.width)) == glyph.visual_x =>
                        {
                            rect.width = rect.width.saturating_add(glyph.width);
                        }
                        Some(prev) => {
                            rects.push(prev);
                            active = Some(RichTextSelectionRect {
                                line_index: line.line_index,
                                x: glyph.visual_x,
                                y: glyph.visual_y,
                                width: glyph.width,
                                height: glyph.height,
                            });
                        }
                        None => {
                            active = Some(RichTextSelectionRect {
                                line_index: line.line_index,
                                x: glyph.visual_x,
                                y: glyph.visual_y,
                                width: glyph.width,
                                height: glyph.height,
                            });
                        }
                    }
                } else if let Some(prev) = active.take() {
                    rects.push(prev);
                }
            }
            if let Some(prev) = active.take() {
                rects.push(prev);
            }
        }
        rects
    }
}

/// 解析受控内联富文本标记字符串，对所有畸形/未闭合/交叉嵌套输入零 Panic 安全降级。
#[must_use]
pub fn parse_rich_text(markup: &str) -> ParsedRichText {
    #[derive(Debug, Clone)]
    struct StyleFrame {
        kind: RichTextTagKind,
        tag_name: String,
        open_byte_offset: usize,
        logical_start: usize,
        prev_style: RichTextStyle,
        highlight_color: Option<RichTextColor>,
    }

    let bytes = markup.as_bytes();
    let mut i = 0usize;
    let mut plain_text = String::with_capacity(markup.len());
    let mut logical_len = 0usize;
    let mut current_style = RichTextStyle::default();
    let mut stack: Vec<StyleFrame> = Vec::new();
    let mut spans: Vec<RichTextSpan> = Vec::new();
    let mut highlights: Vec<RichTextHighlightRange> = Vec::new();
    let mut icons: BTreeMap<usize, RichTextIconPlaceholder> = BTreeMap::new();
    let mut tag_counts: BTreeMap<RichTextTagKind, usize> = BTreeMap::new();
    let mut diagnostics: Vec<RichTextDiagnostic> = Vec::new();

    let push_char = |ch: char,
                     style: RichTextStyle,
                     plain: &mut String,
                     log_len: &mut usize,
                     span_list: &mut Vec<RichTextSpan>| {
        let idx = *log_len;
        plain.push(ch);
        *log_len += 1;
        if let Some(last) = span_list.last_mut()
            && last.style == style
            && last.logical_end == idx
        {
            last.text.push(ch);
            last.logical_end = idx + 1;
        } else {
            let mut text = String::new();
            text.push(ch);
            span_list.push(RichTextSpan {
                logical_start: idx,
                logical_end: idx + 1,
                text,
                style,
            });
        }
    };

    while i < bytes.len() {
        let Some(ch) = markup[i..].chars().next() else {
            break;
        };
        let ch_len = ch.len_utf8();

        if ch == '[' {
            // 转义 `[[` -> `[`
            if i + 1 < bytes.len() && bytes[i + 1] == b'[' {
                push_char(
                    '[',
                    current_style,
                    &mut plain_text,
                    &mut logical_len,
                    &mut spans,
                );
                i += 2;
                continue;
            }

            // 查找闭合 `]`（不允许跨换行）
            let rest = &markup[i + 1..];
            let close_rel = rest.find([']', '\n', '\r']);
            let Some(rel_end) = close_rel.filter(|&pos| rest.as_bytes().get(pos) == Some(&b']'))
            else {
                diagnostics.push(RichTextDiagnostic {
                    kind: RichTextDiagnosticKind::UnterminatedTagBracket,
                    byte_offset: i,
                    tag_name: String::new(),
                    detail: format!("unterminated '[' at byte {i}; degraded to literal text"),
                });
                push_char(
                    '[',
                    current_style,
                    &mut plain_text,
                    &mut logical_len,
                    &mut spans,
                );
                i += 1;
                continue;
            };

            let raw_tag = &markup[i + 1..i + 1 + rel_end];
            let trimmed = raw_tag.trim();
            let token_end = i + 1 + rel_end + 1;

            if trimmed.is_empty() {
                diagnostics.push(RichTextDiagnostic {
                    kind: RichTextDiagnosticKind::UnknownTag,
                    byte_offset: i,
                    tag_name: String::new(),
                    detail: format!("empty tag '[]' at byte {i}; degraded to literal text"),
                });
                for literal_ch in markup[i..token_end].chars() {
                    push_char(
                        literal_ch,
                        current_style,
                        &mut plain_text,
                        &mut logical_len,
                        &mut spans,
                    );
                }
                i = token_end;
                continue;
            }

            if let Some(close_name_raw) = trimmed.strip_prefix('/') {
                let close_name = close_name_raw.trim().to_ascii_lowercase();
                let close_kind = match close_name.as_str() {
                    "b" | "bold" => Some(RichTextTagKind::Bold),
                    "color" => Some(RichTextTagKind::Color),
                    "highlight" | "hl" => Some(RichTextTagKind::Highlight),
                    "icon" => Some(RichTextTagKind::Icon),
                    _ => None,
                };

                let Some(kind) = close_kind else {
                    diagnostics.push(RichTextDiagnostic {
                        kind: RichTextDiagnosticKind::UnknownTag,
                        byte_offset: i,
                        tag_name: close_name.clone(),
                        detail: format!(
                            "unknown closing tag '[/{close_name}]' at byte {i}; degraded to literal text"
                        ),
                    });
                    for literal_ch in markup[i..token_end].chars() {
                        push_char(
                            literal_ch,
                            current_style,
                            &mut plain_text,
                            &mut logical_len,
                            &mut spans,
                        );
                    }
                    i = token_end;
                    continue;
                };

                if kind == RichTextTagKind::Icon {
                    diagnostics.push(RichTextDiagnostic {
                        kind: RichTextDiagnosticKind::UnmatchedClosingTag,
                        byte_offset: i,
                        tag_name: close_name,
                        detail: format!(
                            "self-closing tag 'icon' does not take closing tag at byte {i}"
                        ),
                    });
                    i = token_end;
                    continue;
                }

                if let Some(match_pos) = stack.iter().rposition(|frame| frame.kind == kind) {
                    if match_pos + 1 < stack.len() {
                        let top_name = stack.last().map_or("", |f| f.tag_name.as_str()).to_owned();
                        diagnostics.push(RichTextDiagnostic {
                            kind: RichTextDiagnosticKind::MismatchedClosingTag,
                            byte_offset: i,
                            tag_name: close_name.clone(),
                            detail: format!(
                                "mismatched closing tag '[/{close_name}]' while '[{top_name}]' is open at byte {i}; auto-closing inner tags"
                            ),
                        });
                    }
                    // 确定性出栈直至匹配帧
                    while stack.len() > match_pos {
                        if let Some(frame) = stack.pop() {
                            if let Some(hl_color) = frame.highlight_color
                                && logical_len > frame.logical_start
                            {
                                highlights.push(RichTextHighlightRange {
                                    logical_start: frame.logical_start,
                                    logical_end: logical_len,
                                    color: hl_color,
                                });
                            }
                            current_style = frame.prev_style;
                        }
                    }
                } else {
                    diagnostics.push(RichTextDiagnostic {
                        kind: RichTextDiagnosticKind::UnmatchedClosingTag,
                        byte_offset: i,
                        tag_name: close_name.clone(),
                        detail: format!(
                            "unmatched closing tag '[/{close_name}]' at byte {i}; ignored safely"
                        ),
                    });
                }
                i = token_end;
                continue;
            }

            // 解析开始标签或自闭合图标标签
            let (head, attr_rest) = split_tag_head_and_attr(trimmed);
            let tag_lower = head.to_ascii_lowercase();
            match tag_lower.as_str() {
                "b" | "bold" => {
                    if stack.len() >= MAX_RICH_TEXT_NESTING_DEPTH {
                        diagnostics.push(RichTextDiagnostic {
                            kind: RichTextDiagnosticKind::MaxNestingDepthExceeded,
                            byte_offset: i,
                            tag_name: tag_lower,
                            detail: format!(
                                "nesting depth exceeded {MAX_RICH_TEXT_NESTING_DEPTH} at byte {i}"
                            ),
                        });
                    } else {
                        *tag_counts.entry(RichTextTagKind::Bold).or_insert(0) += 1;
                        stack.push(StyleFrame {
                            kind: RichTextTagKind::Bold,
                            tag_name: tag_lower,
                            open_byte_offset: i,
                            logical_start: logical_len,
                            prev_style: current_style,
                            highlight_color: None,
                        });
                        current_style.bold = true;
                    }
                    i = token_end;
                }
                "color" => {
                    let parsed_color = attr_rest.and_then(RichTextColor::parse);
                    if stack.len() >= MAX_RICH_TEXT_NESTING_DEPTH {
                        diagnostics.push(RichTextDiagnostic {
                            kind: RichTextDiagnosticKind::MaxNestingDepthExceeded,
                            byte_offset: i,
                            tag_name: tag_lower,
                            detail: format!(
                                "nesting depth exceeded {MAX_RICH_TEXT_NESTING_DEPTH} at byte {i}"
                            ),
                        });
                    } else if let Some(color) = parsed_color {
                        *tag_counts.entry(RichTextTagKind::Color).or_insert(0) += 1;
                        stack.push(StyleFrame {
                            kind: RichTextTagKind::Color,
                            tag_name: tag_lower,
                            open_byte_offset: i,
                            logical_start: logical_len,
                            prev_style: current_style,
                            highlight_color: None,
                        });
                        current_style.color = Some(color);
                    } else {
                        diagnostics.push(RichTextDiagnostic {
                            kind: RichTextDiagnosticKind::InvalidAttribute,
                            byte_offset: i,
                            tag_name: tag_lower.clone(),
                            detail: format!(
                                "invalid or missing color attribute in '[{trimmed}]' at byte {i}; keeping inherited color"
                            ),
                        });
                        // 仍压入无色覆盖帧以配对后续 `[/color]`
                        stack.push(StyleFrame {
                            kind: RichTextTagKind::Color,
                            tag_name: tag_lower,
                            open_byte_offset: i,
                            logical_start: logical_len,
                            prev_style: current_style,
                            highlight_color: None,
                        });
                    }
                    i = token_end;
                }
                "highlight" | "hl" => {
                    if stack.len() >= MAX_RICH_TEXT_NESTING_DEPTH {
                        diagnostics.push(RichTextDiagnostic {
                            kind: RichTextDiagnosticKind::MaxNestingDepthExceeded,
                            byte_offset: i,
                            tag_name: tag_lower,
                            detail: format!(
                                "nesting depth exceeded {MAX_RICH_TEXT_NESTING_DEPTH} at byte {i}"
                            ),
                        });
                    } else {
                        let color = match attr_rest {
                            None => DEFAULT_RICH_TEXT_HIGHLIGHT_COLOR,
                            Some(raw_c) => match RichTextColor::parse(raw_c) {
                                Some(c) => c,
                                None => {
                                    diagnostics.push(RichTextDiagnostic {
                                        kind: RichTextDiagnosticKind::InvalidAttribute,
                                        byte_offset: i,
                                        tag_name: tag_lower.clone(),
                                        detail: format!(
                                            "invalid highlight color '{raw_c}' at byte {i}; falling back to default highlight"
                                        ),
                                    });
                                    DEFAULT_RICH_TEXT_HIGHLIGHT_COLOR
                                }
                            },
                        };
                        *tag_counts.entry(RichTextTagKind::Highlight).or_insert(0) += 1;
                        stack.push(StyleFrame {
                            kind: RichTextTagKind::Highlight,
                            tag_name: tag_lower,
                            open_byte_offset: i,
                            logical_start: logical_len,
                            prev_style: current_style,
                            highlight_color: Some(color),
                        });
                        current_style.highlight_color = Some(color);
                    }
                    i = token_end;
                }
                "icon" => {
                    if let Some((icon_id, width_units, attr_err)) = parse_icon_attributes(attr_rest)
                    {
                        if let Some(err_detail) = attr_err {
                            diagnostics.push(RichTextDiagnostic {
                                kind: RichTextDiagnosticKind::InvalidAttribute,
                                byte_offset: i,
                                tag_name: tag_lower.clone(),
                                detail: format!("{err_detail} at byte {i}"),
                            });
                        }
                        *tag_counts.entry(RichTextTagKind::Icon).or_insert(0) += 1;
                        let icon_logical_idx = logical_len;
                        icons.insert(
                            icon_logical_idx,
                            RichTextIconPlaceholder {
                                logical_index: icon_logical_idx,
                                icon_id,
                                width_units,
                                style: current_style,
                            },
                        );
                        push_char(
                            RICH_TEXT_ICON_PLACEHOLDER_CHAR,
                            current_style,
                            &mut plain_text,
                            &mut logical_len,
                            &mut spans,
                        );
                    } else {
                        diagnostics.push(RichTextDiagnostic {
                            kind: RichTextDiagnosticKind::InvalidAttribute,
                            byte_offset: i,
                            tag_name: tag_lower,
                            detail: format!(
                                "missing icon identifier in '[{trimmed}]' at byte {i}; degraded to literal text"
                            ),
                        });
                        for literal_ch in markup[i..token_end].chars() {
                            push_char(
                                literal_ch,
                                current_style,
                                &mut plain_text,
                                &mut logical_len,
                                &mut spans,
                            );
                        }
                    }
                    i = token_end;
                }
                _ => {
                    diagnostics.push(RichTextDiagnostic {
                        kind: RichTextDiagnosticKind::UnknownTag,
                        byte_offset: i,
                        tag_name: tag_lower,
                        detail: format!(
                            "unknown rich text tag '[{trimmed}]' at byte {i}; degraded to literal text"
                        ),
                    });
                    for literal_ch in markup[i..token_end].chars() {
                        push_char(
                            literal_ch,
                            current_style,
                            &mut plain_text,
                            &mut logical_len,
                            &mut spans,
                        );
                    }
                    i = token_end;
                }
            }
            continue;
        }

        // 转义 `]]` -> `]`
        if ch == ']' && i + 1 < bytes.len() && bytes[i + 1] == b']' {
            push_char(
                ']',
                current_style,
                &mut plain_text,
                &mut logical_len,
                &mut spans,
            );
            i += 2;
            continue;
        }

        push_char(
            ch,
            current_style,
            &mut plain_text,
            &mut logical_len,
            &mut spans,
        );
        i += ch_len;
    }

    // 末尾自动闭合所有未闭合标签并记录诊断
    while let Some(frame) = stack.pop() {
        diagnostics.push(RichTextDiagnostic {
            kind: RichTextDiagnosticKind::UnclosedTag,
            byte_offset: frame.open_byte_offset,
            tag_name: frame.tag_name.clone(),
            detail: format!(
                "unclosed tag '[{}]' opened at byte {}; auto-closed at end of text",
                frame.tag_name, frame.open_byte_offset
            ),
        });
        if let Some(hl_color) = frame.highlight_color
            && logical_len > frame.logical_start
        {
            highlights.push(RichTextHighlightRange {
                logical_start: frame.logical_start,
                logical_end: logical_len,
                color: hl_color,
            });
        }
    }

    // 按逻辑区间规范排序高亮区间
    highlights.sort_by_key(|hl| (hl.logical_start, hl.logical_end, hl.color.to_u32()));

    ParsedRichText {
        plain_text,
        logical_len,
        spans,
        highlights,
        icons,
        tag_counts,
        diagnostics,
    }
}

/// 执行完整的无头富文本解析、确定性按宽度断行（含 CJK 禁则）与 LTR/RTL 视觉重排。
#[must_use]
pub fn layout_rich_text(markup: &str, config: &RichTextLayoutConfig) -> RichTextLayout {
    let parsed = parse_rich_text(markup);
    layout_parsed_rich_text(parsed, config)
}

/// 对已解析的 [`ParsedRichText`] 执行确定性断行与 BiDi 视觉重排。
#[must_use]
pub fn layout_parsed_rich_text(
    parsed: ParsedRichText,
    config: &RichTextLayoutConfig,
) -> RichTextLayout {
    let mut sanitized_cfg = config.clone();
    sanitized_cfg.max_width_units = sanitized_cfg.max_width_units.max(1);
    sanitized_cfg.line_height_units = sanitized_cfg.line_height_units.max(1);

    let base_direction = resolve_text_direction(
        &sanitized_cfg.locale_tag,
        &parsed.plain_text,
        sanitized_cfg.direction_hint,
    );

    // 1. 构造逻辑原子流
    let atoms = build_logical_atoms(&parsed, &sanitized_cfg);

    // 2. 按显式换行与容器宽度（含 CJK 禁则）拆分逻辑行
    let logical_lines = wrap_atoms_into_lines(&atoms, &sanitized_cfg);

    // 3. 逐行执行 BiDi 嵌入层级解析、UAX #9 L2 视觉重排与对齐定位
    let mut lines: Vec<RichTextLayoutLine> = Vec::with_capacity(logical_lines.len().max(1));
    let mut logical_to_glyph: BTreeMap<usize, (usize, usize)> = BTreeMap::new();
    let mut max_line_width = 0u32;

    for (line_idx, slice_info) in logical_lines.into_iter().enumerate() {
        let visual_y = i64::try_from(line_idx)
            .unwrap_or(i64::MAX)
            .saturating_mul(i64::from(sanitized_cfg.line_height_units));
        let line_atoms = &atoms[slice_info.atom_start..slice_info.atom_end];
        let levels = resolve_line_bidi_levels(line_atoms, base_direction);

        // 过滤零宽 BiDi 控制符不产生重复渲染宽，但保留逻辑索引；或保留零宽字形以便游标双向命中
        let mut ordered_indices: Vec<usize> = (0..line_atoms.len()).collect();
        reorder_visual_uax9_l2(&mut ordered_indices, &levels);

        let content_width: u32 = line_atoms
            .iter()
            .fold(0u32, |acc, atom| acc.saturating_add(atom.width));
        if content_width > max_line_width {
            max_line_width = content_width;
        }

        let visual_origin_x = compute_line_visual_origin_x(
            content_width,
            sanitized_cfg.max_width_units,
            sanitized_cfg.alignment,
            base_direction,
        );

        let mut glyphs: Vec<RichTextLayoutGlyph> = Vec::with_capacity(ordered_indices.len());
        let mut cursor_x = visual_origin_x;
        for (v_idx, &local_idx) in ordered_indices.iter().enumerate() {
            let atom = &line_atoms[local_idx];
            let level = levels[local_idx];
            let dir = if level % 2 == 1 {
                ResolvedTextDirection::Rtl
            } else {
                ResolvedTextDirection::Ltr
            };
            glyphs.push(RichTextLayoutGlyph {
                logical_index: atom.logical_index,
                line_index: line_idx,
                ch: atom.ch,
                icon_id: atom.icon_id.clone(),
                visual_x: cursor_x,
                visual_y,
                width: atom.width,
                height: sanitized_cfg.line_height_units,
                bidi_level: level,
                direction: dir,
                style: atom.style,
            });
            logical_to_glyph.insert(atom.logical_index, (line_idx, v_idx));
            cursor_x = cursor_x.saturating_add(i64::from(atom.width));
        }

        let runs = coalesce_visual_runs(line_idx, &glyphs);
        lines.push(RichTextLayoutLine {
            line_index: line_idx,
            logical_start: slice_info.logical_start,
            logical_end: slice_info.logical_end,
            visual_x: visual_origin_x,
            visual_y,
            width: content_width,
            height: sanitized_cfg.line_height_units,
            runs,
            glyphs,
        });
    }

    if lines.is_empty() {
        let origin_x = compute_line_visual_origin_x(
            0,
            sanitized_cfg.max_width_units,
            sanitized_cfg.alignment,
            base_direction,
        );
        lines.push(RichTextLayoutLine {
            line_index: 0,
            logical_start: 0,
            logical_end: 0,
            visual_x: origin_x,
            visual_y: 0,
            width: 0,
            height: sanitized_cfg.line_height_units,
            runs: Vec::new(),
            glyphs: Vec::new(),
        });
    }

    let total_height = u32::try_from(lines.len())
        .unwrap_or(u32::MAX)
        .saturating_mul(sanitized_cfg.line_height_units);

    RichTextLayout {
        parsed,
        base_direction,
        config: sanitized_cfg,
        lines,
        max_line_width,
        total_height,
        logical_to_glyph,
    }
}

/// 对同一输入执行两次完全独立的富文本解析与 BiDi 布局，验证逐位确定性。
#[must_use]
pub fn verify_rich_text_layout_determinism(
    markup: &str,
    config: &RichTextLayoutConfig,
) -> RichTextDeterminismCheck {
    let first = layout_rich_text(markup, config);
    let second = layout_rich_text(markup, config);
    let hash_first = first.layout_hash();
    let hash_second = second.layout_hash();
    let is_deterministic = first == second && hash_first == hash_second;
    RichTextDeterminismCheck {
        hash_first,
        hash_second,
        is_deterministic,
        line_count: first.lines.len(),
        diagnostic_count: first.parsed.diagnostics.len(),
    }
}

// ============================================================================
// 内部辅助结构与确定性算法实现
// ============================================================================

#[derive(Debug, Clone)]
struct LogicalAtom {
    logical_index: usize,
    ch: char,
    icon_id: Option<String>,
    width: u32,
    style: RichTextStyle,
}

#[derive(Debug, Clone, Copy)]
struct LogicalLineSlice {
    atom_start: usize,
    atom_end: usize,
    logical_start: usize,
    logical_end: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BidiCharClass {
    StrongLtr,
    StrongRtl,
    EuropeanNumber,
    Neutral,
    IsolateLri,
    IsolateRli,
    IsolateFsi,
    PopIsolate,
}

fn build_logical_atoms(parsed: &ParsedRichText, config: &RichTextLayoutConfig) -> Vec<LogicalAtom> {
    let mut atoms = Vec::with_capacity(parsed.logical_len);
    for span in &parsed.spans {
        for (idx, ch) in (span.logical_start..).zip(span.text.chars()) {
            let (icon_id, width) = if ch == RICH_TEXT_ICON_PLACEHOLDER_CHAR
                && let Some(icon) = parsed.icons.get(&idx)
            {
                (
                    Some(icon.icon_id.clone()),
                    icon.width_units.unwrap_or(config.default_icon_width_units),
                )
            } else {
                (None, measure_char_width(ch, span.style, config))
            };
            atoms.push(LogicalAtom {
                logical_index: idx,
                ch,
                icon_id,
                width,
                style: span.style,
            });
        }
    }
    atoms
}

fn wrap_atoms_into_lines(
    atoms: &[LogicalAtom],
    config: &RichTextLayoutConfig,
) -> Vec<LogicalLineSlice> {
    let mut lines = Vec::new();
    let mut para_start = 0usize;
    let total = atoms.len();

    while para_start < total {
        // 查找硬换行 `\n`（兼容 `\r\n`）
        let mut para_end = para_start;
        while para_end < total && atoms[para_end].ch != '\n' {
            para_end += 1;
        }

        // 剥离行尾 `\r`（若有）
        let content_end = if para_end > para_start && atoms[para_end - 1].ch == '\r' {
            para_end - 1
        } else {
            para_end
        };

        wrap_single_paragraph(atoms, para_start, content_end, config, &mut lines);

        if para_end < total && atoms[para_end].ch == '\n' {
            para_start = para_end + 1;
            // 若以 `\n` 结尾，补一个末尾空行，保证游标可落到新行
            if para_start == total {
                let end_logical = atoms[para_end].logical_index + 1;
                lines.push(LogicalLineSlice {
                    atom_start: total,
                    atom_end: total,
                    logical_start: end_logical,
                    logical_end: end_logical,
                });
            }
        } else {
            break;
        }
    }

    if lines.is_empty() {
        lines.push(LogicalLineSlice {
            atom_start: 0,
            atom_end: 0,
            logical_start: 0,
            logical_end: 0,
        });
    }

    lines
}

fn wrap_single_paragraph(
    atoms: &[LogicalAtom],
    start: usize,
    end: usize,
    config: &RichTextLayoutConfig,
    out: &mut Vec<LogicalLineSlice>,
) {
    if start == end {
        let logical_pos = atoms.get(start).map_or(atoms.len(), |a| a.logical_index);
        out.push(LogicalLineSlice {
            atom_start: start,
            atom_end: end,
            logical_start: logical_pos,
            logical_end: logical_pos,
        });
        return;
    }

    let max_width = config.max_width_units.max(1);
    let units = tokenize_breakable_units(atoms, start, end, config.enable_cjk_kinsoku);

    let mut cur_atom_start = start;
    let mut cur_atom_end = start;
    let mut cur_width = 0u32;

    for (u_start, u_end) in units {
        let unit_width: u32 = atoms[u_start..u_end]
            .iter()
            .fold(0u32, |acc, a| acc.saturating_add(a.width));

        if cur_atom_end > cur_atom_start && cur_width.saturating_add(unit_width) > max_width {
            // 提交当前行
            out.push(LogicalLineSlice {
                atom_start: cur_atom_start,
                atom_end: cur_atom_end,
                logical_start: atoms[cur_atom_start].logical_index,
                logical_end: atoms[cur_atom_end - 1].logical_index + 1,
            });
            cur_atom_start = u_start;
            cur_atom_end = u_start;
            cur_width = 0;
        }

        // 若单个不可拆单元本身超宽，安全降级为字符级强制断行
        if cur_atom_end == cur_atom_start && unit_width > max_width {
            let mut sub_start = u_start;
            let mut sub_end = u_start;
            let mut sub_w = 0u32;
            for pos in u_start..u_end {
                let aw = atoms[pos].width;
                if sub_end > sub_start && sub_w.saturating_add(aw) > max_width {
                    out.push(LogicalLineSlice {
                        atom_start: sub_start,
                        atom_end: sub_end,
                        logical_start: atoms[sub_start].logical_index,
                        logical_end: atoms[sub_end - 1].logical_index + 1,
                    });
                    sub_start = pos;
                    sub_end = pos + 1;
                    sub_w = aw;
                } else {
                    sub_end = pos + 1;
                    sub_w = sub_w.saturating_add(aw);
                }
            }
            cur_atom_start = sub_start;
            cur_atom_end = sub_end;
            cur_width = sub_w;
        } else {
            cur_atom_end = u_end;
            cur_width = cur_width.saturating_add(unit_width);
        }
    }

    if cur_atom_end > cur_atom_start {
        out.push(LogicalLineSlice {
            atom_start: cur_atom_start,
            atom_end: cur_atom_end,
            logical_start: atoms[cur_atom_start].logical_index,
            logical_end: atoms[cur_atom_end - 1].logical_index + 1,
        });
    }
}

/// 将段落拆分为满足拉丁词边界与 CJK 禁则（避头点、避尾点）的最小可断行单元 `(start, end)`。
fn tokenize_breakable_units(
    atoms: &[LogicalAtom],
    start: usize,
    end: usize,
    enable_cjk_kinsoku: bool,
) -> Vec<(usize, usize)> {
    let mut raw_units: Vec<(usize, usize)> = Vec::new();
    let mut i = start;

    while i < end {
        let ch = atoms[i].ch;
        if ch.is_whitespace() {
            let ws_start = i;
            i += 1;
            while i < end && atoms[i].ch.is_whitespace() {
                i += 1;
            }
            raw_units.push((ws_start, i));
        } else if atoms[i].icon_id.is_some() || is_wide_or_cjk_breakable(ch) {
            raw_units.push((i, i + 1));
            i += 1;
        } else {
            // 拉丁 / RTL / 数字连续词块
            let word_start = i;
            i += 1;
            while i < end {
                let next_ch = atoms[i].ch;
                if next_ch.is_whitespace()
                    || atoms[i].icon_id.is_some()
                    || is_wide_or_cjk_breakable(next_ch)
                {
                    break;
                }
                i += 1;
            }
            raw_units.push((word_start, i));
        }
    }

    if !enable_cjk_kinsoku || raw_units.len() <= 1 {
        return raw_units;
    }

    // 第一轮：行尾禁则（避尾点，如 `（`、`「`、`《`）与后继单元绑定
    let mut pass_open: Vec<(usize, usize)> = Vec::with_capacity(raw_units.len());
    let mut idx = 0usize;
    while idx < raw_units.len() {
        let (mut u_s, mut u_e) = raw_units[idx];
        while idx + 1 < raw_units.len()
            && is_cjk_no_line_end(atoms[u_e - 1].ch)
            && !atoms[raw_units[idx + 1].0].ch.is_whitespace()
        {
            idx += 1;
            u_e = raw_units[idx].1;
        }
        pass_open.push((u_s, u_e));
        let _ = &mut u_s;
        idx += 1;
    }

    // 第二轮：行首禁则（避头点，如 `。`、`、`、`，`、`」`、`》`）与前驱单元绑定
    let mut merged: Vec<(usize, usize)> = Vec::with_capacity(pass_open.len());
    for (u_s, u_e) in pass_open {
        let starts_with_no_line_start = is_cjk_no_line_start(atoms[u_s].ch);
        if starts_with_no_line_start
            && let Some(prev) = merged.last_mut()
            && !atoms[prev.1 - 1].ch.is_whitespace()
        {
            prev.1 = u_e;
            continue;
        }
        merged.push((u_s, u_e));
    }

    merged
}

/// 对单行逻辑原子计算确定性 UAX #9 风格 BiDi 嵌入层级。
fn resolve_line_bidi_levels(
    line_atoms: &[LogicalAtom],
    base_direction: ResolvedTextDirection,
) -> Vec<u8> {
    let base_level: u8 = match base_direction {
        ResolvedTextDirection::Ltr => 0,
        ResolvedTextDirection::Rtl => 1,
    };
    let len = line_atoms.len();
    if len == 0 {
        return Vec::new();
    }

    let classes: Vec<BidiCharClass> = line_atoms
        .iter()
        .map(|atom| classify_bidi_char(atom.ch, atom.icon_id.is_some()))
        .collect();

    // 追踪显式隔离栈（LRI/RLI/FSI..PDI），为每个原子确定其局部嵌入基础层级
    let mut local_base_levels = vec![base_level; len];
    let mut isolate_stack: Vec<u8> = vec![base_level];
    for (idx, &cls) in classes.iter().enumerate() {
        match cls {
            BidiCharClass::IsolateLri => {
                let cur = *isolate_stack.last().unwrap_or(&base_level);
                let next_even = if cur % 2 == 0 { cur + 2 } else { cur + 1 }.min(124);
                local_base_levels[idx] = cur;
                isolate_stack.push(next_even);
            }
            BidiCharClass::IsolateRli => {
                let cur = *isolate_stack.last().unwrap_or(&base_level);
                let next_odd = if cur % 2 == 1 { cur + 2 } else { cur + 1 }.min(125);
                local_base_levels[idx] = cur;
                isolate_stack.push(next_odd);
            }
            BidiCharClass::IsolateFsi => {
                let cur = *isolate_stack.last().unwrap_or(&base_level);
                let inner_dir = detect_first_strong_in_isolate(&classes, idx + 1);
                let next_level = match inner_dir {
                    Some(ResolvedTextDirection::Rtl) => {
                        if cur % 2 == 1 { cur + 2 } else { cur + 1 }.min(125)
                    }
                    Some(ResolvedTextDirection::Ltr) | None => {
                        if cur % 2 == 0 { cur + 2 } else { cur + 1 }.min(124)
                    }
                };
                local_base_levels[idx] = cur;
                isolate_stack.push(next_level);
            }
            BidiCharClass::PopIsolate => {
                if isolate_stack.len() > 1 {
                    isolate_stack.pop();
                }
                local_base_levels[idx] = *isolate_stack.last().unwrap_or(&base_level);
            }
            _ => {
                local_base_levels[idx] = *isolate_stack.last().unwrap_or(&base_level);
            }
        }
    }

    // 解析强字符与数字的初始方向，再将中性字符（空格/标点）按相邻强字符规则解析
    let mut resolved_dirs: Vec<Option<ResolvedTextDirection>> = Vec::with_capacity(len);
    for (idx, &cls) in classes.iter().enumerate() {
        let dir = match cls {
            BidiCharClass::StrongLtr => Some(ResolvedTextDirection::Ltr),
            BidiCharClass::StrongRtl => Some(ResolvedTextDirection::Rtl),
            BidiCharClass::EuropeanNumber => Some(ResolvedTextDirection::Ltr),
            BidiCharClass::IsolateLri
            | BidiCharClass::IsolateRli
            | BidiCharClass::IsolateFsi
            | BidiCharClass::PopIsolate => {
                let lvl = local_base_levels[idx];
                Some(if lvl % 2 == 1 {
                    ResolvedTextDirection::Rtl
                } else {
                    ResolvedTextDirection::Ltr
                })
            }
            BidiCharClass::Neutral => None,
        };
        resolved_dirs.push(dir);
    }

    // 填充中性字符方向（N1/N2 简化规则：前后同向取该向，否则取局部基础方向）
    let mut i = 0usize;
    while i < len {
        if resolved_dirs[i].is_some() {
            i += 1;
            continue;
        }
        let run_start = i;
        let run_base = local_base_levels[i];
        while i < len && resolved_dirs[i].is_none() && local_base_levels[i] == run_base {
            i += 1;
        }
        let run_end = i;

        let prev_dir = if run_start > 0 && local_base_levels[run_start - 1] == run_base {
            resolved_dirs[run_start - 1]
        } else {
            None
        };
        let next_dir = if run_end < len && local_base_levels[run_end] == run_base {
            resolved_dirs[run_end]
        } else {
            None
        };

        let neutral_dir = match (prev_dir, next_dir) {
            (Some(a), Some(b)) if a == b => a,
            _ => {
                if run_base % 2 == 1 {
                    ResolvedTextDirection::Rtl
                } else {
                    ResolvedTextDirection::Ltr
                }
            }
        };
        for slot in &mut resolved_dirs[run_start..run_end] {
            *slot = Some(neutral_dir);
        }
    }

    // 映射为最终嵌入层级（偶数 = LTR，奇数 = RTL）
    let mut levels = Vec::with_capacity(len);
    for idx in 0..len {
        let local_base = local_base_levels[idx];
        let dir = resolved_dirs[idx].unwrap_or(base_direction);
        let level = match (local_base % 2 == 1, dir) {
            (false, ResolvedTextDirection::Ltr) => local_base,
            (false, ResolvedTextDirection::Rtl) => local_base.saturating_add(1),
            (true, ResolvedTextDirection::Rtl) => local_base,
            (true, ResolvedTextDirection::Ltr) => local_base.saturating_add(1),
        };
        levels.push(level);
    }

    levels
}

/// 标准 UAX #9 L2 规则：按最高嵌入层级降至最低奇数层级，逐层反转连续高阶序列。
fn reorder_visual_uax9_l2(indices: &mut [usize], levels: &[u8]) {
    if indices.len() <= 1 {
        return;
    }
    let mut max_level = 0u8;
    let mut min_odd_level = u8::MAX;
    for &lvl in levels {
        if lvl > max_level {
            max_level = lvl;
        }
        if lvl % 2 == 1 && lvl < min_odd_level {
            min_odd_level = lvl;
        }
    }
    if min_odd_level == u8::MAX {
        return;
    }

    let mut level = max_level;
    while level >= min_odd_level {
        let mut i = 0usize;
        while i < indices.len() {
            if levels[indices[i]] < level {
                i += 1;
                continue;
            }
            let start = i;
            while i < indices.len() && levels[indices[i]] >= level {
                i += 1;
            }
            indices[start..i].reverse();
        }
        if level == 0 {
            break;
        }
        level -= 1;
    }
}

fn coalesce_visual_runs(line_index: usize, glyphs: &[RichTextLayoutGlyph]) -> Vec<RichTextBidiRun> {
    let mut runs: Vec<RichTextBidiRun> = Vec::new();
    let mut i = 0usize;

    while i < glyphs.len() {
        let first = &glyphs[i];
        let start = i;
        i += 1;
        // 内联图标独立成 Run，避免与相邻文本混淆
        if first.icon_id.is_none() {
            while i < glyphs.len() {
                let g = &glyphs[i];
                if g.icon_id.is_some() || g.bidi_level != first.bidi_level || g.style != first.style
                {
                    break;
                }
                i += 1;
            }
        }

        let slice = &glyphs[start..i];
        let mut width = 0u32;
        let mut min_logical = usize::MAX;
        let mut max_logical = 0usize;
        let mut visual_text = String::with_capacity(slice.len());
        let mut logical_pairs: BTreeSet<(usize, char)> = BTreeSet::new();

        for g in slice {
            width = width.saturating_add(g.width);
            if g.logical_index < min_logical {
                min_logical = g.logical_index;
            }
            if g.logical_index > max_logical {
                max_logical = g.logical_index;
            }
            visual_text.push(g.ch);
            logical_pairs.insert((g.logical_index, g.ch));
        }

        let logical_text: String = logical_pairs.into_iter().map(|(_, ch)| ch).collect();
        runs.push(RichTextBidiRun {
            line_index,
            visual_x: first.visual_x,
            width,
            logical_start: min_logical,
            logical_end: max_logical + 1,
            bidi_level: first.bidi_level,
            direction: first.direction,
            visual_text,
            logical_text,
            icon_id: first.icon_id.clone(),
            style: first.style,
        });
    }

    runs
}

const fn compute_line_visual_origin_x(
    line_width: u32,
    max_width: u32,
    alignment: RichTextAlignment,
    base_direction: ResolvedTextDirection,
) -> i64 {
    let remaining = (max_width as i64).saturating_sub(line_width as i64);
    let slack = if remaining > 0 { remaining } else { 0 };
    match alignment {
        RichTextAlignment::Left => 0,
        RichTextAlignment::Right => slack,
        RichTextAlignment::Center => slack / 2,
        RichTextAlignment::Start => match base_direction {
            ResolvedTextDirection::Ltr => 0,
            ResolvedTextDirection::Rtl => slack,
        },
        RichTextAlignment::End => match base_direction {
            ResolvedTextDirection::Ltr => slack,
            ResolvedTextDirection::Rtl => 0,
        },
    }
}

const fn line_logical_start_x(
    line: &RichTextLayoutLine,
    base_direction: ResolvedTextDirection,
) -> i64 {
    match base_direction {
        ResolvedTextDirection::Ltr => line.visual_x,
        ResolvedTextDirection::Rtl => line.visual_x.saturating_add(line.width as i64),
    }
}

fn detect_first_strong_in_isolate(
    classes: &[BidiCharClass],
    start: usize,
) -> Option<ResolvedTextDirection> {
    let mut depth = 0usize;
    for &cls in &classes[start..] {
        match cls {
            BidiCharClass::IsolateLri | BidiCharClass::IsolateRli | BidiCharClass::IsolateFsi => {
                depth += 1;
            }
            BidiCharClass::PopIsolate => {
                if depth == 0 {
                    break;
                }
                depth -= 1;
            }
            BidiCharClass::StrongLtr if depth == 0 => return Some(ResolvedTextDirection::Ltr),
            BidiCharClass::StrongRtl if depth == 0 => return Some(ResolvedTextDirection::Rtl),
            _ => {}
        }
    }
    None
}

fn classify_bidi_char(ch: char, is_icon: bool) -> BidiCharClass {
    if is_icon {
        return BidiCharClass::Neutral;
    }
    match ch {
        BIDI_LRI => BidiCharClass::IsolateLri,
        BIDI_RLI => BidiCharClass::IsolateRli,
        BIDI_FSI => BidiCharClass::IsolateFsi,
        BIDI_PDI => BidiCharClass::PopIsolate,
        '\u{200E}' => BidiCharClass::StrongLtr,
        '\u{200F}' => BidiCharClass::StrongRtl,
        c if c.is_ascii_digit() => BidiCharClass::EuropeanNumber,
        c if is_strong_rtl_char(c) => BidiCharClass::StrongRtl,
        c if is_strong_ltr_char(c) => BidiCharClass::StrongLtr,
        _ => BidiCharClass::Neutral,
    }
}

fn measure_char_width(ch: char, style: RichTextStyle, config: &RichTextLayoutConfig) -> u32 {
    if is_zero_width_control(ch) {
        return 0;
    }
    let base = if is_wide_char(ch) {
        config.wide_char_units
    } else if is_strong_rtl_char(ch) {
        config.rtl_char_units
    } else {
        config.narrow_char_units
    };
    if style.bold && !ch.is_whitespace() {
        base.saturating_add(config.bold_extra_units)
    } else {
        base
    }
}

const fn is_zero_width_control(ch: char) -> bool {
    matches!(
        ch,
        '\u{061C}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{FEFF}'
    )
}

const fn is_wide_char(ch: char) -> bool {
    let cp = ch as u32;
    matches!(
        cp,
        0x1100..=0x115F
            | 0x2E80..=0x303E
            | 0x3041..=0x33FF
            | 0x3400..=0x4DBF
            | 0x4E00..=0xA4CF
            | 0xAC00..=0xD7A3
            | 0xF900..=0xFAFF
            | 0xFE10..=0xFE19
            | 0xFE30..=0xFE6F
            | 0xFF01..=0xFF60
            | 0xFFE0..=0xFFE6
            | 0x1F300..=0x1FAFF
    )
}

const fn is_wide_or_cjk_breakable(ch: char) -> bool {
    is_wide_char(ch) || is_cjk_no_line_start(ch) || is_cjk_no_line_end(ch)
}

/// CJK 行首禁则字符（避头点）：不应出现在软折行后的新行行首。
const fn is_cjk_no_line_start(ch: char) -> bool {
    matches!(
        ch,
        '，' | '。'
            | '、'
            | '；'
            | '：'
            | '！'
            | '？'
            | '）'
            | '》'
            | '】'
            | '」'
            | '』'
            | '〉'
            | '〕'
            | '〗'
            | '〙'
            | '〛'
            | '’'
            | '”'
            | '％'
            | '‰'
            | '℃'
            | '…'
            | '—'
            | '～'
            | '·'
            | '・'
            | 'ー'
            | '々'
    )
}

/// CJK 行尾禁则字符（避尾点）：不应孤立停留在折行前的行尾。
const fn is_cjk_no_line_end(ch: char) -> bool {
    matches!(
        ch,
        '（' | '《' | '【' | '「' | '『' | '〈' | '〔' | '〖' | '〘' | '〚' | '‘' | '“' | '￥'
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
            | 0xFB1D..=0xFB4F
            | 0xFB50..=0xFDFF
            | 0xFE70..=0xFEFF
    )
}

fn is_strong_ltr_char(ch: char) -> bool {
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

fn split_tag_head_and_attr(trimmed: &str) -> (&str, Option<&str>) {
    if let Some(eq_idx) = trimmed.find('=') {
        let head = trimmed[..eq_idx].trim();
        let rest = trimmed[eq_idx + 1..].trim();
        let attr = if rest.is_empty() { None } else { Some(rest) };
        (head, attr)
    } else if let Some(ws_idx) = trimmed.find(char::is_whitespace) {
        let head = trimmed[..ws_idx].trim();
        let rest = trimmed[ws_idx..].trim();
        let attr = if rest.is_empty() { None } else { Some(rest) };
        (head, attr)
    } else {
        (trimmed, None)
    }
}

fn parse_icon_attributes(attr: Option<&str>) -> Option<(String, Option<u32>, Option<String>)> {
    let raw = attr?.trim();
    if raw.is_empty() {
        return None;
    }
    let mut parts = raw.split_whitespace();
    let icon_id = parts.next()?.trim();
    if icon_id.is_empty()
        || !icon_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ':'))
    {
        return None;
    }

    let mut width_units = None;
    let mut attr_err = None;
    for extra in parts {
        if let Some(w_str) = extra.strip_prefix("width=") {
            match w_str.parse::<u32>() {
                Ok(w) if w > 0 => width_units = Some(w),
                _ => {
                    attr_err = Some(format!(
                        "invalid icon width '{w_str}'; using default icon width"
                    ));
                }
            }
        } else {
            attr_err = Some(format!(
                "unsupported icon attribute '{extra}'; ignored safely"
            ));
        }
    }

    Some((icon_id.to_owned(), width_units, attr_err))
}

fn parse_hex_color(hex: &str) -> Option<RichTextColor> {
    let bytes = hex.as_bytes();
    match bytes.len() {
        3 => {
            let r = hex_nibble(bytes[0])?;
            let g = hex_nibble(bytes[1])?;
            let b = hex_nibble(bytes[2])?;
            Some(RichTextColor::rgb(r * 17, g * 17, b * 17))
        }
        4 => {
            let r = hex_nibble(bytes[0])?;
            let g = hex_nibble(bytes[1])?;
            let b = hex_nibble(bytes[2])?;
            let a = hex_nibble(bytes[3])?;
            Some(RichTextColor::new(r * 17, g * 17, b * 17, a * 17))
        }
        6 => {
            let r = hex_byte(bytes[0], bytes[1])?;
            let g = hex_byte(bytes[2], bytes[3])?;
            let b = hex_byte(bytes[4], bytes[5])?;
            Some(RichTextColor::rgb(r, g, b))
        }
        8 => {
            let r = hex_byte(bytes[0], bytes[1])?;
            let g = hex_byte(bytes[2], bytes[3])?;
            let b = hex_byte(bytes[4], bytes[5])?;
            let a = hex_byte(bytes[6], bytes[7])?;
            Some(RichTextColor::new(r, g, b, a))
        }
        _ => None,
    }
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

const fn hex_byte(hi: u8, lo: u8) -> Option<u8> {
    match (hex_nibble(hi), hex_nibble(lo)) {
        (Some(h), Some(l)) => Some((h << 4) | l),
        _ => None,
    }
}

fn write_style_hash(hasher: &mut Blake3Hasher, style: RichTextStyle) {
    hasher.write_bool(style.bold);
    match style.color {
        Some(c) => {
            hasher.write_bool(true);
            hasher.write_u32(c.to_u32());
        }
        None => hasher.write_bool(false),
    }
    match style.highlight_color {
        Some(c) => {
            hasher.write_bool(true);
            hasher.write_u32(c.to_u32());
        }
        None => hasher.write_bool(false),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_controlled_tags_icons_highlights_and_escapes() {
        let input = "获得 [[10]] [b][color=#ff5500]史诗[/color][/b] [icon=gem width=180] [hl=gold]金币[/hl]！";
        let parsed = parse_rich_text(input);
        assert!(
            parsed.is_clean(),
            "unexpected diagnostics: {:?}",
            parsed.diagnostics
        );
        assert_eq!(parsed.tag_counts.get(&RichTextTagKind::Bold), Some(&1));
        assert_eq!(parsed.tag_counts.get(&RichTextTagKind::Color), Some(&1));
        assert_eq!(parsed.tag_counts.get(&RichTextTagKind::Icon), Some(&1));
        assert_eq!(parsed.tag_counts.get(&RichTextTagKind::Highlight), Some(&1));
        assert_eq!(parsed.icons.len(), 1);
        let icon = parsed.icons.values().next().expect("icon present");
        assert_eq!(icon.icon_id, "gem");
        assert_eq!(icon.width_units, Some(180));
        assert_eq!(parsed.highlights.len(), 1);
        assert_eq!(
            parsed.highlights[0].color,
            RichTextColor::rgb(0xFF, 0xC1, 0x07)
        );
        assert!(parsed.plain_text.contains("[10]"));
    }

    #[test]
    fn malformed_unclosed_and_mismatched_tags_degrade_without_panic() {
        let input = "[b][color=#112233]跨层[/b][/color][unknown]字[/unknown][color=bad]坏色[/color][icon=][b]未闭合[未终结";
        let parsed = parse_rich_text(input);
        assert!(!parsed.is_clean());
        let kinds: BTreeSet<RichTextDiagnosticKind> =
            parsed.diagnostics.iter().map(|d| d.kind).collect();
        assert!(kinds.contains(&RichTextDiagnosticKind::MismatchedClosingTag));
        assert!(kinds.contains(&RichTextDiagnosticKind::UnknownTag));
        assert!(kinds.contains(&RichTextDiagnosticKind::InvalidAttribute));
        assert!(kinds.contains(&RichTextDiagnosticKind::UnclosedTag));
        assert!(kinds.contains(&RichTextDiagnosticKind::UnterminatedTagBracket));
        assert!(parsed.plain_text.contains("跨层"));
        assert!(parsed.plain_text.contains("未闭合"));
    }

    #[test]
    fn cjk_kinsoku_prevents_no_line_start_and_no_line_end_breaks() {
        // 每字 200 units，行宽 600 可放 3 个 CJK 字符；"欢迎你。" 若无禁则会在第 3 字后断行导致 "。" 落行首
        let cfg = RichTextLayoutConfig::default()
            .with_locale_tag("zh-CN")
            .with_max_width_units(600)
            .with_cjk_kinsoku(true);
        let layout = layout_rich_text("欢迎你。", &cfg);
        assert_eq!(layout.lines.len(), 2);
        assert_eq!(layout.lines[0].runs[0].visual_text, "欢迎");
        assert_eq!(layout.lines[1].runs[0].visual_text, "你。");

        // 行尾禁则：左书名号 "《" 不应孤立留在第 1 行行尾
        let layout_open = layout_rich_text("打开《剑》", &cfg);
        assert_eq!(layout_open.lines.len(), 2);
        assert_eq!(layout_open.lines[0].runs[0].visual_text, "打开");
        assert_eq!(layout_open.lines[1].runs[0].visual_text, "《剑》");
    }

    #[test]
    fn mixed_ltr_rtl_bidi_reordering_and_cursor_hit_roundtrip() {
        let cfg = RichTextLayoutConfig::default()
            .with_locale_tag("ar-SA")
            .with_max_width_units(4000)
            .with_direction_hint(TextDirection::Auto);
        let layout = layout_rich_text("مرحبا 42", &cfg);
        assert_eq!(layout.base_direction, ResolvedTextDirection::Rtl);
        assert_eq!(layout.lines.len(), 1);

        // RTL 段落中嵌入式数字 "42" 视觉上保持从左到右位于最左侧，阿拉伯语位于右侧
        let line = &layout.lines[0];
        let visual_concat: String = line.glyphs.iter().map(|g| g.ch).collect();
        assert!(visual_concat.starts_with("42"), "visual={visual_concat}");
        assert!(visual_concat.ends_with('م'), "visual={visual_concat}");

        // 每个逻辑字符中点命中均能无损反查回其逻辑索引
        for g in &line.glyphs {
            let mid_x = g.visual_x + i64::from(g.width / 2);
            let hit = layout.visual_to_logical_hit(mid_x, g.visual_y + 10);
            assert_eq!(hit.logical_index, g.logical_index);
            assert!(!hit.clamped);
        }

        // 所有逻辑游标 0..=logical_len 均有效且零 Panic
        for idx in 0..=layout.parsed.logical_len {
            let cur = layout.logical_to_visual_cursor(idx);
            assert_eq!(cur.logical_index, idx);
        }
    }

    #[test]
    fn determinism_double_run_matches_blake3_hash() {
        let cfg = RichTextLayoutConfig::default()
            .with_locale_tag("zh-CN")
            .with_max_width_units(1200);
        let markup = "任务：[b]击败 [color=#ff0000]Boss[/color][/b] [icon=skull] مرحبا 99！";
        let check = verify_rich_text_layout_determinism(markup, &cfg);
        assert!(check.is_deterministic);
        assert_eq!(check.hash_first, check.hash_second);
        assert_eq!(check.diagnostic_count, 0);
        assert!(check.line_count >= 1);
    }
}
