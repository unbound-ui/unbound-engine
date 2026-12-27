//! 确定性多语言文本膨胀与 RTL 镜像布局重排审计模块。
//!
//! 面向 HUD、对话、任务、提示框等 UI 控件槽位，提供纯整数、跨平台确定性的重排与镜像审计：
//! - 按槽位字宽预算（milli-em 整数单位）与最大行数预算，评估多语言译文及伪本地化（pseudo-loc）膨胀后的截断溢出风险与超限千分比；
//! - 联动 [`crate::i18n_plural_bidi`] 校验 RTL 语言下的锚点水平镜像对称性、[`FloatingPlacement`] 翻转一致性、BiDi 隔离控制符完整性与越界/兄弟重叠；
//! - 产出与输入顺序无关的规范化审计报告、域隔离 BLAKE3 快照指纹，以及支持复用缓冲区的确定性 LF JSON 导出。

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use unbound_engine_core::Blake3Hasher;

use crate::anchor_layout::FloatingPlacement;
use crate::i18n_plural_bidi::{
    BIDI_FSI, BIDI_LRI, BIDI_PDI, BIDI_RLI, HorizontalSpan, ResolvedTextDirection, TextDirection,
    mirror_span_horizontal, resolve_text_direction,
};
use crate::i18n_qa::{PseudoLocaleConfig, pseudolocalize_text_into};

/// [`ReflowAuditReport`] 导出 JSON 的模式版本号。
pub const I18N_REFLOW_AUDIT_SCHEMA_VERSION: u32 = 1;

/// [`ReflowAuditReport`] BLAKE3 快照指纹的域隔离前缀。
pub const I18N_REFLOW_AUDIT_DIGEST_DOMAIN: &str = "unbound-engine-ui.i18n-reflow-audit.v1";

/// 默认参考容器宽度（像素），对齐 1920x1080 逻辑参考分辨率。
pub const DEFAULT_REFLOW_CONTAINER_WIDTH: i64 = 1920;

/// 默认窄字符（拉丁字母、数字、常见标点）宽度（milli-em，100 = 1.00 em）。
pub const DEFAULT_NARROW_CHAR_UNITS: u32 = 100;

/// 默认宽字符（中日韩表意文字、全角符号、表意绘文字）宽度（milli-em，200 = 2.00 em）。
pub const DEFAULT_WIDE_CHAR_UNITS: u32 = 200;

/// 默认 RTL 脚本字符（阿拉伯文、希伯来文等连写字形）宽度（milli-em，110 = 1.10 em）。
pub const DEFAULT_RTL_CHAR_UNITS: u32 = 110;

/// 默认预算接近告警阈值（千分比，900 = 90.0%；设为 0 可关闭接近告警）。
pub const DEFAULT_REFLOW_WARN_UTILIZATION_PERMILLE: u32 = 900;

/// 默认自动伪本地化审计的目标语言标签。
pub const DEFAULT_PSEUDO_LOCALE_TAG: &str = "en-XA";

/// 待审计 UI 文本槽位的控件类别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum UiSlotKind {
    /// HUD 状态栏、弹药/血量标签、技能提示等。
    #[default]
    Hud,
    /// 对话字幕与选项按钮。
    Dialogue,
    /// 任务标题、目标与追踪条目。
    Quest,
    /// 悬停提示框（Tooltip）。
    Tooltip,
    /// 通用按钮与操作标签。
    Button,
    /// 弹窗标题与正文。
    Modal,
    /// 轻量吐司通知。
    Toast,
}

impl UiSlotKind {
    /// 返回用于 JSON 导出的小写蛇形标识符。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Hud => "hud",
            Self::Dialogue => "dialogue",
            Self::Quest => "quest",
            Self::Tooltip => "tooltip",
            Self::Button => "button",
            Self::Modal => "modal",
            Self::Toast => "toast",
        }
    }

    /// 返回用于 BLAKE3 摘要与规范排序的稳定判别值。
    #[must_use]
    pub const fn discriminant(self) -> u32 {
        match self {
            Self::Hud => 1,
            Self::Dialogue => 2,
            Self::Quest => 3,
            Self::Tooltip => 4,
            Self::Button => 5,
            Self::Modal => 6,
            Self::Toast => 7,
        }
    }
}

/// 审计诊断的严重级别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ReflowAuditSeverity {
    /// 阻断级问题：明确溢出、RTL 镜像回归、越界、重叠或 BiDi 控制符失衡。
    Error,
    /// 告警级问题：接近预算上限或 RTL 混排缺少 BiDi 隔离标记。
    Warning,
}

impl ReflowAuditSeverity {
    /// 返回小写级别字符串。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warning => "warning",
        }
    }

    /// 返回用于哈希的稳定整数判别值。
    #[must_use]
    pub const fn discriminant(self) -> u32 {
        match self {
            Self::Error => 1,
            Self::Warning => 2,
        }
    }
}

/// 重排与 RTL 镜像审计问题分类。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ReflowAuditIssueKind {
    /// 单行或多行中存在超过槽位单行字宽预算的截断/溢出风险。
    TextWidthOverflow,
    /// 折行后实际行数超出槽位允许的最大行数。
    TextLineOverflow,
    /// 伪本地化（pseudo-loc）膨胀后超出槽位字宽或行数预算。
    PseudoLocOverflow,
    /// 译文未溢出但已达到或超过接近预算告警阈值。
    NearBudgetCapacity,
    /// RTL 文本中混排强 LTR 或数字片段但未包裹 BiDi 隔离控制符。
    MissingBidiIsolate,
    /// 文本中 BiDi 隔离控制符（`LRI`/`RLI`/`FSI` 与 `PDI`）未成对闭合或顺序错误。
    UnbalancedBidiIsolate,
    /// 实测 RTL 水平锚点区间与标准镜像结果偏差超出容差。
    RtlMirrorAsymmetry,
    /// 实测 RTL 浮动锚点停靠方向未按水平镜像规则翻转（`Left <-> Right`，`Top`/`Bottom` 保持不变）。
    RtlPlacementFlipMismatch,
    /// RTL 布局下的锚点区间越出容器 `[0, container_width]` 边界。
    RtlAnchorOutOfBounds,
    /// RTL 布局下同一容器内的兄弟槽位发生矩形重叠。
    RtlAnchorOverlap,
}

impl ReflowAuditIssueKind {
    /// 按规范顺序排列的全部问题分类列表。
    pub const ALL: [Self; 10] = [
        Self::TextWidthOverflow,
        Self::TextLineOverflow,
        Self::PseudoLocOverflow,
        Self::NearBudgetCapacity,
        Self::MissingBidiIsolate,
        Self::UnbalancedBidiIsolate,
        Self::RtlMirrorAsymmetry,
        Self::RtlPlacementFlipMismatch,
        Self::RtlAnchorOutOfBounds,
        Self::RtlAnchorOverlap,
    ];

    /// 返回稳定的机器可读诊断码。
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::TextWidthOverflow => "E_UI_REFLOW_WIDTH_OVERFLOW",
            Self::TextLineOverflow => "E_UI_REFLOW_LINE_OVERFLOW",
            Self::PseudoLocOverflow => "E_UI_REFLOW_PSEUDO_LOC_OVERFLOW",
            Self::NearBudgetCapacity => "W_UI_REFLOW_NEAR_BUDGET",
            Self::MissingBidiIsolate => "W_UI_REFLOW_MISSING_BIDI_ISOLATE",
            Self::UnbalancedBidiIsolate => "E_UI_REFLOW_UNBALANCED_BIDI_ISOLATE",
            Self::RtlMirrorAsymmetry => "E_UI_REFLOW_RTL_MIRROR_ASYMMETRY",
            Self::RtlPlacementFlipMismatch => "E_UI_REFLOW_RTL_PLACEMENT_MISMATCH",
            Self::RtlAnchorOutOfBounds => "E_UI_REFLOW_RTL_OUT_OF_BOUNDS",
            Self::RtlAnchorOverlap => "E_UI_REFLOW_RTL_ANCHOR_OVERLAP",
        }
    }

    /// 返回用于 JSON 导出的小写蛇形名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TextWidthOverflow => "text_width_overflow",
            Self::TextLineOverflow => "text_line_overflow",
            Self::PseudoLocOverflow => "pseudo_loc_overflow",
            Self::NearBudgetCapacity => "near_budget_capacity",
            Self::MissingBidiIsolate => "missing_bidi_isolate",
            Self::UnbalancedBidiIsolate => "unbalanced_bidi_isolate",
            Self::RtlMirrorAsymmetry => "rtl_mirror_asymmetry",
            Self::RtlPlacementFlipMismatch => "rtl_placement_flip_mismatch",
            Self::RtlAnchorOutOfBounds => "rtl_anchor_out_of_bounds",
            Self::RtlAnchorOverlap => "rtl_anchor_overlap",
        }
    }

    /// 返回该分类默认的严重级别。
    #[must_use]
    pub const fn severity(self) -> ReflowAuditSeverity {
        match self {
            Self::NearBudgetCapacity | Self::MissingBidiIsolate => ReflowAuditSeverity::Warning,
            Self::TextWidthOverflow
            | Self::TextLineOverflow
            | Self::PseudoLocOverflow
            | Self::UnbalancedBidiIsolate
            | Self::RtlMirrorAsymmetry
            | Self::RtlPlacementFlipMismatch
            | Self::RtlAnchorOutOfBounds
            | Self::RtlAnchorOverlap => ReflowAuditSeverity::Error,
        }
    }

    /// 返回用于哈希的稳定整数判别值。
    #[must_use]
    pub const fn discriminant(self) -> u32 {
        match self {
            Self::TextWidthOverflow => 1,
            Self::TextLineOverflow => 2,
            Self::PseudoLocOverflow => 3,
            Self::NearBudgetCapacity => 4,
            Self::MissingBidiIsolate => 5,
            Self::UnbalancedBidiIsolate => 6,
            Self::RtlMirrorAsymmetry => 7,
            Self::RtlPlacementFlipMismatch => 8,
            Self::RtlAnchorOutOfBounds => 9,
            Self::RtlAnchorOverlap => 10,
        }
    }
}

/// 单个 UI 控件槽位的文本预算与锚点镜像约束。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UiTextSlotBudget {
    /// 槽位全局唯一标识符（如 `"hud.ammo.label"`）。
    pub slot_id: String,
    /// 控件槽位类别。
    pub kind: UiSlotKind,
    /// 绑定的本地化键名。
    pub key: String,
    /// 单行最大允许字宽（milli-em 整数单位，100 = 1 个窄字符）。
    pub max_line_width_units: u32,
    /// 最大允许行数（至少为 1）。
    pub max_lines: u16,
    /// 是否强制单行不折行（`true` 时不允许软折行，超宽直接判截断溢出）。
    pub single_line: bool,
    /// 可选的 LTR 水平锚点区间，用于 RTL 镜像对称性、越界与兄弟重叠校验。
    pub ltr_span: Option<HorizontalSpan>,
    /// 可选的垂直区间 `(y, height)`，用于判定兄弟槽位是否处于同一垂直带。
    pub vertical_span: Option<(i64, i64)>,
    /// 可选的浮动停靠方向，用于校验 RTL 下 `Left <-> Right` 翻转一致性。
    pub preferred_placement: Option<FloatingPlacement>,
    /// 在 RTL 语境下是否应水平镜像（默认 `true`）。
    pub mirror_in_rtl: bool,
    /// 在 RTL 语境下遇到混排 LTR/数字内容时是否要求具备 BiDi 隔离标记（默认 `true`）。
    pub require_bidi_isolates: bool,
}

impl UiTextSlotBudget {
    /// 构造新的 [`UiTextSlotBudget`]。
    #[must_use]
    pub fn new(
        slot_id: impl Into<String>,
        kind: UiSlotKind,
        key: impl Into<String>,
        max_line_width_units: u32,
        max_lines: u16,
    ) -> Self {
        let clamped_lines = max_lines.max(1);
        Self {
            slot_id: slot_id.into(),
            kind,
            key: key.into(),
            max_line_width_units: max_line_width_units.max(1),
            max_lines: clamped_lines,
            single_line: clamped_lines == 1,
            ltr_span: None,
            vertical_span: None,
            preferred_placement: None,
            mirror_in_rtl: true,
            require_bidi_isolates: true,
        }
    }

    /// 显式设置是否强制单行截断。
    #[must_use]
    pub const fn with_single_line(mut self, single_line: bool) -> Self {
        self.single_line = single_line;
        self
    }

    /// 绑定该槽位在 LTR 布局下的水平锚点区间。
    #[must_use]
    pub const fn with_ltr_span(mut self, span: HorizontalSpan) -> Self {
        self.ltr_span = Some(span);
        self
    }

    /// 绑定该槽位的垂直带 `(y, height)`（负高度自动钳制为 `0`）。
    #[must_use]
    pub const fn with_vertical_span(mut self, y: i64, height: i64) -> Self {
        let clamped_h = if height < 0 { 0 } else { height };
        self.vertical_span = Some((y, clamped_h));
        self
    }

    /// 绑定该槽位的首选浮动停靠方向。
    #[must_use]
    pub const fn with_preferred_placement(mut self, placement: FloatingPlacement) -> Self {
        self.preferred_placement = Some(placement);
        self
    }

    /// 配置在 RTL 语境下是否应参与水平镜像校验。
    #[must_use]
    pub const fn with_mirror_in_rtl(mut self, mirror_in_rtl: bool) -> Self {
        self.mirror_in_rtl = mirror_in_rtl;
        self
    }

    /// 配置在 RTL 语境下混排文本是否要求 BiDi 隔离标记。
    #[must_use]
    pub const fn with_require_bidi_isolates(mut self, require_bidi_isolates: bool) -> Self {
        self.require_bidi_isolates = require_bidi_isolates;
        self
    }
}

/// 待审计的单条多语言或伪本地化译文输入。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReflowAuditTextEntry {
    /// BCP-47 语言标签（审计时自动规范化）。
    pub locale_tag: String,
    /// 本地化键名。
    pub key: String,
    /// 实际待展示的译文或伪本地化文本。
    pub text: String,
    /// 排版方向提示（默认 [`TextDirection::Auto`]）。
    pub direction_hint: TextDirection,
    /// 是否显式标记为伪本地化膨胀文本。
    pub is_pseudo_locale: bool,
}

impl ReflowAuditTextEntry {
    /// 构造常规多语言译文条目。
    #[must_use]
    pub fn new(
        locale_tag: impl Into<String>,
        key: impl Into<String>,
        text: impl Into<String>,
    ) -> Self {
        Self {
            locale_tag: locale_tag.into(),
            key: key.into(),
            text: text.into(),
            direction_hint: TextDirection::Auto,
            is_pseudo_locale: false,
        }
    }

    /// 显式指定排版方向提示。
    #[must_use]
    pub const fn with_direction_hint(mut self, hint: TextDirection) -> Self {
        self.direction_hint = hint;
        self
    }

    /// 标记该条目为伪本地化膨胀文本。
    #[must_use]
    pub const fn with_pseudo_locale(mut self, is_pseudo_locale: bool) -> Self {
        self.is_pseudo_locale = is_pseudo_locale;
        self
    }
}

/// 实测的 RTL 布局锚点快照，用于回归检测镜像漂移、翻转缺失、越界与重叠。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RtlAnchorObservation {
    /// 关联的 RTL 语言标签（审计时自动规范化）。
    pub locale_tag: String,
    /// 关联的 UI 槽位标识符。
    pub slot_id: String,
    /// 布局系统在 RTL 模式下实际产出的水平区间。
    pub observed_span: HorizontalSpan,
    /// 可选：布局系统在 RTL 模式下实际产出的浮动停靠方向。
    pub observed_placement: Option<FloatingPlacement>,
}

impl RtlAnchorObservation {
    /// 构造新的 [`RtlAnchorObservation`]。
    #[must_use]
    pub fn new(
        locale_tag: impl Into<String>,
        slot_id: impl Into<String>,
        observed_span: HorizontalSpan,
    ) -> Self {
        Self {
            locale_tag: locale_tag.into(),
            slot_id: slot_id.into(),
            observed_span,
            observed_placement: None,
        }
    }

    /// 附带实测的浮动停靠方向。
    #[must_use]
    pub const fn with_observed_placement(mut self, placement: FloatingPlacement) -> Self {
        self.observed_placement = Some(placement);
        self
    }
}

/// 多语言重排与 RTL 镜像审计引擎配置。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReflowAuditConfig {
    /// 容器水平宽度（像素），用于计算 RTL 镜像坐标与越界边界。
    pub container_width: i64,
    /// 窄字符宽度（milli-em）。
    pub narrow_char_units: u32,
    /// 宽字符宽度（milli-em）。
    pub wide_char_units: u32,
    /// RTL 连写脚本字符宽度（milli-em）。
    pub rtl_char_units: u32,
    /// 接近预算容量告警阈值（千分比；0 表示禁用接近告警）。
    pub warn_utilization_permille: u32,
    /// RTL 镜像坐标与宽度允许的最大像素漂移容差（默认 `0` 严校验）。
    pub max_mirror_drift_px: i64,
    /// 是否自动对基准语言译文执行伪本地化膨胀并纳入审计（默认 `false`）。
    pub auto_evaluate_pseudo_loc: bool,
    /// 自动伪本地化使用的配置。
    pub pseudo_locale_config: PseudoLocaleConfig,
    /// 自动伪本地化使用的语言标签（默认 `"en-XA"`）。
    pub pseudo_locale_tag: String,
    /// 自动伪本地化的源基准语言标签（`None` 时默认 `"en-US"`）。
    pub base_locale_tag: Option<String>,
}

impl Default for ReflowAuditConfig {
    fn default() -> Self {
        Self {
            container_width: DEFAULT_REFLOW_CONTAINER_WIDTH,
            narrow_char_units: DEFAULT_NARROW_CHAR_UNITS,
            wide_char_units: DEFAULT_WIDE_CHAR_UNITS,
            rtl_char_units: DEFAULT_RTL_CHAR_UNITS,
            warn_utilization_permille: DEFAULT_REFLOW_WARN_UTILIZATION_PERMILLE,
            max_mirror_drift_px: 0,
            auto_evaluate_pseudo_loc: false,
            pseudo_locale_config: PseudoLocaleConfig::default(),
            pseudo_locale_tag: DEFAULT_PSEUDO_LOCALE_TAG.to_owned(),
            base_locale_tag: None,
        }
    }
}

impl ReflowAuditConfig {
    /// 设置容器水平宽度（负值钳制为 `0`）。
    #[must_use]
    pub const fn with_container_width(mut self, container_width: i64) -> Self {
        self.container_width = if container_width < 0 {
            0
        } else {
            container_width
        };
        self
    }

    /// 设置接近预算容量告警阈值（千分比，0 表示关闭）。
    #[must_use]
    pub const fn with_warn_utilization_permille(mut self, permille: u32) -> Self {
        self.warn_utilization_permille = permille;
        self
    }

    /// 设置 RTL 镜像允许的最大像素漂移容差（负值钳制为 `0`）。
    #[must_use]
    pub const fn with_max_mirror_drift_px(mut self, max_drift: i64) -> Self {
        self.max_mirror_drift_px = if max_drift < 0 { 0 } else { max_drift };
        self
    }

    /// 启用或关闭对基准语言的自动伪本地化膨胀审计。
    #[must_use]
    pub const fn with_auto_pseudo_loc(mut self, enabled: bool) -> Self {
        self.auto_evaluate_pseudo_loc = enabled;
        self
    }

    /// 自定义自动伪本地化膨胀参数。
    #[must_use]
    pub fn with_pseudo_locale_config(mut self, config: PseudoLocaleConfig) -> Self {
        self.pseudo_locale_config = config;
        self
    }

    /// 自定义自动伪本地化基准语言标签（如 `"en-US"`）。
    #[must_use]
    pub fn with_base_locale_tag(mut self, base_locale_tag: impl Into<String>) -> Self {
        self.base_locale_tag = Some(base_locale_tag.into());
        self
    }
}

/// 纯整数确定的单条文本重排度量结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TextReflowMetrics {
    /// 可见字符数（排除零宽 BiDi 隔离与控制符）。
    pub visible_chars: usize,
    /// 文本总逻辑字宽（milli-em）。
    pub total_width_units: u64,
    /// 折行后观测到的最宽单行字宽（milli-em）。
    pub max_line_width_units: u32,
    /// 折行后的总行数。
    pub wrapped_lines: u16,
    /// 单行字宽占用千分比（`1000` = 恰好占满单行预算）。
    pub width_utilization_permille: u32,
    /// 行数占用千分比（`1000` = 恰好占满最大行数预算）。
    pub line_utilization_permille: u32,
    /// 超限千分比（`0` 表示未溢出；`> 0` 表示超出预算的千分比幅度）。
    pub overflow_permille: u32,
}

/// 单个 `(locale, slot)` 的重排与镜像求值明细。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReflowSlotEvaluation {
    /// 规范化语言标签。
    pub locale_tag: String,
    /// 槽位标识符。
    pub slot_id: String,
    /// 槽位类别。
    pub slot_kind: UiSlotKind,
    /// 本地化键名。
    pub key: String,
    /// 解析后的最终排版方向。
    pub direction: ResolvedTextDirection,
    /// 是否为伪本地化膨胀评估。
    pub is_pseudo_locale: bool,
    /// 纯整数重排度量。
    pub metrics: TextReflowMetrics,
    /// 若该槽位在 RTL 语境下配置了 `ltr_span`，给出标准镜像预期区间。
    pub expected_rtl_span: Option<HorizontalSpan>,
    /// 若调用方提供了实测 RTL 区间，记录该实测区间。
    pub observed_rtl_span: Option<HorizontalSpan>,
}

/// 单条结构化重排与 RTL 镜像审计问题记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReflowAuditIssue {
    /// 问题分类枚举。
    pub kind: ReflowAuditIssueKind,
    /// 严重级别。
    pub severity: ReflowAuditSeverity,
    /// 规范化语言标签。
    pub locale_tag: String,
    /// 槽位标识符。
    pub slot_id: String,
    /// 槽位类别。
    pub slot_kind: UiSlotKind,
    /// 本地化键名。
    pub key: String,
    /// 超限千分比（无数值超限时为 `0`）。
    pub overflow_permille: u32,
    /// 确定性可读诊断描述。
    pub detail: String,
}

impl ReflowAuditIssue {
    /// 返回稳定的机器可读诊断码。
    #[must_use]
    pub const fn code(&self) -> &'static str {
        self.kind.code()
    }
}

/// 确定性多语言文本膨胀与 RTL 镜像布局重排审计报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReflowAuditReport {
    /// 报告 JSON 模式版本号。
    pub schema_version: u32,
    /// 本次审计使用的容器水平宽度（像素）。
    pub container_width: i64,
    /// 参与审计的有序规范语言标签集合。
    pub locales: BTreeSet<String>,
    /// 按规范语言标签排序的解析排版方向映射。
    pub direction_by_locale: BTreeMap<String, ResolvedTextDirection>,
    /// 参与审计的规范化槽位总数。
    pub audited_slot_count: usize,
    /// 文本重排求值总次数。
    pub audited_evaluation_count: usize,
    /// 解析为 RTL 方向的语言数量。
    pub rtl_locale_count: usize,
    /// 全局观测到的最大超限千分比（未溢出时为 `0`）。
    pub max_overflow_permille: u32,
    /// 按问题分类统计的频次映射。
    pub issue_counts: BTreeMap<ReflowAuditIssueKind, usize>,
    /// 按规范顺序排列的槽位求值明细列表。
    pub evaluations: Vec<ReflowSlotEvaluation>,
    /// 按规范顺序排列的问题明细列表。
    pub issues: Vec<ReflowAuditIssue>,
    /// 域隔离 BLAKE3 快照指纹。
    pub digest_blake3: [u8; 32],
}

impl ReflowAuditReport {
    /// 零错误且零告警时返回 `true`。
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.issues.is_empty()
    }

    /// 存在至少一条 `Error` 级阻断问题时返回 `true`。
    #[must_use]
    pub fn has_errors(&self) -> bool {
        self.error_count() > 0
    }

    /// 返回 `Error` 级问题数量。
    #[must_use]
    pub fn error_count(&self) -> usize {
        self.issues
            .iter()
            .filter(|issue| issue.severity == ReflowAuditSeverity::Error)
            .count()
    }

    /// 返回 `Warning` 级问题数量。
    #[must_use]
    pub fn warning_count(&self) -> usize {
        self.issues
            .iter()
            .filter(|issue| issue.severity == ReflowAuditSeverity::Warning)
            .count()
    }

    /// 筛选指定分类的全部问题引用。
    #[must_use]
    pub fn issues_for_kind(&self, kind: ReflowAuditIssueKind) -> Vec<&ReflowAuditIssue> {
        self.issues
            .iter()
            .filter(|issue| issue.kind == kind)
            .collect()
    }

    /// 返回 [`Self::digest_blake3`] 的 64 位小写十六进制字符串。
    #[must_use]
    pub fn digest_hex(&self) -> String {
        unbound_engine_core::hash_to_hex(&self.digest_blake3)
    }

    /// 导出确定性 LF 换行 JSON 字符串。
    #[must_use]
    pub fn to_json(&self) -> String {
        format_reflow_audit_json(self)
    }

    /// 复用缓冲区 `out` 导出确定性 LF 换行 JSON。
    pub fn to_json_into(&self, out: &mut String) {
        format_reflow_audit_json_into(self, out);
    }

    fn compute_digest(&mut self) {
        let mut hasher = Blake3Hasher::new();
        hasher.write_str(I18N_REFLOW_AUDIT_DIGEST_DOMAIN);
        hasher.write_u32(self.schema_version);
        hasher.write_i64(self.container_width);

        hasher.write_u64(self.locales.len() as u64);
        for locale in &self.locales {
            hasher.write_str(locale);
        }

        hasher.write_u64(self.direction_by_locale.len() as u64);
        for (locale, dir) in &self.direction_by_locale {
            hasher.write_str(locale);
            hasher.write_u32(dir.discriminant());
        }

        hasher.write_u64(self.audited_slot_count as u64);
        hasher.write_u64(self.audited_evaluation_count as u64);
        hasher.write_u64(self.rtl_locale_count as u64);
        hasher.write_u32(self.max_overflow_permille);

        hasher.write_u64(self.issue_counts.len() as u64);
        for (kind, count) in &self.issue_counts {
            hasher.write_u32(kind.discriminant());
            hasher.write_u64(*count as u64);
        }

        hasher.write_u64(self.evaluations.len() as u64);
        for eval in &self.evaluations {
            hasher.write_str(&eval.locale_tag);
            hasher.write_str(&eval.slot_id);
            hasher.write_u32(eval.slot_kind.discriminant());
            hasher.write_str(&eval.key);
            hasher.write_u32(eval.direction.discriminant());
            hasher.write_u32(u32::from(eval.is_pseudo_locale));
            hasher.write_u64(eval.metrics.visible_chars as u64);
            hasher.write_u64(eval.metrics.total_width_units);
            hasher.write_u32(eval.metrics.max_line_width_units);
            hasher.write_u32(u32::from(eval.metrics.wrapped_lines));
            hasher.write_u32(eval.metrics.width_utilization_permille);
            hasher.write_u32(eval.metrics.line_utilization_permille);
            hasher.write_u32(eval.metrics.overflow_permille);
            write_opt_span_hash(&mut hasher, eval.expected_rtl_span);
            write_opt_span_hash(&mut hasher, eval.observed_rtl_span);
        }

        hasher.write_u64(self.issues.len() as u64);
        for issue in &self.issues {
            hasher.write_u32(issue.kind.discriminant());
            hasher.write_u32(issue.severity.discriminant());
            hasher.write_str(&issue.locale_tag);
            hasher.write_str(&issue.slot_id);
            hasher.write_u32(issue.slot_kind.discriminant());
            hasher.write_str(&issue.key);
            hasher.write_u32(issue.overflow_permille);
            hasher.write_str(&issue.detail);
        }

        self.digest_blake3 = hasher.finalize();
    }
}

/// 按排版方向对 [`FloatingPlacement`] 执行确定性水平镜像（`Left <-> Right`，`Top`/`Bottom` 保持不变）。
#[must_use]
pub const fn mirror_floating_placement(
    placement: FloatingPlacement,
    direction: ResolvedTextDirection,
) -> FloatingPlacement {
    match direction {
        ResolvedTextDirection::Ltr => placement,
        ResolvedTextDirection::Rtl => match placement {
            FloatingPlacement::Left => FloatingPlacement::Right,
            FloatingPlacement::Right => FloatingPlacement::Left,
            FloatingPlacement::Top => FloatingPlacement::Top,
            FloatingPlacement::Bottom => FloatingPlacement::Bottom,
        },
    }
}

/// 对单条文本执行纯整数、与平台字体无关的确定性字宽与折行预算度量。
#[must_use]
pub fn measure_text_reflow(
    text: &str,
    max_line_width_units: u32,
    max_lines: u16,
    single_line: bool,
    config: &ReflowAuditConfig,
) -> TextReflowMetrics {
    let budget_width = max_line_width_units.max(1);
    let budget_lines = max_lines.max(1);

    let mut visible_chars = 0usize;
    let mut total_width_units = 0u64;
    let mut max_observed_line_width = 0u32;
    let mut wrapped_lines: u32 = 0;

    for raw_line in text.split('\n') {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if single_line {
            let mut line_width: u64 = 0;
            for ch in line.chars() {
                if is_zero_width_bidi_or_format(ch) {
                    continue;
                }
                let w = u64::from(char_width_units(ch, config));
                visible_chars += 1;
                total_width_units = total_width_units.saturating_add(w);
                line_width = line_width.saturating_add(w);
            }
            wrapped_lines = wrapped_lines.saturating_add(1);
            let clamped = line_width.min(u64::from(u32::MAX)) as u32;
            if clamped > max_observed_line_width {
                max_observed_line_width = clamped;
            }
        } else {
            let (line_vis, line_total_w, line_max_w, line_count) =
                wrap_paragraph_deterministic(line, budget_width, config);
            visible_chars += line_vis;
            total_width_units = total_width_units.saturating_add(line_total_w);
            wrapped_lines = wrapped_lines.saturating_add(line_count);
            if line_max_w > max_observed_line_width {
                max_observed_line_width = line_max_w;
            }
        }
    }

    if wrapped_lines == 0 {
        wrapped_lines = 1;
    }

    let wrapped_lines_u16 = wrapped_lines.min(u32::from(u16::MAX)) as u16;
    let width_utilization_permille =
        ceil_permille(u64::from(max_observed_line_width), u64::from(budget_width));
    let line_utilization_permille =
        ceil_permille(u64::from(wrapped_lines_u16), u64::from(budget_lines));
    let overflow_permille = width_utilization_permille
        .max(line_utilization_permille)
        .saturating_sub(1000);

    TextReflowMetrics {
        visible_chars,
        total_width_units,
        max_line_width_units: max_observed_line_width,
        wrapped_lines: wrapped_lines_u16,
        width_utilization_permille,
        line_utilization_permille,
        overflow_permille,
    }
}

/// 对 UI 控件槽位集合、多语言/伪本地化译文以及 RTL 实测锚点执行确定性重排与镜像审计。
#[must_use]
pub fn audit_ui_i18n_reflow(
    slots: &[UiTextSlotBudget],
    entries: &[ReflowAuditTextEntry],
    rtl_observations: &[RtlAnchorObservation],
    config: &ReflowAuditConfig,
) -> ReflowAuditReport {
    let mut canonical_slots: BTreeMap<&str, &UiTextSlotBudget> = BTreeMap::new();
    for slot in slots {
        canonical_slots.insert(slot.slot_id.as_str(), slot);
    }

    let mut slots_by_key: BTreeMap<&str, Vec<&UiTextSlotBudget>> = BTreeMap::new();
    for slot in canonical_slots.values() {
        slots_by_key
            .entry(slot.key.as_str())
            .or_default()
            .push(*slot);
    }

    let mut obs_by_locale_slot: BTreeMap<(String, String), &RtlAnchorObservation> = BTreeMap::new();
    for obs in rtl_observations {
        let canon_locale = canonicalize_locale_tag(&obs.locale_tag);
        obs_by_locale_slot.insert((canon_locale, obs.slot_id.clone()), obs);
    }

    let mut normalized_entries: Vec<ReflowAuditTextEntry> = entries
        .iter()
        .map(|entry| ReflowAuditTextEntry {
            locale_tag: canonicalize_locale_tag(&entry.locale_tag),
            key: entry.key.clone(),
            text: entry.text.clone(),
            direction_hint: entry.direction_hint,
            is_pseudo_locale: entry.is_pseudo_locale,
        })
        .collect();

    if config.auto_evaluate_pseudo_loc {
        let base_tag =
            canonicalize_locale_tag(config.base_locale_tag.as_deref().unwrap_or("en-US"));
        let pseudo_tag = canonicalize_locale_tag(&config.pseudo_locale_tag);
        let mut scratch = String::new();
        let mut generated = Vec::new();
        for entry in &normalized_entries {
            if !entry.is_pseudo_locale && entry.locale_tag == base_tag {
                pseudolocalize_text_into(&entry.text, &config.pseudo_locale_config, &mut scratch);
                generated.push(ReflowAuditTextEntry {
                    locale_tag: pseudo_tag.clone(),
                    key: entry.key.clone(),
                    text: scratch.clone(),
                    direction_hint: entry.direction_hint,
                    is_pseudo_locale: true,
                });
            }
        }
        normalized_entries.extend(generated);
    }

    normalized_entries.sort_by(|a, b| {
        (
            a.locale_tag.as_str(),
            a.key.as_str(),
            a.is_pseudo_locale,
            a.text.as_str(),
        )
            .cmp(&(
                b.locale_tag.as_str(),
                b.key.as_str(),
                b.is_pseudo_locale,
                b.text.as_str(),
            ))
    });

    let mut locales = BTreeSet::new();
    let mut direction_by_locale: BTreeMap<String, ResolvedTextDirection> = BTreeMap::new();
    let mut evaluations: Vec<ReflowSlotEvaluation> = Vec::new();
    let mut issues: Vec<ReflowAuditIssue> = Vec::new();
    let mut max_overflow_permille = 0u32;

    for (locale, _) in obs_by_locale_slot.keys() {
        locales.insert(locale.clone());
        let dir = resolve_text_direction(locale, "", TextDirection::Auto);
        direction_by_locale
            .entry(locale.clone())
            .and_modify(|existing| {
                if dir.is_rtl() {
                    *existing = ResolvedTextDirection::Rtl;
                }
            })
            .or_insert(dir);
    }

    for entry in &normalized_entries {
        locales.insert(entry.locale_tag.clone());
        let resolved_dir =
            resolve_text_direction(&entry.locale_tag, &entry.text, entry.direction_hint);
        direction_by_locale
            .entry(entry.locale_tag.clone())
            .and_modify(|existing| {
                if resolved_dir.is_rtl() {
                    *existing = ResolvedTextDirection::Rtl;
                }
            })
            .or_insert(resolved_dir);

        let Some(matched_slots) = slots_by_key.get(entry.key.as_str()) else {
            continue;
        };

        for slot in matched_slots {
            let metrics = measure_text_reflow(
                &entry.text,
                slot.max_line_width_units,
                slot.max_lines,
                slot.single_line,
                config,
            );
            if metrics.overflow_permille > max_overflow_permille {
                max_overflow_permille = metrics.overflow_permille;
            }

            let expected_rtl_span = if resolved_dir.is_rtl() && slot.mirror_in_rtl {
                slot.ltr_span.map(|span| {
                    mirror_span_horizontal(config.container_width, span, ResolvedTextDirection::Rtl)
                })
            } else {
                None
            };

            let observed_rtl_span = if resolved_dir.is_rtl() {
                obs_by_locale_slot
                    .get(&(entry.locale_tag.clone(), slot.slot_id.clone()))
                    .map(|obs| obs.observed_span)
            } else {
                None
            };

            evaluations.push(ReflowSlotEvaluation {
                locale_tag: entry.locale_tag.clone(),
                slot_id: slot.slot_id.clone(),
                slot_kind: slot.kind,
                key: slot.key.clone(),
                direction: resolved_dir,
                is_pseudo_locale: entry.is_pseudo_locale,
                metrics,
                expected_rtl_span,
                observed_rtl_span,
            });

            let width_overflow = metrics.max_line_width_units > slot.max_line_width_units;
            let line_overflow = metrics.wrapped_lines > slot.max_lines;

            if width_overflow || line_overflow {
                if entry.is_pseudo_locale {
                    issues.push(ReflowAuditIssue {
                        kind: ReflowAuditIssueKind::PseudoLocOverflow,
                        severity: ReflowAuditIssueKind::PseudoLocOverflow.severity(),
                        locale_tag: entry.locale_tag.clone(),
                        slot_id: slot.slot_id.clone(),
                        slot_kind: slot.kind,
                        key: slot.key.clone(),
                        overflow_permille: metrics.overflow_permille,
                        detail: format!(
                            "pseudo-loc text overflows slot '{}' (width {}/{}, lines {}/{}, overflow={} permille)",
                            slot.slot_id,
                            metrics.max_line_width_units,
                            slot.max_line_width_units,
                            metrics.wrapped_lines,
                            slot.max_lines,
                            metrics.overflow_permille,
                        ),
                    });
                } else {
                    if width_overflow {
                        let w_over = metrics.width_utilization_permille.saturating_sub(1000);
                        issues.push(ReflowAuditIssue {
                            kind: ReflowAuditIssueKind::TextWidthOverflow,
                            severity: ReflowAuditIssueKind::TextWidthOverflow.severity(),
                            locale_tag: entry.locale_tag.clone(),
                            slot_id: slot.slot_id.clone(),
                            slot_kind: slot.kind,
                            key: slot.key.clone(),
                            overflow_permille: w_over,
                            detail: format!(
                                "line width {} exceeds slot '{}' budget {} (+{} permille)",
                                metrics.max_line_width_units,
                                slot.slot_id,
                                slot.max_line_width_units,
                                w_over,
                            ),
                        });
                    }
                    if line_overflow {
                        let l_over = metrics.line_utilization_permille.saturating_sub(1000);
                        issues.push(ReflowAuditIssue {
                            kind: ReflowAuditIssueKind::TextLineOverflow,
                            severity: ReflowAuditIssueKind::TextLineOverflow.severity(),
                            locale_tag: entry.locale_tag.clone(),
                            slot_id: slot.slot_id.clone(),
                            slot_kind: slot.kind,
                            key: slot.key.clone(),
                            overflow_permille: l_over,
                            detail: format!(
                                "wrapped lines {} exceed slot '{}' budget {} (+{} permille)",
                                metrics.wrapped_lines, slot.slot_id, slot.max_lines, l_over,
                            ),
                        });
                    }
                }
            } else if config.warn_utilization_permille > 0 {
                let peak_util = if slot.single_line || slot.max_lines == 1 {
                    metrics.width_utilization_permille
                } else {
                    let total_budget = u64::from(slot.max_line_width_units)
                        .saturating_mul(u64::from(slot.max_lines));
                    ceil_permille(metrics.total_width_units, total_budget)
                };
                if peak_util >= config.warn_utilization_permille {
                    issues.push(ReflowAuditIssue {
                        kind: ReflowAuditIssueKind::NearBudgetCapacity,
                        severity: ReflowAuditIssueKind::NearBudgetCapacity.severity(),
                        locale_tag: entry.locale_tag.clone(),
                        slot_id: slot.slot_id.clone(),
                        slot_kind: slot.kind,
                        key: slot.key.clone(),
                        overflow_permille: 0,
                        detail: format!(
                            "slot '{}' utilization {} permille reached warning threshold {} permille",
                            slot.slot_id, peak_util, config.warn_utilization_permille,
                        ),
                    });
                }
            }

            let bidi_status = inspect_bidi_isolates(&entry.text);
            if !bidi_status.balanced {
                issues.push(ReflowAuditIssue {
                    kind: ReflowAuditIssueKind::UnbalancedBidiIsolate,
                    severity: ReflowAuditIssueKind::UnbalancedBidiIsolate.severity(),
                    locale_tag: entry.locale_tag.clone(),
                    slot_id: slot.slot_id.clone(),
                    slot_kind: slot.kind,
                    key: slot.key.clone(),
                    overflow_permille: 0,
                    detail: format!(
                        "unbalanced BiDi isolate controls in slot '{}' (openers={}, pdi={})",
                        slot.slot_id, bidi_status.openers, bidi_status.closers,
                    ),
                });
            } else if resolved_dir.is_rtl()
                && slot.require_bidi_isolates
                && has_unisolated_ltr_or_digit_in_rtl(&entry.text)
            {
                issues.push(ReflowAuditIssue {
                    kind: ReflowAuditIssueKind::MissingBidiIsolate,
                    severity: ReflowAuditIssueKind::MissingBidiIsolate.severity(),
                    locale_tag: entry.locale_tag.clone(),
                    slot_id: slot.slot_id.clone(),
                    slot_kind: slot.kind,
                    key: slot.key.clone(),
                    overflow_permille: 0,
                    detail: format!(
                        "RTL text in slot '{}' contains unisolated LTR/digit segments without LRI/RLI/FSI..PDI",
                        slot.slot_id,
                    ),
                });
            }
        }
    }

    for (locale, dir) in &direction_by_locale {
        if !dir.is_rtl() {
            continue;
        }
        let mut effective_rtl_boxes: Vec<(&UiTextSlotBudget, HorizontalSpan)> = Vec::new();
        for slot in canonical_slots.values() {
            let Some(ltr_span) = slot.ltr_span else {
                continue;
            };
            if !slot.mirror_in_rtl {
                continue;
            }
            let expected = mirror_span_horizontal(
                config.container_width,
                ltr_span,
                ResolvedTextDirection::Rtl,
            );
            let obs = obs_by_locale_slot.get(&(locale.clone(), slot.slot_id.clone()));

            let effective = if let Some(obs) = obs {
                let dx = obs.observed_span.x.abs_diff(expected.x);
                let dw = obs.observed_span.width.abs_diff(expected.width);
                let tolerance = config.max_mirror_drift_px.unsigned_abs();
                if dx > tolerance || dw > tolerance {
                    issues.push(ReflowAuditIssue {
                        kind: ReflowAuditIssueKind::RtlMirrorAsymmetry,
                        severity: ReflowAuditIssueKind::RtlMirrorAsymmetry.severity(),
                        locale_tag: locale.clone(),
                        slot_id: slot.slot_id.clone(),
                        slot_kind: slot.kind,
                        key: slot.key.clone(),
                        overflow_permille: 0,
                        detail: format!(
                            "RTL span ({}, {}) for slot '{}' deviates from expected mirror ({}, {}) beyond tolerance {}px",
                            obs.observed_span.x,
                            obs.observed_span.width,
                            slot.slot_id,
                            expected.x,
                            expected.width,
                            tolerance,
                        ),
                    });
                }

                if let (Some(pref), Some(obs_place)) =
                    (slot.preferred_placement, obs.observed_placement)
                {
                    let expected_place =
                        mirror_floating_placement(pref, ResolvedTextDirection::Rtl);
                    if obs_place != expected_place {
                        issues.push(ReflowAuditIssue {
                            kind: ReflowAuditIssueKind::RtlPlacementFlipMismatch,
                            severity: ReflowAuditIssueKind::RtlPlacementFlipMismatch.severity(),
                            locale_tag: locale.clone(),
                            slot_id: slot.slot_id.clone(),
                            slot_kind: slot.kind,
                            key: slot.key.clone(),
                            overflow_permille: 0,
                            detail: format!(
                                "RTL placement {:?} for slot '{}' does not match expected mirrored placement {:?}",
                                obs_place, slot.slot_id, expected_place,
                            ),
                        });
                    }
                }
                obs.observed_span
            } else {
                expected
            };

            if effective.x < 0 || effective.end() > config.container_width {
                issues.push(ReflowAuditIssue {
                    kind: ReflowAuditIssueKind::RtlAnchorOutOfBounds,
                    severity: ReflowAuditIssueKind::RtlAnchorOutOfBounds.severity(),
                    locale_tag: locale.clone(),
                    slot_id: slot.slot_id.clone(),
                    slot_kind: slot.kind,
                    key: slot.key.clone(),
                    overflow_permille: 0,
                    detail: format!(
                        "RTL span [{}..{}] for slot '{}' exceeds container [0..{}]",
                        effective.x,
                        effective.end(),
                        slot.slot_id,
                        config.container_width,
                    ),
                });
            }

            effective_rtl_boxes.push((*slot, effective));
        }

        for i in 0..effective_rtl_boxes.len() {
            for j in (i + 1)..effective_rtl_boxes.len() {
                let (slot_a, span_a) = effective_rtl_boxes[i];
                let (slot_b, span_b) = effective_rtl_boxes[j];
                if spans_overlap_2d(span_a, slot_a.vertical_span, span_b, slot_b.vertical_span) {
                    issues.push(ReflowAuditIssue {
                        kind: ReflowAuditIssueKind::RtlAnchorOverlap,
                        severity: ReflowAuditIssueKind::RtlAnchorOverlap.severity(),
                        locale_tag: locale.clone(),
                        slot_id: slot_a.slot_id.clone(),
                        slot_kind: slot_a.kind,
                        key: slot_a.key.clone(),
                        overflow_permille: 0,
                        detail: format!(
                            "RTL span [{}..{}] for slot '{}' overlaps sibling '{}' [{}..{}]",
                            span_a.x,
                            span_a.end(),
                            slot_a.slot_id,
                            slot_b.slot_id,
                            span_b.x,
                            span_b.end(),
                        ),
                    });
                }
            }
        }
    }

    evaluations.sort_by(|a, b| {
        (
            a.locale_tag.as_str(),
            a.slot_id.as_str(),
            a.is_pseudo_locale,
            a.key.as_str(),
        )
            .cmp(&(
                b.locale_tag.as_str(),
                b.slot_id.as_str(),
                b.is_pseudo_locale,
                b.key.as_str(),
            ))
    });

    issues.sort_by(|a, b| {
        (
            a.locale_tag.as_str(),
            a.slot_id.as_str(),
            a.key.as_str(),
            a.kind,
            a.overflow_permille,
            a.detail.as_str(),
        )
            .cmp(&(
                b.locale_tag.as_str(),
                b.slot_id.as_str(),
                b.key.as_str(),
                b.kind,
                b.overflow_permille,
                b.detail.as_str(),
            ))
    });

    let mut issue_counts = BTreeMap::new();
    for issue in &issues {
        *issue_counts.entry(issue.kind).or_insert(0) += 1;
    }

    let rtl_locale_count = direction_by_locale
        .values()
        .filter(|dir| dir.is_rtl())
        .count();

    let mut report = ReflowAuditReport {
        schema_version: I18N_REFLOW_AUDIT_SCHEMA_VERSION,
        container_width: config.container_width,
        locales,
        direction_by_locale,
        audited_slot_count: canonical_slots.len(),
        audited_evaluation_count: evaluations.len(),
        rtl_locale_count,
        max_overflow_permille,
        issue_counts,
        evaluations,
        issues,
        digest_blake3: [0u8; 32],
    };
    report.compute_digest();
    report
}

/// 执行 [`audit_ui_i18n_reflow`] 并导出确定性 LF 换行 JSON 字符串。
#[must_use]
pub fn export_reflow_audit_json(
    slots: &[UiTextSlotBudget],
    entries: &[ReflowAuditTextEntry],
    rtl_observations: &[RtlAnchorObservation],
    config: &ReflowAuditConfig,
) -> String {
    let mut out = String::new();
    export_reflow_audit_json_into(slots, entries, rtl_observations, config, &mut out);
    out
}

/// 执行 [`audit_ui_i18n_reflow`] 并复用缓冲区 `out` 写入确定性 LF 换行 JSON。
pub fn export_reflow_audit_json_into(
    slots: &[UiTextSlotBudget],
    entries: &[ReflowAuditTextEntry],
    rtl_observations: &[RtlAnchorObservation],
    config: &ReflowAuditConfig,
    out: &mut String,
) {
    let report = audit_ui_i18n_reflow(slots, entries, rtl_observations, config);
    format_reflow_audit_json_into(&report, out);
}

/// 将已有 [`ReflowAuditReport`] 格式化为确定性 LF 换行 JSON 字符串。
#[must_use]
pub fn format_reflow_audit_json(report: &ReflowAuditReport) -> String {
    let mut out = String::new();
    format_reflow_audit_json_into(report, &mut out);
    out
}

/// 将已有 [`ReflowAuditReport`] 写入复用缓冲区 `out`（清空后输出确定性 LF JSON）。
pub fn format_reflow_audit_json_into(report: &ReflowAuditReport, out: &mut String) {
    out.clear();
    out.push_str("{\n");

    out.push_str("  \"schema_version\": ");
    push_usize_into(out, report.schema_version as usize);
    out.push_str(",\n");

    out.push_str("  \"container_width\": ");
    push_i64_into(out, report.container_width);
    out.push_str(",\n");

    out.push_str("  \"digest_blake3\": ");
    push_json_hex_32(out, &report.digest_blake3);
    out.push_str(",\n");

    out.push_str("  \"summary\": {\n");
    out.push_str("    \"is_clean\": ");
    out.push_str(if report.is_clean() { "true" } else { "false" });
    out.push_str(",\n");
    out.push_str("    \"audited_slot_count\": ");
    push_usize_into(out, report.audited_slot_count);
    out.push_str(",\n");
    out.push_str("    \"audited_evaluation_count\": ");
    push_usize_into(out, report.audited_evaluation_count);
    out.push_str(",\n");
    out.push_str("    \"rtl_locale_count\": ");
    push_usize_into(out, report.rtl_locale_count);
    out.push_str(",\n");
    out.push_str("    \"total_issues\": ");
    push_usize_into(out, report.issues.len());
    out.push_str(",\n");
    out.push_str("    \"error_count\": ");
    push_usize_into(out, report.error_count());
    out.push_str(",\n");
    out.push_str("    \"warning_count\": ");
    push_usize_into(out, report.warning_count());
    out.push_str(",\n");
    out.push_str("    \"max_overflow_permille\": ");
    push_u32_into(out, report.max_overflow_permille);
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

    out.push_str("  \"issue_counts\": {\n");
    for (idx, kind) in ReflowAuditIssueKind::ALL.iter().enumerate() {
        let count = report.issue_counts.get(kind).copied().unwrap_or(0);
        out.push_str("    ");
        push_json_str(out, kind.as_str());
        out.push_str(": ");
        push_usize_into(out, count);
        if idx + 1 < ReflowAuditIssueKind::ALL.len() {
            out.push(',');
        }
        out.push('\n');
    }
    out.push_str("  },\n");

    out.push_str("  \"evaluations\": [");
    if !report.evaluations.is_empty() {
        out.push('\n');
        for (idx, eval) in report.evaluations.iter().enumerate() {
            out.push_str("    {\n      \"locale\": ");
            push_json_str(out, &eval.locale_tag);
            out.push_str(",\n      \"slot_id\": ");
            push_json_str(out, &eval.slot_id);
            out.push_str(",\n      \"slot_kind\": ");
            push_json_str(out, eval.slot_kind.as_str());
            out.push_str(",\n      \"key\": ");
            push_json_str(out, &eval.key);
            out.push_str(",\n      \"direction\": ");
            push_json_str(out, eval.direction.as_str());
            out.push_str(",\n      \"is_pseudo_locale\": ");
            out.push_str(if eval.is_pseudo_locale {
                "true"
            } else {
                "false"
            });
            out.push_str(",\n      \"visible_chars\": ");
            push_usize_into(out, eval.metrics.visible_chars);
            out.push_str(",\n      \"max_line_width_units\": ");
            push_u32_into(out, eval.metrics.max_line_width_units);
            out.push_str(",\n      \"wrapped_lines\": ");
            push_u32_into(out, u32::from(eval.metrics.wrapped_lines));
            out.push_str(",\n      \"width_utilization_permille\": ");
            push_u32_into(out, eval.metrics.width_utilization_permille);
            out.push_str(",\n      \"line_utilization_permille\": ");
            push_u32_into(out, eval.metrics.line_utilization_permille);
            out.push_str(",\n      \"overflow_permille\": ");
            push_u32_into(out, eval.metrics.overflow_permille);
            out.push_str(",\n      \"expected_rtl_span\": ");
            push_json_opt_span(out, eval.expected_rtl_span);
            out.push_str(",\n      \"observed_rtl_span\": ");
            push_json_opt_span(out, eval.observed_rtl_span);
            out.push_str("\n    }");
            if idx + 1 < report.evaluations.len() {
                out.push(',');
            }
            out.push('\n');
        }
        out.push_str("  ");
    }
    out.push_str("],\n");

    out.push_str("  \"issues\": [");
    if !report.issues.is_empty() {
        out.push('\n');
        for (idx, issue) in report.issues.iter().enumerate() {
            out.push_str("    {\n      \"code\": ");
            push_json_str(out, issue.code());
            out.push_str(",\n      \"kind\": ");
            push_json_str(out, issue.kind.as_str());
            out.push_str(",\n      \"severity\": ");
            push_json_str(out, issue.severity.as_str());
            out.push_str(",\n      \"locale\": ");
            push_json_str(out, &issue.locale_tag);
            out.push_str(",\n      \"slot_id\": ");
            push_json_str(out, &issue.slot_id);
            out.push_str(",\n      \"slot_kind\": ");
            push_json_str(out, issue.slot_kind.as_str());
            out.push_str(",\n      \"key\": ");
            push_json_str(out, &issue.key);
            out.push_str(",\n      \"overflow_permille\": ");
            push_u32_into(out, issue.overflow_permille);
            out.push_str(",\n      \"detail\": ");
            push_json_str(out, &issue.detail);
            out.push_str("\n    }");
            if idx + 1 < report.issues.len() {
                out.push(',');
            }
            out.push('\n');
        }
        out.push_str("  ");
    }
    out.push_str("]\n}\n");
}

struct BidiIsolateBalance {
    openers: usize,
    closers: usize,
    balanced: bool,
}

fn inspect_bidi_isolates(text: &str) -> BidiIsolateBalance {
    let mut depth: usize = 0;
    let mut openers: usize = 0;
    let mut closers: usize = 0;
    let mut underflow = false;

    for ch in text.chars() {
        if matches!(ch, BIDI_LRI | BIDI_RLI | BIDI_FSI) {
            openers += 1;
            depth += 1;
        } else if ch == BIDI_PDI {
            closers += 1;
            if depth == 0 {
                underflow = true;
            } else {
                depth -= 1;
            }
        }
    }

    BidiIsolateBalance {
        openers,
        closers,
        balanced: !underflow && depth == 0,
    }
}

fn has_unisolated_ltr_or_digit_in_rtl(text: &str) -> bool {
    let mut isolate_depth: usize = 0;
    let mut saw_rtl = false;
    let mut saw_unisolated_ltr_or_digit = false;

    for ch in text.chars() {
        if matches!(ch, BIDI_LRI | BIDI_RLI | BIDI_FSI) {
            isolate_depth += 1;
            continue;
        }
        if ch == BIDI_PDI {
            isolate_depth = isolate_depth.saturating_sub(1);
            continue;
        }
        if is_rtl_script_char(ch) {
            saw_rtl = true;
            continue;
        }
        if isolate_depth == 0 && (ch.is_ascii_alphanumeric() || is_latin_letter(ch)) {
            saw_unisolated_ltr_or_digit = true;
        }
    }

    saw_rtl && saw_unisolated_ltr_or_digit
}

fn wrap_paragraph_deterministic(
    line: &str,
    budget_width: u32,
    config: &ReflowAuditConfig,
) -> (usize, u64, u32, u32) {
    let mut visible_chars = 0usize;
    let mut total_width = 0u64;
    let mut max_line_w = 0u32;
    let mut lines = 1u32;
    let mut cur_line_w = 0u32;

    let mut token_w = 0u32;
    let mut has_token = false;

    let flush_token = |token_w: &mut u32,
                       has_token: &mut bool,
                       cur_line_w: &mut u32,
                       lines: &mut u32,
                       max_line_w: &mut u32| {
        if !*has_token {
            return;
        }
        let tw = *token_w;
        if *cur_line_w > 0 && cur_line_w.saturating_add(tw) > budget_width {
            *lines = lines.saturating_add(1);
            *cur_line_w = tw;
        } else {
            *cur_line_w = cur_line_w.saturating_add(tw);
        }
        if *cur_line_w > *max_line_w {
            *max_line_w = *cur_line_w;
        }
        *token_w = 0;
        *has_token = false;
    };

    for ch in line.chars() {
        if is_zero_width_bidi_or_format(ch) {
            continue;
        }
        let w = char_width_units(ch, config);
        visible_chars += 1;
        total_width = total_width.saturating_add(u64::from(w));

        if ch.is_whitespace() {
            flush_token(
                &mut token_w,
                &mut has_token,
                &mut cur_line_w,
                &mut lines,
                &mut max_line_w,
            );
            if cur_line_w > 0 {
                if cur_line_w.saturating_add(w) <= budget_width {
                    cur_line_w = cur_line_w.saturating_add(w);
                    if cur_line_w > max_line_w {
                        max_line_w = cur_line_w;
                    }
                } else {
                    lines = lines.saturating_add(1);
                    cur_line_w = 0;
                }
            }
        } else if is_wide_char(ch) {
            flush_token(
                &mut token_w,
                &mut has_token,
                &mut cur_line_w,
                &mut lines,
                &mut max_line_w,
            );
            if cur_line_w > 0 && cur_line_w.saturating_add(w) > budget_width {
                lines = lines.saturating_add(1);
                cur_line_w = w;
            } else {
                cur_line_w = cur_line_w.saturating_add(w);
            }
            if cur_line_w > max_line_w {
                max_line_w = cur_line_w;
            }
        } else {
            has_token = true;
            token_w = token_w.saturating_add(w);
        }
    }

    flush_token(
        &mut token_w,
        &mut has_token,
        &mut cur_line_w,
        &mut lines,
        &mut max_line_w,
    );

    (visible_chars, total_width, max_line_w, lines)
}

fn spans_overlap_2d(
    span_a: HorizontalSpan,
    vert_a: Option<(i64, i64)>,
    span_b: HorizontalSpan,
    vert_b: Option<(i64, i64)>,
) -> bool {
    if span_a.width <= 0 || span_b.width <= 0 {
        return false;
    }
    let h_overlap = span_a.x < span_b.end() && span_b.x < span_a.end();
    if !h_overlap {
        return false;
    }
    match (vert_a, vert_b) {
        (Some((ay, ah)), Some((by, bh))) => {
            if ah <= 0 || bh <= 0 {
                return false;
            }
            let a_end = ay.saturating_add(ah);
            let b_end = by.saturating_add(bh);
            ay < b_end && by < a_end
        }
        _ => true,
    }
}

const fn ceil_permille(numerator: u64, denominator: u64) -> u32 {
    if denominator == 0 || numerator == 0 {
        return 0;
    }
    let scaled = (numerator as u128).saturating_mul(1000);
    let denom = denominator as u128;
    let value = scaled.saturating_add(denom - 1) / denom;
    if value > u32::MAX as u128 {
        u32::MAX
    } else {
        value as u32
    }
}

const fn char_width_units(ch: char, config: &ReflowAuditConfig) -> u32 {
    if is_wide_char(ch) {
        config.wide_char_units
    } else if is_rtl_script_char(ch) {
        config.rtl_char_units
    } else {
        config.narrow_char_units
    }
}

const fn is_zero_width_bidi_or_format(ch: char) -> bool {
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

const fn is_rtl_script_char(ch: char) -> bool {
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

const fn is_latin_letter(ch: char) -> bool {
    let cp = ch as u32;
    matches!(cp, 0x0041..=0x005A | 0x0061..=0x007A | 0x00C0..=0x024F)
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

fn write_opt_span_hash(hasher: &mut Blake3Hasher, span: Option<HorizontalSpan>) {
    match span {
        Some(span) => {
            hasher.write_u32(1);
            hasher.write_i64(span.x);
            hasher.write_i64(span.width);
        }
        None => {
            hasher.write_u32(0);
        }
    }
}

fn push_json_opt_span(out: &mut String, span: Option<HorizontalSpan>) {
    match span {
        Some(span) => {
            out.push_str("{\"x\": ");
            push_i64_into(out, span.x);
            out.push_str(", \"width\": ");
            push_i64_into(out, span.width);
            out.push('}');
        }
        None => out.push_str("null"),
    }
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

fn push_usize_into(out: &mut String, value: usize) {
    let _ = write!(out, "{value}");
}

fn push_u32_into(out: &mut String, value: u32) {
    let _ = write!(out, "{value}");
}

fn push_i64_into(out: &mut String, value: i64) {
    let _ = write!(out, "{value}");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn measure_text_reflow_handles_narrow_wide_rtl_and_zero_width_controls() {
        let cfg = ReflowAuditConfig::default();

        let ascii = measure_text_reflow("Play", 800, 1, true, &cfg);
        assert_eq!(ascii.visible_chars, 4);
        assert_eq!(ascii.max_line_width_units, 400);
        assert_eq!(ascii.wrapped_lines, 1);
        assert_eq!(ascii.width_utilization_permille, 500);
        assert_eq!(ascii.overflow_permille, 0);

        let cjk = measure_text_reflow("开始游戏", 800, 1, true, &cfg);
        assert_eq!(cjk.visible_chars, 4);
        assert_eq!(cjk.max_line_width_units, 800);
        assert_eq!(cjk.width_utilization_permille, 1000);
        assert_eq!(cjk.overflow_permille, 0);

        let isolated = format!("{BIDI_LRI}42{BIDI_PDI}");
        let iso_metrics = measure_text_reflow(&isolated, 400, 1, true, &cfg);
        assert_eq!(iso_metrics.visible_chars, 2);
        assert_eq!(iso_metrics.max_line_width_units, 200);
    }

    #[test]
    fn mirror_floating_placement_flips_horizontal_and_keeps_vertical() {
        assert_eq!(
            mirror_floating_placement(FloatingPlacement::Left, ResolvedTextDirection::Rtl),
            FloatingPlacement::Right
        );
        assert_eq!(
            mirror_floating_placement(FloatingPlacement::Right, ResolvedTextDirection::Rtl),
            FloatingPlacement::Left
        );
        assert_eq!(
            mirror_floating_placement(FloatingPlacement::Top, ResolvedTextDirection::Rtl),
            FloatingPlacement::Top
        );
        assert_eq!(
            mirror_floating_placement(FloatingPlacement::Bottom, ResolvedTextDirection::Rtl),
            FloatingPlacement::Bottom
        );
        assert_eq!(
            mirror_floating_placement(FloatingPlacement::Left, ResolvedTextDirection::Ltr),
            FloatingPlacement::Left
        );
    }

    #[test]
    fn clean_slots_and_mirrored_rtl_produce_zero_issues() {
        let slots = [
            UiTextSlotBudget::new("hud.ammo", UiSlotKind::Hud, "hud.ammo", 1200, 1)
                .with_ltr_span(HorizontalSpan::new(40, 240))
                .with_vertical_span(20, 40)
                .with_preferred_placement(FloatingPlacement::Right),
            UiTextSlotBudget::new(
                "dialogue.line",
                UiSlotKind::Dialogue,
                "dlg.greeting",
                1600,
                2,
            )
            .with_ltr_span(HorizontalSpan::new(360, 800))
            .with_vertical_span(820, 120),
        ];

        let ar_ammo = format!("الذخيرة {BIDI_LRI}12{BIDI_PDI}");
        let entries = [
            ReflowAuditTextEntry::new("en-US", "hud.ammo", "Ammo 12"),
            ReflowAuditTextEntry::new("en-US", "dlg.greeting", "Welcome, traveler."),
            ReflowAuditTextEntry::new("ar-SA", "hud.ammo", ar_ammo),
            ReflowAuditTextEntry::new("ar-SA", "dlg.greeting", "مرحبا بك"),
        ];

        let cfg = ReflowAuditConfig::default().with_container_width(1920);
        let obs = [
            RtlAnchorObservation::new("ar-SA", "hud.ammo", HorizontalSpan::new(1640, 240))
                .with_observed_placement(FloatingPlacement::Left),
        ];

        let report = audit_ui_i18n_reflow(&slots, &entries, &obs, &cfg);
        assert!(report.is_clean(), "unexpected issues: {:?}", report.issues);
        assert_eq!(report.error_count(), 0);
        assert_eq!(report.warning_count(), 0);
        assert_eq!(report.max_overflow_permille, 0);
        assert_eq!(report.rtl_locale_count, 1);
    }

    #[test]
    fn auto_pseudo_loc_and_long_translation_trigger_overflow_issues() {
        let slots = [UiTextSlotBudget::new(
            "btn.confirm",
            UiSlotKind::Button,
            "ui.confirm",
            800,
            1,
        )];
        let entries = [
            ReflowAuditTextEntry::new("en-US", "ui.confirm", "Confirm"),
            ReflowAuditTextEntry::new("de-DE", "ui.confirm", "BestätigenJetzt"),
        ];
        let cfg = ReflowAuditConfig::default()
            .with_auto_pseudo_loc(true)
            .with_pseudo_locale_config(PseudoLocaleConfig::default().with_expansion_percent(50));

        let report = audit_ui_i18n_reflow(&slots, &entries, &[], &cfg);
        assert!(report.has_errors());
        assert_eq!(
            report
                .issues_for_kind(ReflowAuditIssueKind::TextWidthOverflow)
                .len(),
            1
        );
        assert_eq!(
            report
                .issues_for_kind(ReflowAuditIssueKind::PseudoLocOverflow)
                .len(),
            1
        );
        assert!(report.max_overflow_permille > 0);
    }

    #[test]
    fn rtl_regressions_detect_asymmetry_placement_oob_overlap_and_bidi() {
        let slots = [
            UiTextSlotBudget::new("hud.left", UiSlotKind::Hud, "hud.score", 1600, 1)
                .with_ltr_span(HorizontalSpan::new(40, 300))
                .with_vertical_span(16, 40)
                .with_preferred_placement(FloatingPlacement::Left),
            UiTextSlotBudget::new("hud.mid", UiSlotKind::Hud, "hud.timer", 1600, 1)
                .with_ltr_span(HorizontalSpan::new(400, 300))
                .with_vertical_span(16, 40),
        ];

        let entries = [
            ReflowAuditTextEntry::new("ar-SA", "hud.score", "النقاط 900"),
            ReflowAuditTextEntry::new("ar-SA", "hud.timer", format!("الوقت {BIDI_LRI}12")),
        ];

        let cfg = ReflowAuditConfig::default().with_container_width(1000);
        let obs = [
            RtlAnchorObservation::new("ar-SA", "hud.left", HorizontalSpan::new(820, 300))
                .with_observed_placement(FloatingPlacement::Left),
            RtlAnchorObservation::new("ar-SA", "hud.mid", HorizontalSpan::new(750, 300)),
        ];

        let report = audit_ui_i18n_reflow(&slots, &entries, &obs, &cfg);
        assert_eq!(
            report
                .issues_for_kind(ReflowAuditIssueKind::MissingBidiIsolate)
                .len(),
            1
        );
        assert_eq!(
            report
                .issues_for_kind(ReflowAuditIssueKind::UnbalancedBidiIsolate)
                .len(),
            1
        );
        assert_eq!(
            report
                .issues_for_kind(ReflowAuditIssueKind::RtlMirrorAsymmetry)
                .len(),
            2
        );
        assert_eq!(
            report
                .issues_for_kind(ReflowAuditIssueKind::RtlPlacementFlipMismatch)
                .len(),
            1
        );
        assert_eq!(
            report
                .issues_for_kind(ReflowAuditIssueKind::RtlAnchorOutOfBounds)
                .len(),
            2
        );
        assert_eq!(
            report
                .issues_for_kind(ReflowAuditIssueKind::RtlAnchorOverlap)
                .len(),
            1
        );
    }

    #[test]
    fn json_export_is_lf_deterministic_and_buffer_reusable() {
        let slots = [UiTextSlotBudget::new(
            "quest.title",
            UiSlotKind::Quest,
            "quest.main",
            1000,
            1,
        )];
        let entries = [ReflowAuditTextEntry::new("en-US", "quest.main", "Find Key")];
        let cfg = ReflowAuditConfig::default();

        let json_direct = export_reflow_audit_json(&slots, &entries, &[], &cfg);
        assert!(!json_direct.contains('\r'));
        assert!(json_direct.ends_with('\n'));

        let mut reusable = String::with_capacity(json_direct.len() + 128);
        reusable.push_str("stale-prefix-must-be-cleared");
        let cap_before = reusable.capacity();
        let ptr_before = reusable.as_ptr();
        export_reflow_audit_json_into(&slots, &entries, &[], &cfg, &mut reusable);
        assert_eq!(reusable, json_direct);
        assert_eq!(reusable.capacity(), cap_before);
        assert_eq!(reusable.as_ptr(), ptr_before);
    }
}
