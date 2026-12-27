//! 确定性 UI 层多语言叙事配音音轨与字幕同步回放视图模型。
//!
//! 面向 Spec #297（国际化本地化与叙事资产管线）的非渲染视图状态层，与
//! `unbound-engine-assets` 保持零额外依赖的松耦合契约，提供纯无头、零墙钟、零浮点、
//! 跨平台确定性的叙事配音音轨与字幕时间轴回放投影、受控交互意图与规范化编解码：
//! - 配音音轨与字幕回放投影（[`NarrativeMediaSubtitleView`]）：投影主/副语言配音命中态
//!   （精确命中、回退链降级、静音缺漏徽章）、按整数毫秒逻辑时间轴驱动的当前活跃字幕
//!   cue 窗口、主/副双语字幕行投影、RTL/BiDi 文本方向判定与无障碍偏好（字号缩放档位、
//!   高对比度背景、字幕位置、音频字幕同步偏移告警）；
//! - 受控交互意图与确定性状态迁移（[`NarrativeMediaSubtitleAction`] /
//!   [`NarrativeMediaSubtitleIntent`]）：支持切换主/副配音语言、切换主/副字幕语言与双语开关、
//!   调整无障碍偏好、逻辑时间轴推进/跳转/暂停恢复、跳过当前对白与按缺漏/回退/时间轴冲突/
//!   同步偏移告警过滤，同时提供可变 `dispatch` 与纯值 `with_action` 两种状态迁移入口；
//! - 域隔离 BLAKE3 指纹与规范化 LF 结尾 RON / JSON 往返编解码（含 `*_into(&mut String)`
//!   逐字节一致缓冲复用版本），严格拒绝未知字段、重复字段、缺失字段、schema 版本不匹配与指纹篡改。

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt::{self, Write as _};

use unbound_engine_core::{Blake3Hasher, hash_to_hex, hex_to_hash};

use crate::i18n_locale_switch_view::normalize_locale_tag_canonical;
use crate::i18n_plural_bidi::{ResolvedTextDirection, TextDirection, resolve_text_direction};

/// 多语言叙事配音与字幕同步回放视图快照的模式版本号。
pub const NARRATIVE_MEDIA_SUBTITLE_VIEW_SCHEMA_VERSION: u32 = 1;

/// [`NarrativeMediaSubtitleViewModel`] 内部状态哈希的 BLAKE3 域隔离前缀。
pub const NARRATIVE_MEDIA_SUBTITLE_STATE_DIGEST_DOMAIN: &str =
    "unbound-engine-ui.narrative-media-subtitle-state.v1";

/// [`NarrativeMediaSubtitleView`] 视图快照指纹的 BLAKE3 域隔离前缀。
pub const NARRATIVE_MEDIA_SUBTITLE_VIEW_DIGEST_DOMAIN: &str =
    "unbound-engine-ui.narrative-media-subtitle-view.v1";

/// 单条叙事对白摘要指纹的 BLAKE3 域隔离前缀。
pub const NARRATIVE_MEDIA_SUBTITLE_LINE_DIGEST_DOMAIN: &str =
    "unbound-engine-ui.narrative-media-subtitle-line.v1";

/// 默认音频字幕同步偏移告警阈值（整数毫秒）。
pub const DEFAULT_SYNC_DRIFT_WARN_THRESHOLD_MS: u32 = 150;

/// 允许手动设置的音频字幕同步偏移绝对值上限（整数毫秒，±5000ms）。
pub const MAX_SYNC_OFFSET_ABS_MS: i32 = 5_000;

/// 配音或字幕音轨在当前语言环境下的解析命中态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TrackMatchStatus {
    /// 目标语言精确命中（回退深度为 0）。
    Exact,
    /// 通过 BCP-47 父标签或默认基线语言回退链降级命中。
    FallbackChain,
    /// 目标与回退链均无可用资源，触发静音/缺漏徽章。
    MissingMuted,
}

impl TrackMatchStatus {
    /// 按规范顺序排列的全部命中态。
    pub const ALL: [Self; 3] = [Self::Exact, Self::FallbackChain, Self::MissingMuted];

    /// 返回用于规范化 RON/JSON 导出的小写蛇形标识符。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Exact => "exact",
            Self::FallbackChain => "fallback_chain",
            Self::MissingMuted => "missing_muted",
        }
    }

    /// 严格从规范小写蛇形标识符解析命中态。
    #[must_use]
    pub fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "exact" => Some(Self::Exact),
            "fallback_chain" => Some(Self::FallbackChain),
            "missing_muted" => Some(Self::MissingMuted),
            _ => None,
        }
    }

    /// 返回用于 BLAKE3 哈希与排序的稳定整数判别值。
    #[must_use]
    pub const fn discriminant(self) -> u32 {
        match self {
            Self::Exact => 1,
            Self::FallbackChain => 2,
            Self::MissingMuted => 3,
        }
    }
}

/// 逻辑时间轴回放传输状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum PlaybackTransportState {
    /// 已停止（位于当前对白起点）。
    #[default]
    Stopped,
    /// 正在按整数毫秒逻辑时间轴播放。
    Playing,
    /// 已暂停（保留当前 `playhead_ms`）。
    Paused,
    /// 当前对白已播放至末尾。
    Completed,
}

impl PlaybackTransportState {
    /// 按规范顺序排列的全部回放状态。
    pub const ALL: [Self; 4] = [Self::Stopped, Self::Playing, Self::Paused, Self::Completed];

    /// 返回用于规范化 RON/JSON 导出的小写蛇形标识符。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Stopped => "stopped",
            Self::Playing => "playing",
            Self::Paused => "paused",
            Self::Completed => "completed",
        }
    }

    /// 严格从规范小写蛇形标识符解析回放状态。
    #[must_use]
    pub fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "stopped" => Some(Self::Stopped),
            "playing" => Some(Self::Playing),
            "paused" => Some(Self::Paused),
            "completed" => Some(Self::Completed),
            _ => None,
        }
    }

    /// 返回用于 BLAKE3 哈希的稳定整数判别值。
    #[must_use]
    pub const fn discriminant(self) -> u32 {
        match self {
            Self::Stopped => 1,
            Self::Playing => 2,
            Self::Paused => 3,
            Self::Completed => 4,
        }
    }
}

/// 无障碍字幕字号缩放档位（纯整数千分比，零浮点）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum SubtitleFontScale {
    /// 紧凑档位（850‰）。
    Small,
    /// 标准档位（1000‰）。
    #[default]
    Medium,
    /// 大号档位（1250‰）。
    Large,
    /// 特大无障碍档位（1500‰）。
    ExtraLarge,
}

impl SubtitleFontScale {
    /// 按规范顺序排列的全部字号档位。
    pub const ALL: [Self; 4] = [Self::Small, Self::Medium, Self::Large, Self::ExtraLarge];

    /// 返回纯整数千分比缩放系数。
    #[must_use]
    pub const fn scale_permille(self) -> u16 {
        match self {
            Self::Small => 850,
            Self::Medium => 1_000,
            Self::Large => 1_250,
            Self::ExtraLarge => 1_500,
        }
    }

    /// 返回用于规范化 RON/JSON 导出的小写蛇形标识符。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Small => "small",
            Self::Medium => "medium",
            Self::Large => "large",
            Self::ExtraLarge => "extra_large",
        }
    }

    /// 严格从规范小写蛇形标识符解析字号档位。
    #[must_use]
    pub fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "small" => Some(Self::Small),
            "medium" => Some(Self::Medium),
            "large" => Some(Self::Large),
            "extra_large" => Some(Self::ExtraLarge),
            _ => None,
        }
    }

    /// 返回用于 BLAKE3 哈希的稳定整数判别值。
    #[must_use]
    pub const fn discriminant(self) -> u32 {
        match self {
            Self::Small => 1,
            Self::Medium => 2,
            Self::Large => 3,
            Self::ExtraLarge => 4,
        }
    }
}

/// 无障碍字幕垂直停靠位置。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum SubtitlePosition {
    /// 屏幕底部标准字幕区。
    #[default]
    Bottom,
    /// 屏幕顶部字幕区（避让底部 HUD）。
    Top,
    /// 安全区下三分之一高可读位置。
    SafeLowerThird,
}

impl SubtitlePosition {
    /// 按规范顺序排列的全部字幕位置。
    pub const ALL: [Self; 3] = [Self::Bottom, Self::Top, Self::SafeLowerThird];

    /// 返回用于规范化 RON/JSON 导出的小写蛇形标识符。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Bottom => "bottom",
            Self::Top => "top",
            Self::SafeLowerThird => "safe_lower_third",
        }
    }

    /// 严格从规范小写蛇形标识符解析字幕位置。
    #[must_use]
    pub fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "bottom" => Some(Self::Bottom),
            "top" => Some(Self::Top),
            "safe_lower_third" => Some(Self::SafeLowerThird),
            _ => None,
        }
    }

    /// 返回用于 BLAKE3 哈希的稳定整数判别值。
    #[must_use]
    pub const fn discriminant(self) -> u32 {
        match self {
            Self::Bottom => 1,
            Self::Top => 2,
            Self::SafeLowerThird => 3,
        }
    }
}

/// 字幕与配音回放无障碍偏好配置。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SubtitleAccessibilityPrefs {
    /// 字幕字号缩放档位。
    pub font_scale: SubtitleFontScale,
    /// 是否启用高对比度字幕背景背板。
    pub high_contrast_background: bool,
    /// 字幕垂直停靠位置。
    pub position: SubtitlePosition,
    /// RTL/BiDi 文本方向覆写提示（`Auto` 时按语言标签与首强字符自动判定）。
    pub direction_hint: TextDirection,
    /// 触发音频字幕同步偏移告警的阈值（整数毫秒）。
    pub sync_drift_warn_threshold_ms: u32,
    /// 用户手动微调的音频字幕同步偏移（整数毫秒，合法区间 `[-5000, 5000]`）。
    pub manual_sync_offset_ms: i32,
}

impl Default for SubtitleAccessibilityPrefs {
    fn default() -> Self {
        Self {
            font_scale: SubtitleFontScale::Medium,
            high_contrast_background: false,
            position: SubtitlePosition::Bottom,
            direction_hint: TextDirection::Auto,
            sync_drift_warn_threshold_ms: DEFAULT_SYNC_DRIFT_WARN_THRESHOLD_MS,
            manual_sync_offset_ms: 0,
        }
    }
}

impl SubtitleAccessibilityPrefs {
    /// 创建默认无障碍偏好配置。
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// 设置字号缩放档位。
    #[must_use]
    pub const fn with_font_scale(mut self, font_scale: SubtitleFontScale) -> Self {
        self.font_scale = font_scale;
        self
    }

    /// 设置高对比度背景开关。
    #[must_use]
    pub const fn with_high_contrast_background(mut self, enabled: bool) -> Self {
        self.high_contrast_background = enabled;
        self
    }

    /// 设置字幕位置。
    #[must_use]
    pub const fn with_position(mut self, position: SubtitlePosition) -> Self {
        self.position = position;
        self
    }

    /// 设置 BiDi/RTL 文本方向覆写提示。
    #[must_use]
    pub const fn with_direction_hint(mut self, direction_hint: TextDirection) -> Self {
        self.direction_hint = direction_hint;
        self
    }

    /// 设置同步偏移告警阈值（整数毫秒）。
    #[must_use]
    pub const fn with_sync_drift_warn_threshold_ms(mut self, threshold_ms: u32) -> Self {
        self.sync_drift_warn_threshold_ms = threshold_ms;
        self
    }

    /// 设置手动同步偏移（整数毫秒）。
    #[must_use]
    pub const fn with_manual_sync_offset_ms(mut self, offset_ms: i32) -> Self {
        self.manual_sync_offset_ms = offset_ms;
        self
    }

    fn validate(&self) -> Result<(), NarrativeMediaSubtitleError> {
        if self.manual_sync_offset_ms < -MAX_SYNC_OFFSET_ABS_MS
            || self.manual_sync_offset_ms > MAX_SYNC_OFFSET_ABS_MS
        {
            return Err(NarrativeMediaSubtitleError::SyncOffsetOutOfRange {
                offset_ms: self.manual_sync_offset_ms,
                max_abs_ms: MAX_SYNC_OFFSET_ABS_MS,
            });
        }
        Ok(())
    }
}

/// 叙事配音与字幕回放告警严重级别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MediaSubtitleAlertSeverity {
    /// 提示级信息。
    Info,
    /// 告警级（如回退链降级、同步偏移告警）。
    Warning,
    /// 错误级（如主配音/字幕缺漏、时间轴 cue 冲突）。
    Error,
}

impl MediaSubtitleAlertSeverity {
    /// 返回用于规范化 RON/JSON 导出的小写蛇形标识符。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Error => "error",
        }
    }

    /// 严格从规范小写蛇形标识符解析严重级别。
    #[must_use]
    pub fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "info" => Some(Self::Info),
            "warning" => Some(Self::Warning),
            "error" => Some(Self::Error),
            _ => None,
        }
    }

    /// 返回用于 BLAKE3 哈希与排序的稳定整数判别值。
    #[must_use]
    pub const fn discriminant(self) -> u32 {
        match self {
            Self::Info => 1,
            Self::Warning => 2,
            Self::Error => 3,
        }
    }
}

/// 叙事配音与字幕回放告警类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MediaSubtitleAlertKind {
    /// 主语言配音音轨缺漏（静音缺漏徽章）。
    MissingVoiceover,
    /// 副语言配音音轨缺漏。
    SecondaryVoiceoverMissing,
    /// 配音音轨命中回退链降级。
    VoiceoverFallbackDegraded,
    /// 字幕轨道缺漏。
    MissingSubtitle,
    /// 字幕轨道命中回退链降级。
    SubtitleFallbackDegraded,
    /// 字幕时间轴存在非单调、重叠、无效区间或越界冲突。
    TimelineCueConflict,
    /// 音频与字幕同步偏移超过无障碍告警阈值。
    AudioSubtitleSyncDrift,
}

impl MediaSubtitleAlertKind {
    /// 按规范顺序排列的全部告警类型。
    pub const ALL: [Self; 7] = [
        Self::MissingVoiceover,
        Self::SecondaryVoiceoverMissing,
        Self::VoiceoverFallbackDegraded,
        Self::MissingSubtitle,
        Self::SubtitleFallbackDegraded,
        Self::TimelineCueConflict,
        Self::AudioSubtitleSyncDrift,
    ];

    /// 返回用于规范化 RON/JSON 导出的小写蛇形标识符。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MissingVoiceover => "missing_voiceover",
            Self::SecondaryVoiceoverMissing => "secondary_voiceover_missing",
            Self::VoiceoverFallbackDegraded => "voiceover_fallback_degraded",
            Self::MissingSubtitle => "missing_subtitle",
            Self::SubtitleFallbackDegraded => "subtitle_fallback_degraded",
            Self::TimelineCueConflict => "timeline_cue_conflict",
            Self::AudioSubtitleSyncDrift => "audio_subtitle_sync_drift",
        }
    }

    /// 严格从规范小写蛇形标识符解析告警类型。
    #[must_use]
    pub fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "missing_voiceover" => Some(Self::MissingVoiceover),
            "secondary_voiceover_missing" => Some(Self::SecondaryVoiceoverMissing),
            "voiceover_fallback_degraded" => Some(Self::VoiceoverFallbackDegraded),
            "missing_subtitle" => Some(Self::MissingSubtitle),
            "subtitle_fallback_degraded" => Some(Self::SubtitleFallbackDegraded),
            "timeline_cue_conflict" => Some(Self::TimelineCueConflict),
            "audio_subtitle_sync_drift" => Some(Self::AudioSubtitleSyncDrift),
            _ => None,
        }
    }

    /// 返回稳定的机器可读诊断码。
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::MissingVoiceover => "E_UI_NARRATIVE_MEDIA_MISSING_VO",
            Self::SecondaryVoiceoverMissing => "W_UI_NARRATIVE_MEDIA_MISSING_SECONDARY_VO",
            Self::VoiceoverFallbackDegraded => "W_UI_NARRATIVE_MEDIA_VO_FALLBACK",
            Self::MissingSubtitle => "E_UI_NARRATIVE_MEDIA_MISSING_SUBTITLE",
            Self::SubtitleFallbackDegraded => "W_UI_NARRATIVE_MEDIA_SUBTITLE_FALLBACK",
            Self::TimelineCueConflict => "E_UI_NARRATIVE_MEDIA_TIMELINE_CONFLICT",
            Self::AudioSubtitleSyncDrift => "W_UI_NARRATIVE_MEDIA_SYNC_DRIFT",
        }
    }

    /// 返回该告警类型对应的默认严重级别。
    #[must_use]
    pub const fn severity(self) -> MediaSubtitleAlertSeverity {
        match self {
            Self::MissingVoiceover | Self::MissingSubtitle | Self::TimelineCueConflict => {
                MediaSubtitleAlertSeverity::Error
            }
            Self::SecondaryVoiceoverMissing
            | Self::VoiceoverFallbackDegraded
            | Self::SubtitleFallbackDegraded
            | Self::AudioSubtitleSyncDrift => MediaSubtitleAlertSeverity::Warning,
        }
    }

    /// 返回用于 BLAKE3 哈希与规范排序的稳定整数判别值。
    #[must_use]
    pub const fn discriminant(self) -> u32 {
        match self {
            Self::MissingVoiceover => 1,
            Self::SecondaryVoiceoverMissing => 2,
            Self::VoiceoverFallbackDegraded => 3,
            Self::MissingSubtitle => 4,
            Self::SubtitleFallbackDegraded => 5,
            Self::TimelineCueConflict => 6,
            Self::AudioSubtitleSyncDrift => 7,
        }
    }

    /// 返回是否属于缺漏类告警。
    #[must_use]
    pub const fn is_missing(self) -> bool {
        matches!(
            self,
            Self::MissingVoiceover | Self::SecondaryVoiceoverMissing | Self::MissingSubtitle
        )
    }

    /// 返回是否属于回退降级类告警。
    #[must_use]
    pub const fn is_fallback(self) -> bool {
        matches!(
            self,
            Self::VoiceoverFallbackDegraded | Self::SubtitleFallbackDegraded
        )
    }
}

/// 单条字幕 cue 原始输入描述（时间窗口采用半开区间 `[start_ms, end_ms)`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeMediaSubtitleCueInput {
    /// 字幕 cue 起始毫秒。
    pub start_ms: u32,
    /// 字幕 cue 结束毫秒。
    pub end_ms: u32,
    /// 字幕本地化键。
    pub subtitle_key: String,
    /// 渲染用字幕正文。
    pub text: String,
}

impl NarrativeMediaSubtitleCueInput {
    /// 创建单条字幕 cue 输入。
    #[must_use]
    pub fn new(
        start_ms: u32,
        end_ms: u32,
        subtitle_key: impl Into<String>,
        text: impl Into<String>,
    ) -> Self {
        Self {
            start_ms,
            end_ms,
            subtitle_key: subtitle_key.into(),
            text: text.into(),
        }
    }
}

/// 单个语言变体在某条叙事对白上的配音与字幕绑定输入。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeTrackBindingInput {
    /// 绑定所属 BCP-47 语言标签（构建时规范化）。
    pub locale_tag: String,
    /// 资产来源挂载层标识（如 `base`、`dlc.jp_voice`、`mod.tw_voice`）。
    pub origin_mount_id: String,
    /// 配音音频逻辑路径（`None` 表示该语言无配音，触发静音缺漏或回退）。
    pub voiceover_audio_path: Option<String>,
    /// 配音音频时长（整数毫秒）。
    pub voiceover_duration_ms: u32,
    /// 整句默认字幕键（可选）。
    pub subtitle_key: Option<String>,
    /// 整句默认字幕正文（无细分 cue 时可作为单窗口回退展示）。
    pub fallback_subtitle_text: Option<String>,
    /// 分段字幕时间轴 cue 列表。
    pub subtitle_cues: Vec<NarrativeMediaSubtitleCueInput>,
    /// 资产自带的音频字幕同步偏移估计值（整数毫秒）。
    pub audio_sync_offset_ms: i32,
}

impl NarrativeTrackBindingInput {
    /// 创建单个语言变体绑定输入。
    #[must_use]
    pub fn new(locale_tag: impl Into<String>, origin_mount_id: impl Into<String>) -> Self {
        Self {
            locale_tag: locale_tag.into(),
            origin_mount_id: origin_mount_id.into(),
            voiceover_audio_path: None,
            voiceover_duration_ms: 0,
            subtitle_key: None,
            fallback_subtitle_text: None,
            subtitle_cues: Vec::new(),
            audio_sync_offset_ms: 0,
        }
    }

    /// 设置配音路径与时长（整数毫秒）。
    #[must_use]
    pub fn with_voiceover(mut self, audio_path: impl Into<String>, duration_ms: u32) -> Self {
        self.voiceover_audio_path = Some(audio_path.into());
        self.voiceover_duration_ms = duration_ms;
        self
    }

    /// 设置整句字幕键与默认正文。
    #[must_use]
    pub fn with_subtitle_key(
        mut self,
        subtitle_key: impl Into<String>,
        fallback_text: impl Into<String>,
    ) -> Self {
        self.subtitle_key = Some(subtitle_key.into());
        self.fallback_subtitle_text = Some(fallback_text.into());
        self
    }

    /// 设置分段字幕 cue 列表。
    #[must_use]
    pub fn with_subtitle_cues(mut self, cues: Vec<NarrativeMediaSubtitleCueInput>) -> Self {
        self.subtitle_cues = cues;
        self
    }

    /// 设置资产音频字幕同步偏移（整数毫秒）。
    #[must_use]
    pub const fn with_audio_sync_offset_ms(mut self, offset_ms: i32) -> Self {
        self.audio_sync_offset_ms = offset_ms;
        self
    }
}

/// 单条叙事对白的输入描述（包含多语言绑定集合）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativePlaybackLineInput {
    /// 叙事对白全局唯一键（如 `ch1.intro.001`）。
    pub line_key: String,
    /// 所属场景标识（如 `scene.ch1_intro`）。
    pub scene_id: String,
    /// 可选说话人标识。
    pub speaker_id: Option<String>,
    /// 可选说话人展示文本。
    pub speaker_label: Option<String>,
    /// 场景内确定性播放序号（越小越靠前，同值按 `line_key` 升序）。
    pub sequence_index: u32,
    /// 该对白的多语言绑定条目列表。
    pub bindings: Vec<NarrativeTrackBindingInput>,
}

impl NarrativePlaybackLineInput {
    /// 创建单条叙事对白输入。
    #[must_use]
    pub fn new(
        line_key: impl Into<String>,
        scene_id: impl Into<String>,
        sequence_index: u32,
    ) -> Self {
        Self {
            line_key: line_key.into(),
            scene_id: scene_id.into(),
            speaker_id: None,
            speaker_label: None,
            sequence_index,
            bindings: Vec::new(),
        }
    }

    /// 设置说话人标识与展示名。
    #[must_use]
    pub fn with_speaker(
        mut self,
        speaker_id: impl Into<String>,
        speaker_label: impl Into<String>,
    ) -> Self {
        self.speaker_id = Some(speaker_id.into());
        self.speaker_label = Some(speaker_label.into());
        self
    }

    /// 追加单个语言绑定条目。
    #[must_use]
    pub fn with_binding(mut self, binding: NarrativeTrackBindingInput) -> Self {
        self.bindings.push(binding);
        self
    }

    /// 批量设置语言绑定条目。
    #[must_use]
    pub fn with_bindings(mut self, bindings: Vec<NarrativeTrackBindingInput>) -> Self {
        self.bindings = bindings;
        self
    }
}

/// 单条配音音轨投影视图（可用于主配音或副配音状态展示）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VoiceoverTrackProjection {
    /// 请求的语言标签。
    pub requested_locale: String,
    /// 实际命中的语言标签（缺漏时为 `None`）。
    pub matched_locale: Option<String>,
    /// 命中资产的挂载层来源（缺漏时为 `None`）。
    pub origin_mount_id: Option<String>,
    /// 命中的音频逻辑路径（缺漏时为 `None`）。
    pub audio_path: Option<String>,
    /// 配音时长（整数毫秒）。
    pub duration_ms: u32,
    /// 配音命中态（精确命中/回退链降级/静音缺漏）。
    pub match_status: TrackMatchStatus,
    /// 回退链跳数（精确命中为 `Some(0)`，缺漏为 `None`）。
    pub fallback_depth: Option<u8>,
    /// 是否展示静音缺漏徽章。
    pub muted_missing_badge: bool,
}

/// 当前逻辑时间轴命中的活跃字幕 cue 窗口投影。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveSubtitleCueView {
    /// 规范化后的 cue 索引（从 0 开始）。
    pub cue_index: u32,
    /// cue 起始毫秒。
    pub start_ms: u32,
    /// cue 结束毫秒。
    pub end_ms: u32,
    /// 字幕本地化键。
    pub subtitle_key: String,
    /// 渲染用字幕正文。
    pub text: String,
    /// 当前 cue 的确定性段落方向（`Ltr` 或 `Rtl`）。
    pub resolved_direction: ResolvedTextDirection,
}

/// 单条字幕轨道投影视图（主字幕或副字幕）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubtitleTrackProjection {
    /// 请求的字幕语言标签。
    pub requested_locale: String,
    /// 实际命中的字幕语言标签（缺漏时为 `None`）。
    pub matched_locale: Option<String>,
    /// 命中字幕的挂载层来源。
    pub origin_mount_id: Option<String>,
    /// 字幕命中态（精确命中/回退链降级/缺漏）。
    pub match_status: TrackMatchStatus,
    /// 回退链跳数（精确命中为 `Some(0)`，缺漏为 `None`）。
    pub fallback_depth: Option<u8>,
    /// 轨道整体解析后的文本方向（`Ltr` 或 `Rtl`）。
    pub resolved_direction: ResolvedTextDirection,
    /// 当前逻辑时间轴命中的活跃字幕 cue 窗口（无命中时为 `None`）。
    pub active_cue: Option<ActiveSubtitleCueView>,
    /// 该轨道有效字幕 cue 总数。
    pub total_cue_count: u32,
    /// 该轨道是否存在时间轴冲突（非单调、重叠、非法区间或越界）。
    pub has_timeline_conflict: bool,
}

/// 当前活跃对白的完整配音与双语字幕同步回放投影。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActivePlaybackProjection {
    /// 当前对白唯一键。
    pub line_key: String,
    /// 所属场景 ID。
    pub scene_id: String,
    /// 可选说话人 ID。
    pub speaker_id: Option<String>,
    /// 可选说话人展示名。
    pub speaker_label: Option<String>,
    /// 当前对白有效逻辑总时长（整数毫秒）。
    pub duration_ms: u32,
    /// 当前逻辑播放头位置（整数毫秒）。
    pub playhead_ms: u32,
    /// 当前播放进度（纯整数千分比 `0..=1000`）。
    pub progress_permille: u16,
    /// 主语言配音音轨投影。
    pub primary_voiceover: VoiceoverTrackProjection,
    /// 可选副语言配音音轨投影。
    pub secondary_voiceover: Option<VoiceoverTrackProjection>,
    /// 主语言字幕轨道投影。
    pub primary_subtitle: SubtitleTrackProjection,
    /// 副语言字幕轨道投影（仅在 `bilingual_subtitles_enabled` 且配置副字幕语言时存在）。
    pub secondary_subtitle: Option<SubtitleTrackProjection>,
    /// 生效音频字幕同步偏移（资产偏移 + 手动偏移，整数毫秒）。
    pub effective_sync_offset_ms: i32,
    /// 是否触发音频字幕同步偏移告警。
    pub sync_drift_warning: bool,
}

/// 对白播放列表中的单条对白摘要投影。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeMediaLineSummaryView {
    /// 对白唯一键。
    pub line_key: String,
    /// 所属场景 ID。
    pub scene_id: String,
    /// 可选说话人 ID。
    pub speaker_id: Option<String>,
    /// 确定性播放序号。
    pub sequence_index: u32,
    /// 是否为当前活跃对白。
    pub is_active: bool,
    /// 该对白有效逻辑时长（整数毫秒）。
    pub duration_ms: u32,
    /// 主语言配音命中态。
    pub primary_voiceover_status: TrackMatchStatus,
    /// 副语言配音命中态（未启用副配音对比时为 `None`）。
    pub secondary_voiceover_status: Option<TrackMatchStatus>,
    /// 主语言字幕命中态。
    pub primary_subtitle_status: TrackMatchStatus,
    /// 副语言字幕命中态（未开启双语字幕时为 `None`）。
    pub secondary_subtitle_status: Option<TrackMatchStatus>,
    /// 是否存在时间轴冲突。
    pub has_timeline_conflict: bool,
    /// 是否触发同步偏移告警。
    pub has_sync_drift_warning: bool,
    /// 该对白关联的告警总数。
    pub alert_count: u32,
    /// 该对白摘要的域隔离 BLAKE3 指纹。
    pub line_digest_blake3: [u8; 32],
}

impl NarrativeMediaLineSummaryView {
    /// 返回 64 位小写十六进制对白指纹。
    #[must_use]
    pub fn line_digest_hex(&self) -> String {
        hash_to_hex(&self.line_digest_blake3)
    }
}

/// 单条配音/字幕回放告警投影。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MediaSubtitleAlertView {
    /// 告警类型。
    pub kind: MediaSubtitleAlertKind,
    /// 严重级别。
    pub severity: MediaSubtitleAlertSeverity,
    /// 机器可读诊断码。
    pub code: String,
    /// 关联的对白键。
    pub line_key: String,
    /// 关联的语言标签。
    pub locale_tag: String,
    /// 结构化补充说明（如冲突 cue 范围或偏移毫秒值）。
    pub detail: String,
}

/// 叙事配音与字幕视图的确定性过滤条件。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NarrativeMediaSubtitleFilter {
    /// 仅保留指定告警类型集合（为空表示不按类型限定）。
    pub alert_kinds: BTreeSet<MediaSubtitleAlertKind>,
    /// 仅显示存在缺漏类告警的对白与告警。
    pub missing_only: bool,
    /// 仅显示存在回退降级类告警的对白与告警。
    pub fallback_only: bool,
    /// 仅显示存在时间轴冲突的对白与告警。
    pub timeline_conflict_only: bool,
    /// 仅显示存在同步偏移告警的对白与告警。
    pub sync_drift_only: bool,
    /// 关键词过滤（ASCII 大小写不敏感匹配 `line_key`、`scene_id`、`locale_tag` 与诊断码）。
    pub keyword: String,
}

impl NarrativeMediaSubtitleFilter {
    /// 创建默认过滤器（不过滤任何条目）。
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// 附加指定告警类型过滤。
    #[must_use]
    pub fn with_alert_kind(mut self, kind: MediaSubtitleAlertKind) -> Self {
        self.alert_kinds.insert(kind);
        self
    }

    /// 设置仅显示缺漏告警。
    #[must_use]
    pub const fn with_missing_only(mut self, missing_only: bool) -> Self {
        self.missing_only = missing_only;
        self
    }

    /// 设置仅显示回退降级告警。
    #[must_use]
    pub const fn with_fallback_only(mut self, fallback_only: bool) -> Self {
        self.fallback_only = fallback_only;
        self
    }

    /// 设置仅显示时间轴冲突告警。
    #[must_use]
    pub const fn with_timeline_conflict_only(mut self, timeline_conflict_only: bool) -> Self {
        self.timeline_conflict_only = timeline_conflict_only;
        self
    }

    /// 设置仅显示同步偏移告警。
    #[must_use]
    pub const fn with_sync_drift_only(mut self, sync_drift_only: bool) -> Self {
        self.sync_drift_only = sync_drift_only;
        self
    }

    /// 设置关键词过滤。
    #[must_use]
    pub fn with_keyword(mut self, keyword: impl Into<String>) -> Self {
        self.keyword = keyword.into();
        self
    }

    fn has_alert_predicate(&self) -> bool {
        !self.alert_kinds.is_empty()
            || self.missing_only
            || self.fallback_only
            || self.timeline_conflict_only
            || self.sync_drift_only
    }
}

/// 多语言叙事配音音轨与字幕同步回放的不可变确定性视图快照。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeMediaSubtitleView {
    /// 视图导出模式版本号。
    pub schema_version: u32,
    /// 视图修订号（每次状态迁移单调递增）。
    pub view_revision: u64,
    /// 默认回退基线语言标签。
    pub default_locale: String,
    /// 主配音请求语言标签。
    pub voiceover_locale: String,
    /// 可选副配音请求语言标签。
    pub secondary_voiceover_locale: Option<String>,
    /// 主字幕请求语言标签。
    pub primary_subtitle_locale: String,
    /// 可选副字幕请求语言标签。
    pub secondary_subtitle_locale: Option<String>,
    /// 是否开启主/副双语字幕显示。
    pub bilingual_subtitles_enabled: bool,
    /// 逻辑时间轴回放传输状态。
    pub transport_state: PlaybackTransportState,
    /// 当前活跃对白键。
    pub active_line_key: Option<String>,
    /// 当前逻辑时间轴播放头（整数毫秒）。
    pub playhead_ms: u32,
    /// 无障碍偏好配置。
    pub accessibility: SubtitleAccessibilityPrefs,
    /// 当前激活的过滤条件。
    pub filter: NarrativeMediaSubtitleFilter,
    /// 当前活跃对白的配音与双语字幕同步回放投影。
    pub active_playback: Option<ActivePlaybackProjection>,
    /// 经过滤后的确定性有序对白摘要列表。
    pub lines: Vec<NarrativeMediaLineSummaryView>,
    /// 对白总数（过滤前）。
    pub total_line_count: u32,
    /// 可见对白数（过滤后）。
    pub visible_line_count: u32,
    /// 经过滤后的确定性有序告警列表。
    pub alerts: Vec<MediaSubtitleAlertView>,
    /// 告警总数（过滤前）。
    pub total_alert_count: u32,
    /// 可见告警数（过滤后）。
    pub visible_alert_count: u32,
    /// 视图级域隔离 BLAKE3 指纹。
    pub digest_blake3: [u8; 32],
}

impl NarrativeMediaSubtitleView {
    /// 返回 64 位小写十六进制视图指纹。
    #[must_use]
    pub fn digest_hex(&self) -> String {
        hash_to_hex(&self.digest_blake3)
    }

    /// 复用缓冲区 `out` 写入 64 位小写十六进制视图指纹。
    pub fn digest_hex_into(&self, out: &mut String) {
        write_hex_32_into(out, &self.digest_blake3);
    }

    /// 重新计算当前视图的域隔离 BLAKE3 指纹。
    #[must_use]
    pub fn compute_digest_blake3(&self) -> [u8; 32] {
        compute_view_digest(self)
    }

    /// 校验内嵌 BLAKE3 指纹是否与视图内容一致。
    #[must_use]
    pub fn verify_digest(&self) -> bool {
        self.digest_blake3 == self.compute_digest_blake3()
    }

    /// 导出确定性 LF 换行规范 JSON 字符串。
    #[must_use]
    pub fn to_json(&self) -> String {
        format_narrative_media_subtitle_view_json(self)
    }

    /// 复用缓冲区 `out` 导出确定性 LF 换行规范 JSON。
    pub fn to_json_into(&self, out: &mut String) {
        format_narrative_media_subtitle_view_json_into(self, out);
    }

    /// 导出确定性 LF 换行规范 RON 字符串。
    #[must_use]
    pub fn to_ron(&self) -> String {
        format_narrative_media_subtitle_view_ron(self)
    }

    /// 复用缓冲区 `out` 导出确定性 LF 换行规范 RON。
    pub fn to_ron_into(&self, out: &mut String) {
        format_narrative_media_subtitle_view_ron_into(self, out);
    }
}

/// 面向 UI 与播放控制层的受控交互动作。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NarrativeMediaSubtitleAction {
    /// 切换主配音语言。
    SetVoiceoverLocale {
        /// 目标语言标签。
        locale_tag: String,
    },
    /// 设置或清空副配音对比语言。
    SetSecondaryVoiceoverLocale {
        /// 目标语言标签（`None` 表示关闭副配音对比）。
        locale_tag: Option<String>,
    },
    /// 切换主字幕语言。
    SetPrimarySubtitleLocale {
        /// 目标语言标签。
        locale_tag: String,
    },
    /// 设置或清空副字幕语言。
    SetSecondarySubtitleLocale {
        /// 目标语言标签（`None` 表示清空副字幕语言）。
        locale_tag: Option<String>,
    },
    /// 切换主/副双语字幕开关。
    SetBilingualSubtitlesEnabled {
        /// 是否启用双语字幕。
        enabled: bool,
    },
    /// 更新无障碍偏好（校验手动同步偏移合法范围）。
    UpdateAccessibilityPrefs {
        /// 新无障碍偏好配置。
        prefs: SubtitleAccessibilityPrefs,
    },
    /// 选中指定对白并重置播放头至 0ms。
    SelectLine {
        /// 目标对白键。
        line_key: String,
    },
    /// 按整数毫秒增量推进逻辑时间轴（仅在 `Playing` 状态允许）。
    AdvanceTimeline {
        /// 推进增量（整数毫秒）。
        delta_ms: u32,
    },
    /// 跳转逻辑时间轴至指定毫秒位置（严格拦截超出当前对白总时长）。
    SeekTimeline {
        /// 目标逻辑时间位置（整数毫秒）。
        position_ms: u32,
    },
    /// 暂停当前播放（仅在 `Playing` 状态允许）。
    PausePlayback,
    /// 开始或恢复当前播放（允许从 `Stopped`、`Paused` 或 `Completed` 重新开始）。
    ResumePlayback,
    /// 跳过当前对白并切换至下一条对白（末尾时拦截报错）。
    SkipCurrentLine,
    /// 更新告警与对白过滤条件。
    SetFilter {
        /// 新过滤条件。
        filter: NarrativeMediaSubtitleFilter,
    },
}

/// 受控交互执行后输出的显式意图（供外层音频/叙事运行时消费）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NarrativeMediaSubtitleIntent {
    /// 主配音语言已切换。
    VoiceoverLocaleChanged {
        /// 切换前语言标签。
        previous_locale: String,
        /// 切换后语言标签。
        current_locale: String,
    },
    /// 副配音语言已变更。
    SecondaryVoiceoverLocaleChanged {
        /// 切换前语言标签。
        previous_locale: Option<String>,
        /// 切换后语言标签。
        current_locale: Option<String>,
    },
    /// 主字幕语言已切换。
    PrimarySubtitleLocaleChanged {
        /// 切换前语言标签。
        previous_locale: String,
        /// 切换后语言标签。
        current_locale: String,
    },
    /// 副字幕语言已变更。
    SecondarySubtitleLocaleChanged {
        /// 切换前语言标签。
        previous_locale: Option<String>,
        /// 切换后语言标签。
        current_locale: Option<String>,
    },
    /// 双语字幕开关已变更。
    BilingualSubtitlesToggled {
        /// 当前是否启用双语字幕。
        enabled: bool,
    },
    /// 无障碍偏好已更新。
    AccessibilityPrefsUpdated {
        /// 更新后的无障碍偏好。
        prefs: SubtitleAccessibilityPrefs,
    },
    /// 当前活跃对白已切换。
    LineSelected {
        /// 切换前对白键。
        previous_line_key: Option<String>,
        /// 切换后对白键。
        current_line_key: String,
    },
    /// 逻辑时间轴已推进。
    TimelineAdvanced {
        /// 当前对白键。
        line_key: String,
        /// 推进前播放头（整数毫秒）。
        previous_ms: u32,
        /// 推进后播放头（整数毫秒）。
        current_ms: u32,
        /// 推进后的传输状态。
        transport_state: PlaybackTransportState,
    },
    /// 逻辑时间轴已跳转。
    TimelineSeeked {
        /// 当前对白键。
        line_key: String,
        /// 跳转前播放头（整数毫秒）。
        previous_ms: u32,
        /// 跳转后播放头（整数毫秒）。
        current_ms: u32,
    },
    /// 回放已暂停。
    PlaybackPaused {
        /// 当前对白键。
        line_key: String,
        /// 暂停时的播放头（整数毫秒）。
        at_ms: u32,
    },
    /// 回放已开始或恢复。
    PlaybackResumed {
        /// 当前对白键。
        line_key: String,
        /// 恢复时的播放头（整数毫秒）。
        at_ms: u32,
    },
    /// 已跳过当前对白并切至下一条。
    LineSkipped {
        /// 被跳过的对白键。
        skipped_line_key: String,
        /// 新激活的对白键。
        next_line_key: String,
    },
    /// 视图过滤条件已更新。
    FilterUpdated,
}

/// 交互动作执行后的确定性回报（携带显式意图与最新视图快照）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeMediaSubtitleActionOutcome {
    /// 产出的显式交互意图。
    pub intent: NarrativeMediaSubtitleIntent,
    /// 操作完成后的最新确定性视图快照。
    pub view: NarrativeMediaSubtitleView,
}

/// 视图模型构建与受控交互过程中的结构化错误。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NarrativeMediaSubtitleError {
    /// 语言标签为空或非法。
    InvalidLocaleTag {
        /// 非法语言标签值。
        locale_tag: String,
    },
    /// 对白键为空。
    EmptyLineKey,
    /// 场景 ID 为空。
    EmptySceneId {
        /// 所属对白键。
        line_key: String,
    },
    /// 存在重复对白键。
    DuplicateLineKey {
        /// 重复对白键。
        line_key: String,
    },
    /// 同一对白内存在重复语言绑定。
    DuplicateBindingLocale {
        /// 所属对白键。
        line_key: String,
        /// 规范化后的重复语言标签。
        locale_tag: String,
    },
    /// 手动音频字幕同步偏移超出允许范围。
    SyncOffsetOutOfRange {
        /// 请求偏移值（整数毫秒）。
        offset_ms: i32,
        /// 允许绝对值上限（整数毫秒）。
        max_abs_ms: i32,
    },
    /// 当前无活跃对白。
    NoActiveLine,
    /// 目标对白不存在。
    LineNotFound {
        /// 目标对白键。
        line_key: String,
    },
    /// 当前传输状态不允许执行目标操作。
    InvalidTransportTransition {
        /// 当前传输状态。
        current_state: PlaybackTransportState,
        /// 触发失败的动作名称。
        action: &'static str,
    },
    /// 跳转位置超出当前对白有效总时长。
    SeekOutOfBounds {
        /// 目标跳转位置（整数毫秒）。
        position_ms: u32,
        /// 当前对白有效时长（整数毫秒）。
        duration_ms: u32,
    },
    /// 当前已位于最后一条对白，无法继续跳过。
    NoNextLineToSkip {
        /// 当前对白键。
        current_line_key: String,
    },
}

impl NarrativeMediaSubtitleError {
    /// 返回稳定的机器可读错误诊断码。
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InvalidLocaleTag { .. } => "E_UI_NARRATIVE_MEDIA_INVALID_LOCALE",
            Self::EmptyLineKey => "E_UI_NARRATIVE_MEDIA_EMPTY_LINE_KEY",
            Self::EmptySceneId { .. } => "E_UI_NARRATIVE_MEDIA_EMPTY_SCENE_ID",
            Self::DuplicateLineKey { .. } => "E_UI_NARRATIVE_MEDIA_DUPLICATE_LINE_KEY",
            Self::DuplicateBindingLocale { .. } => "E_UI_NARRATIVE_MEDIA_DUPLICATE_BINDING_LOCALE",
            Self::SyncOffsetOutOfRange { .. } => "E_UI_NARRATIVE_MEDIA_SYNC_OFFSET_OUT_OF_RANGE",
            Self::NoActiveLine => "E_UI_NARRATIVE_MEDIA_NO_ACTIVE_LINE",
            Self::LineNotFound { .. } => "E_UI_NARRATIVE_MEDIA_LINE_NOT_FOUND",
            Self::InvalidTransportTransition { .. } => {
                "E_UI_NARRATIVE_MEDIA_INVALID_TRANSPORT_TRANSITION"
            }
            Self::SeekOutOfBounds { .. } => "E_UI_NARRATIVE_MEDIA_SEEK_OUT_OF_BOUNDS",
            Self::NoNextLineToSkip { .. } => "E_UI_NARRATIVE_MEDIA_NO_NEXT_LINE",
        }
    }
}

impl fmt::Display for NarrativeMediaSubtitleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLocaleTag { locale_tag } => {
                write!(
                    f,
                    "E_UI_NARRATIVE_MEDIA_INVALID_LOCALE(locale_tag={locale_tag})"
                )
            }
            Self::EmptyLineKey => f.write_str("E_UI_NARRATIVE_MEDIA_EMPTY_LINE_KEY"),
            Self::EmptySceneId { line_key } => {
                write!(
                    f,
                    "E_UI_NARRATIVE_MEDIA_EMPTY_SCENE_ID(line_key={line_key})"
                )
            }
            Self::DuplicateLineKey { line_key } => write!(
                f,
                "E_UI_NARRATIVE_MEDIA_DUPLICATE_LINE_KEY(line_key={line_key})"
            ),
            Self::DuplicateBindingLocale {
                line_key,
                locale_tag,
            } => write!(
                f,
                "E_UI_NARRATIVE_MEDIA_DUPLICATE_BINDING_LOCALE(line_key={line_key}, locale_tag={locale_tag})"
            ),
            Self::SyncOffsetOutOfRange {
                offset_ms,
                max_abs_ms,
            } => write!(
                f,
                "E_UI_NARRATIVE_MEDIA_SYNC_OFFSET_OUT_OF_RANGE(offset_ms={offset_ms}, max_abs_ms={max_abs_ms})"
            ),
            Self::NoActiveLine => f.write_str("E_UI_NARRATIVE_MEDIA_NO_ACTIVE_LINE"),
            Self::LineNotFound { line_key } => {
                write!(
                    f,
                    "E_UI_NARRATIVE_MEDIA_LINE_NOT_FOUND(line_key={line_key})"
                )
            }
            Self::InvalidTransportTransition {
                current_state,
                action,
            } => write!(
                f,
                "E_UI_NARRATIVE_MEDIA_INVALID_TRANSPORT_TRANSITION(state={}, action={action})",
                current_state.as_str()
            ),
            Self::SeekOutOfBounds {
                position_ms,
                duration_ms,
            } => write!(
                f,
                "E_UI_NARRATIVE_MEDIA_SEEK_OUT_OF_BOUNDS(position_ms={position_ms}, duration_ms={duration_ms})"
            ),
            Self::NoNextLineToSkip { current_line_key } => write!(
                f,
                "E_UI_NARRATIVE_MEDIA_NO_NEXT_LINE(current_line_key={current_line_key})"
            ),
        }
    }
}

impl Error for NarrativeMediaSubtitleError {}

/// 严格 JSON / RON 编解码与往返校验错误。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NarrativeMediaSubtitleCodecError {
    /// 语法或词法解析失败。
    SyntaxError {
        /// 格式名称（`"json"` 或 `"ron"`）。
        format: &'static str,
        /// 错误字节偏移。
        offset: usize,
        /// 诊断码。
        code: &'static str,
    },
    /// 检测到未知字段（等价于 `#[serde(deny_unknown_fields)]`）。
    UnknownField {
        /// 格式名称。
        format: &'static str,
        /// 结构体上下文名。
        context: &'static str,
        /// 未知字段名。
        field: String,
    },
    /// 检测到重复字段。
    DuplicateField {
        /// 格式名称。
        format: &'static str,
        /// 结构体上下文名。
        context: &'static str,
        /// 重复字段名。
        field: String,
    },
    /// 缺少必选字段。
    MissingField {
        /// 格式名称。
        format: &'static str,
        /// 结构体上下文名。
        context: &'static str,
        /// 缺失字段名。
        field: &'static str,
    },
    /// 字段值或类型非法。
    InvalidValue {
        /// 格式名称。
        format: &'static str,
        /// 字段名。
        field: &'static str,
        /// 非法值表示。
        value: String,
    },
    /// `schema_version` 不受支持。
    UnsupportedSchemaVersion {
        /// 期望版本号。
        expected: u32,
        /// 实际版本号。
        actual: u32,
    },
    /// BLAKE3 指纹校验失败。
    DigestMismatch {
        /// 上下文标识。
        context: &'static str,
        /// 载荷中声明的十六进制摘要。
        declared_hex: String,
        /// 重新计算的十六进制摘要。
        computed_hex: String,
    },
}

impl fmt::Display for NarrativeMediaSubtitleCodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SyntaxError {
                format,
                offset,
                code,
            } => write!(f, "{code}(format={format}, offset={offset})"),
            Self::UnknownField {
                format,
                context,
                field,
            } => write!(
                f,
                "E_UI_NARRATIVE_MEDIA_CODEC_UNKNOWN_FIELD(format={format}, context={context}, field={field})"
            ),
            Self::DuplicateField {
                format,
                context,
                field,
            } => write!(
                f,
                "E_UI_NARRATIVE_MEDIA_CODEC_DUPLICATE_FIELD(format={format}, context={context}, field={field})"
            ),
            Self::MissingField {
                format,
                context,
                field,
            } => write!(
                f,
                "E_UI_NARRATIVE_MEDIA_CODEC_MISSING_FIELD(format={format}, context={context}, field={field})"
            ),
            Self::InvalidValue {
                format,
                field,
                value,
            } => write!(
                f,
                "E_UI_NARRATIVE_MEDIA_CODEC_INVALID_VALUE(format={format}, field={field}, value={value})"
            ),
            Self::UnsupportedSchemaVersion { expected, actual } => write!(
                f,
                "E_UI_NARRATIVE_MEDIA_CODEC_SCHEMA_VERSION(expected={expected}, actual={actual})"
            ),
            Self::DigestMismatch {
                context,
                declared_hex,
                computed_hex,
            } => write!(
                f,
                "E_UI_NARRATIVE_MEDIA_CODEC_DIGEST_MISMATCH(context={context}, declared={declared_hex}, computed={computed_hex})"
            ),
        }
    }
}

impl Error for NarrativeMediaSubtitleCodecError {}

#[derive(Debug, Clone, PartialEq, Eq)]
struct NormalizedBinding {
    locale_tag: String,
    origin_mount_id: String,
    voiceover_audio_path: Option<String>,
    voiceover_duration_ms: u32,
    subtitle_key: Option<String>,
    fallback_subtitle_text: Option<String>,
    subtitle_cues: Vec<NarrativeMediaSubtitleCueInput>,
    has_timeline_conflict: bool,
    timeline_conflict_detail: Option<String>,
    audio_sync_offset_ms: i32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct NormalizedLine {
    line_key: String,
    scene_id: String,
    speaker_id: Option<String>,
    speaker_label: Option<String>,
    sequence_index: u32,
    bindings: BTreeMap<String, NormalizedBinding>,
}

/// UI 层多语言叙事配音音轨与字幕同步回放视图模型。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeMediaSubtitleViewModel {
    default_locale: String,
    voiceover_locale: String,
    secondary_voiceover_locale: Option<String>,
    primary_subtitle_locale: String,
    secondary_subtitle_locale: Option<String>,
    bilingual_subtitles_enabled: bool,
    transport_state: PlaybackTransportState,
    active_line_key: Option<String>,
    playhead_ms: u32,
    accessibility: SubtitleAccessibilityPrefs,
    filter: NarrativeMediaSubtitleFilter,
    lines: BTreeMap<String, NormalizedLine>,
    ordered_line_keys: Vec<String>,
    view_revision: u64,
    pending_intents: Vec<NarrativeMediaSubtitleIntent>,
}

impl NarrativeMediaSubtitleViewModel {
    /// 从一组叙事对白输入构建规范化的确定性视图模型（跨输入顺序确定性）。
    pub fn from_lines(
        default_locale: &str,
        initial_locale: &str,
        inputs: &[NarrativePlaybackLineInput],
    ) -> Result<Self, NarrativeMediaSubtitleError> {
        let default_locale = normalize_required_locale(default_locale)?;
        let initial_locale = normalize_required_locale(initial_locale)?;

        let mut lines = BTreeMap::new();
        for raw in inputs {
            let line_key = raw.line_key.trim();
            if line_key.is_empty() {
                return Err(NarrativeMediaSubtitleError::EmptyLineKey);
            }
            let scene_id = raw.scene_id.trim();
            if scene_id.is_empty() {
                return Err(NarrativeMediaSubtitleError::EmptySceneId {
                    line_key: line_key.to_owned(),
                });
            }
            if lines.contains_key(line_key) {
                return Err(NarrativeMediaSubtitleError::DuplicateLineKey {
                    line_key: line_key.to_owned(),
                });
            }

            let mut bindings = BTreeMap::new();
            for raw_binding in &raw.bindings {
                let locale_tag = normalize_required_locale(&raw_binding.locale_tag)?;
                if bindings.contains_key(&locale_tag) {
                    return Err(NarrativeMediaSubtitleError::DuplicateBindingLocale {
                        line_key: line_key.to_owned(),
                        locale_tag,
                    });
                }

                let (has_timeline_conflict, timeline_conflict_detail) =
                    detect_cue_timeline_conflict(
                        &raw_binding.subtitle_cues,
                        raw_binding.voiceover_duration_ms,
                    );

                let mut sorted_cues = raw_binding.subtitle_cues.clone();
                sorted_cues.sort_by(|a, b| {
                    a.start_ms
                        .cmp(&b.start_ms)
                        .then_with(|| a.end_ms.cmp(&b.end_ms))
                        .then_with(|| a.subtitle_key.cmp(&b.subtitle_key))
                        .then_with(|| a.text.cmp(&b.text))
                });

                bindings.insert(
                    locale_tag.clone(),
                    NormalizedBinding {
                        locale_tag,
                        origin_mount_id: raw_binding.origin_mount_id.trim().to_owned(),
                        voiceover_audio_path: raw_binding
                            .voiceover_audio_path
                            .as_deref()
                            .map(str::trim)
                            .filter(|p| !p.is_empty())
                            .map(str::to_owned),
                        voiceover_duration_ms: raw_binding.voiceover_duration_ms,
                        subtitle_key: raw_binding
                            .subtitle_key
                            .as_deref()
                            .map(str::trim)
                            .filter(|k| !k.is_empty())
                            .map(str::to_owned),
                        fallback_subtitle_text: raw_binding.fallback_subtitle_text.clone(),
                        subtitle_cues: sorted_cues,
                        has_timeline_conflict,
                        timeline_conflict_detail,
                        audio_sync_offset_ms: raw_binding.audio_sync_offset_ms,
                    },
                );
            }

            lines.insert(
                line_key.to_owned(),
                NormalizedLine {
                    line_key: line_key.to_owned(),
                    scene_id: scene_id.to_owned(),
                    speaker_id: raw
                        .speaker_id
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned),
                    speaker_label: raw.speaker_label.clone(),
                    sequence_index: raw.sequence_index,
                    bindings,
                },
            );
        }

        let mut ordered: Vec<(&String, u32)> =
            lines.iter().map(|(k, v)| (k, v.sequence_index)).collect();
        ordered.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(b.0)));
        let ordered_line_keys: Vec<String> = ordered.into_iter().map(|(k, _)| k.clone()).collect();
        let active_line_key = ordered_line_keys.first().cloned();

        Ok(Self {
            default_locale,
            voiceover_locale: initial_locale.clone(),
            secondary_voiceover_locale: None,
            primary_subtitle_locale: initial_locale,
            secondary_subtitle_locale: None,
            bilingual_subtitles_enabled: false,
            transport_state: PlaybackTransportState::Stopped,
            active_line_key,
            playhead_ms: 0,
            accessibility: SubtitleAccessibilityPrefs::default(),
            filter: NarrativeMediaSubtitleFilter::default(),
            lines,
            ordered_line_keys,
            view_revision: 0,
            pending_intents: Vec::new(),
        })
    }

    /// 返回对白总数。
    #[must_use]
    pub fn line_count(&self) -> usize {
        self.lines.len()
    }

    /// 若未加载任何对白，返回 `true`。
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.lines.is_empty()
    }

    /// 返回当前视图修订号。
    #[must_use]
    pub const fn view_revision(&self) -> u64 {
        self.view_revision
    }

    /// 返回当前逻辑播放头位置（整数毫秒）。
    #[must_use]
    pub const fn playhead_ms(&self) -> u32 {
        self.playhead_ms
    }

    /// 返回当前传输状态。
    #[must_use]
    pub const fn transport_state(&self) -> PlaybackTransportState {
        self.transport_state
    }

    /// 返回当前活跃对白键。
    #[must_use]
    pub fn active_line_key(&self) -> Option<&str> {
        self.active_line_key.as_deref()
    }

    /// 返回当前无障碍偏好配置。
    #[must_use]
    pub const fn accessibility(&self) -> &SubtitleAccessibilityPrefs {
        &self.accessibility
    }

    /// 返回当前激活的过滤条件。
    #[must_use]
    pub const fn filter(&self) -> &NarrativeMediaSubtitleFilter {
        &self.filter
    }

    /// 返回待宿主消费的受控意图队列只读切片。
    #[must_use]
    pub fn pending_intents(&self) -> &[NarrativeMediaSubtitleIntent] {
        &self.pending_intents
    }

    /// 取出并清空待宿主消费的受控意图队列。
    pub fn drain_pending_intents(&mut self) -> Vec<NarrativeMediaSubtitleIntent> {
        std::mem::take(&mut self.pending_intents)
    }

    /// 纯值不可变风格执行交互动作：返回迁移后的新状态实例与结果，不修改原实例。
    pub fn with_action(
        &self,
        action: NarrativeMediaSubtitleAction,
    ) -> Result<(Self, NarrativeMediaSubtitleActionOutcome), NarrativeMediaSubtitleError> {
        let mut next = self.clone();
        let outcome = next.dispatch(action)?;
        Ok((next, outcome))
    }

    /// 执行受控交互动作，更新确定性内存视图状态并返回显式意图与最新快照。
    pub fn dispatch(
        &mut self,
        action: NarrativeMediaSubtitleAction,
    ) -> Result<NarrativeMediaSubtitleActionOutcome, NarrativeMediaSubtitleError> {
        let intent = match action {
            NarrativeMediaSubtitleAction::SetVoiceoverLocale { locale_tag } => {
                let normalized = normalize_required_locale(&locale_tag)?;
                let previous_locale = self.voiceover_locale.clone();
                if self.voiceover_locale != normalized {
                    self.voiceover_locale = normalized.clone();
                    self.clamp_playhead_to_active_duration();
                    self.view_revision = self.view_revision.saturating_add(1);
                }
                let intent = NarrativeMediaSubtitleIntent::VoiceoverLocaleChanged {
                    previous_locale,
                    current_locale: normalized,
                };
                self.pending_intents.push(intent.clone());
                intent
            }
            NarrativeMediaSubtitleAction::SetSecondaryVoiceoverLocale { locale_tag } => {
                let normalized = match locale_tag {
                    Some(tag) => Some(normalize_required_locale(&tag)?),
                    None => None,
                };
                let previous_locale = self.secondary_voiceover_locale.clone();
                if self.secondary_voiceover_locale != normalized {
                    self.secondary_voiceover_locale = normalized.clone();
                    self.view_revision = self.view_revision.saturating_add(1);
                }
                let intent = NarrativeMediaSubtitleIntent::SecondaryVoiceoverLocaleChanged {
                    previous_locale,
                    current_locale: normalized,
                };
                self.pending_intents.push(intent.clone());
                intent
            }
            NarrativeMediaSubtitleAction::SetPrimarySubtitleLocale { locale_tag } => {
                let normalized = normalize_required_locale(&locale_tag)?;
                let previous_locale = self.primary_subtitle_locale.clone();
                if self.primary_subtitle_locale != normalized {
                    self.primary_subtitle_locale = normalized.clone();
                    self.clamp_playhead_to_active_duration();
                    self.view_revision = self.view_revision.saturating_add(1);
                }
                let intent = NarrativeMediaSubtitleIntent::PrimarySubtitleLocaleChanged {
                    previous_locale,
                    current_locale: normalized,
                };
                self.pending_intents.push(intent.clone());
                intent
            }
            NarrativeMediaSubtitleAction::SetSecondarySubtitleLocale { locale_tag } => {
                let normalized = match locale_tag {
                    Some(tag) => Some(normalize_required_locale(&tag)?),
                    None => None,
                };
                let previous_locale = self.secondary_subtitle_locale.clone();
                if self.secondary_subtitle_locale != normalized {
                    self.secondary_subtitle_locale = normalized.clone();
                    self.view_revision = self.view_revision.saturating_add(1);
                }
                let intent = NarrativeMediaSubtitleIntent::SecondarySubtitleLocaleChanged {
                    previous_locale,
                    current_locale: normalized,
                };
                self.pending_intents.push(intent.clone());
                intent
            }
            NarrativeMediaSubtitleAction::SetBilingualSubtitlesEnabled { enabled } => {
                if self.bilingual_subtitles_enabled != enabled {
                    self.bilingual_subtitles_enabled = enabled;
                    self.view_revision = self.view_revision.saturating_add(1);
                }
                let intent = NarrativeMediaSubtitleIntent::BilingualSubtitlesToggled { enabled };
                self.pending_intents.push(intent.clone());
                intent
            }
            NarrativeMediaSubtitleAction::UpdateAccessibilityPrefs { prefs } => {
                prefs.validate()?;
                if self.accessibility != prefs {
                    self.accessibility = prefs;
                    self.view_revision = self.view_revision.saturating_add(1);
                }
                let intent = NarrativeMediaSubtitleIntent::AccessibilityPrefsUpdated { prefs };
                self.pending_intents.push(intent.clone());
                intent
            }
            NarrativeMediaSubtitleAction::SelectLine { line_key } => {
                let trimmed = line_key.trim();
                if !self.lines.contains_key(trimmed) {
                    return Err(NarrativeMediaSubtitleError::LineNotFound {
                        line_key: trimmed.to_owned(),
                    });
                }
                let previous_line_key = self.active_line_key.clone();
                self.active_line_key = Some(trimmed.to_owned());
                self.playhead_ms = 0;
                self.transport_state = PlaybackTransportState::Stopped;
                self.view_revision = self.view_revision.saturating_add(1);
                let intent = NarrativeMediaSubtitleIntent::LineSelected {
                    previous_line_key,
                    current_line_key: trimmed.to_owned(),
                };
                self.pending_intents.push(intent.clone());
                intent
            }
            NarrativeMediaSubtitleAction::AdvanceTimeline { delta_ms } => {
                let line_key = self.require_active_line_key()?.to_owned();
                if !matches!(self.transport_state, PlaybackTransportState::Playing) {
                    return Err(NarrativeMediaSubtitleError::InvalidTransportTransition {
                        current_state: self.transport_state,
                        action: "advance_timeline",
                    });
                }
                let duration_ms = self.effective_line_duration_ms(&line_key);
                let previous_ms = self.playhead_ms;
                let next_ms = previous_ms.saturating_add(delta_ms);
                if duration_ms > 0 && next_ms >= duration_ms {
                    self.playhead_ms = duration_ms;
                    self.transport_state = PlaybackTransportState::Completed;
                } else {
                    self.playhead_ms = next_ms;
                }
                self.view_revision = self.view_revision.saturating_add(1);
                let intent = NarrativeMediaSubtitleIntent::TimelineAdvanced {
                    line_key,
                    previous_ms,
                    current_ms: self.playhead_ms,
                    transport_state: self.transport_state,
                };
                self.pending_intents.push(intent.clone());
                intent
            }
            NarrativeMediaSubtitleAction::SeekTimeline { position_ms } => {
                let line_key = self.require_active_line_key()?.to_owned();
                let duration_ms = self.effective_line_duration_ms(&line_key);
                if position_ms > duration_ms {
                    return Err(NarrativeMediaSubtitleError::SeekOutOfBounds {
                        position_ms,
                        duration_ms,
                    });
                }
                let previous_ms = self.playhead_ms;
                self.playhead_ms = position_ms;
                if matches!(self.transport_state, PlaybackTransportState::Completed)
                    && position_ms < duration_ms
                {
                    self.transport_state = PlaybackTransportState::Paused;
                }
                self.view_revision = self.view_revision.saturating_add(1);
                let intent = NarrativeMediaSubtitleIntent::TimelineSeeked {
                    line_key,
                    previous_ms,
                    current_ms: position_ms,
                };
                self.pending_intents.push(intent.clone());
                intent
            }
            NarrativeMediaSubtitleAction::PausePlayback => {
                let line_key = self.require_active_line_key()?.to_owned();
                if !matches!(self.transport_state, PlaybackTransportState::Playing) {
                    return Err(NarrativeMediaSubtitleError::InvalidTransportTransition {
                        current_state: self.transport_state,
                        action: "pause_playback",
                    });
                }
                self.transport_state = PlaybackTransportState::Paused;
                self.view_revision = self.view_revision.saturating_add(1);
                let intent = NarrativeMediaSubtitleIntent::PlaybackPaused {
                    line_key,
                    at_ms: self.playhead_ms,
                };
                self.pending_intents.push(intent.clone());
                intent
            }
            NarrativeMediaSubtitleAction::ResumePlayback => {
                let line_key = self.require_active_line_key()?.to_owned();
                if matches!(self.transport_state, PlaybackTransportState::Playing) {
                    return Err(NarrativeMediaSubtitleError::InvalidTransportTransition {
                        current_state: self.transport_state,
                        action: "resume_playback",
                    });
                }
                if matches!(self.transport_state, PlaybackTransportState::Completed) {
                    self.playhead_ms = 0;
                }
                self.transport_state = PlaybackTransportState::Playing;
                self.view_revision = self.view_revision.saturating_add(1);
                let intent = NarrativeMediaSubtitleIntent::PlaybackResumed {
                    line_key,
                    at_ms: self.playhead_ms,
                };
                self.pending_intents.push(intent.clone());
                intent
            }
            NarrativeMediaSubtitleAction::SkipCurrentLine => {
                let current_key = self.require_active_line_key()?.to_owned();
                let pos = self
                    .ordered_line_keys
                    .iter()
                    .position(|k| k == &current_key)
                    .ok_or(NarrativeMediaSubtitleError::NoActiveLine)?;
                let Some(next_key) = self.ordered_line_keys.get(pos + 1).cloned() else {
                    return Err(NarrativeMediaSubtitleError::NoNextLineToSkip {
                        current_line_key: current_key,
                    });
                };
                self.active_line_key = Some(next_key.clone());
                self.playhead_ms = 0;
                self.transport_state = PlaybackTransportState::Playing;
                self.view_revision = self.view_revision.saturating_add(1);
                let intent = NarrativeMediaSubtitleIntent::LineSkipped {
                    skipped_line_key: current_key,
                    next_line_key: next_key,
                };
                self.pending_intents.push(intent.clone());
                intent
            }
            NarrativeMediaSubtitleAction::SetFilter { filter } => {
                if self.filter != filter {
                    self.filter = filter;
                    self.view_revision = self.view_revision.saturating_add(1);
                }
                NarrativeMediaSubtitleIntent::FilterUpdated
            }
        };

        let view = self.project_view();
        Ok(NarrativeMediaSubtitleActionOutcome { intent, view })
    }

    /// 投影当前配音音轨与字幕同步回放的不可变确定性视图快照。
    #[must_use]
    pub fn project_view(&self) -> NarrativeMediaSubtitleView {
        let keyword_lower = self.filter.keyword.trim().to_ascii_lowercase();
        let mut all_alerts = Vec::new();
        let mut line_summaries = Vec::with_capacity(self.ordered_line_keys.len());

        for line_key in &self.ordered_line_keys {
            let Some(line) = self.lines.get(line_key) else {
                continue;
            };
            let eval = self.evaluate_line(line, 0);
            let is_active = self.active_line_key.as_deref() == Some(line.line_key.as_str());
            let alert_count = u32::try_from(eval.alerts.len()).unwrap_or(u32::MAX);

            let mut summary = NarrativeMediaLineSummaryView {
                line_key: line.line_key.clone(),
                scene_id: line.scene_id.clone(),
                speaker_id: line.speaker_id.clone(),
                sequence_index: line.sequence_index,
                is_active,
                duration_ms: eval.duration_ms,
                primary_voiceover_status: eval.primary_voiceover.match_status,
                secondary_voiceover_status: eval
                    .secondary_voiceover
                    .as_ref()
                    .map(|v| v.match_status),
                primary_subtitle_status: eval.primary_subtitle.match_status,
                secondary_subtitle_status: eval.secondary_subtitle.as_ref().map(|s| s.match_status),
                has_timeline_conflict: eval.has_timeline_conflict,
                has_sync_drift_warning: eval.sync_drift_warning,
                alert_count,
                line_digest_blake3: [0u8; 32],
            };
            summary.line_digest_blake3 = compute_line_summary_digest(&summary);

            let line_matches =
                line_summary_matches_filter(&summary, &eval.alerts, &self.filter, &keyword_lower);
            all_alerts.extend(eval.alerts);
            if line_matches {
                line_summaries.push(summary);
            }
        }

        all_alerts.sort_by(|a, b| {
            b.severity
                .cmp(&a.severity)
                .then_with(|| a.kind.discriminant().cmp(&b.kind.discriminant()))
                .then_with(|| a.line_key.cmp(&b.line_key))
                .then_with(|| a.locale_tag.cmp(&b.locale_tag))
                .then_with(|| a.code.cmp(&b.code))
                .then_with(|| a.detail.cmp(&b.detail))
        });

        let total_alert_count = u32::try_from(all_alerts.len()).unwrap_or(u32::MAX);
        let visible_alerts: Vec<MediaSubtitleAlertView> = all_alerts
            .into_iter()
            .filter(|alert| alert_matches_filter(alert, &self.filter, &keyword_lower))
            .collect();
        let visible_alert_count = u32::try_from(visible_alerts.len()).unwrap_or(u32::MAX);

        let active_playback = self
            .active_line_key
            .as_deref()
            .and_then(|key| self.lines.get(key))
            .map(|line| {
                let eval = self.evaluate_line(line, self.playhead_ms);
                let progress_permille =
                    compute_progress_permille(self.playhead_ms, eval.duration_ms);
                ActivePlaybackProjection {
                    line_key: line.line_key.clone(),
                    scene_id: line.scene_id.clone(),
                    speaker_id: line.speaker_id.clone(),
                    speaker_label: line.speaker_label.clone(),
                    duration_ms: eval.duration_ms,
                    playhead_ms: self.playhead_ms,
                    progress_permille,
                    primary_voiceover: eval.primary_voiceover,
                    secondary_voiceover: eval.secondary_voiceover,
                    primary_subtitle: eval.primary_subtitle,
                    secondary_subtitle: eval.secondary_subtitle,
                    effective_sync_offset_ms: eval.effective_sync_offset_ms,
                    sync_drift_warning: eval.sync_drift_warning,
                }
            });

        let total_line_count = u32::try_from(self.lines.len()).unwrap_or(u32::MAX);
        let visible_line_count = u32::try_from(line_summaries.len()).unwrap_or(u32::MAX);

        let mut view = NarrativeMediaSubtitleView {
            schema_version: NARRATIVE_MEDIA_SUBTITLE_VIEW_SCHEMA_VERSION,
            view_revision: self.view_revision,
            default_locale: self.default_locale.clone(),
            voiceover_locale: self.voiceover_locale.clone(),
            secondary_voiceover_locale: self.secondary_voiceover_locale.clone(),
            primary_subtitle_locale: self.primary_subtitle_locale.clone(),
            secondary_subtitle_locale: self.secondary_subtitle_locale.clone(),
            bilingual_subtitles_enabled: self.bilingual_subtitles_enabled,
            transport_state: self.transport_state,
            active_line_key: self.active_line_key.clone(),
            playhead_ms: self.playhead_ms,
            accessibility: self.accessibility,
            filter: self.filter.clone(),
            active_playback,
            lines: line_summaries,
            total_line_count,
            visible_line_count,
            alerts: visible_alerts,
            total_alert_count,
            visible_alert_count,
            digest_blake3: [0u8; 32],
        };
        view.digest_blake3 = compute_view_digest(&view);
        view
    }

    /// 计算内部状态的确定性域隔离 BLAKE3 指纹。
    #[must_use]
    pub fn state_digest_blake3(&self) -> [u8; 32] {
        let mut h = Blake3Hasher::new();
        h.write_str(NARRATIVE_MEDIA_SUBTITLE_STATE_DIGEST_DOMAIN);
        h.write_u32(NARRATIVE_MEDIA_SUBTITLE_VIEW_SCHEMA_VERSION);
        h.write_u64(self.view_revision);
        h.write_str(&self.default_locale);
        h.write_str(&self.voiceover_locale);
        write_opt_str_hash(&mut h, self.secondary_voiceover_locale.as_deref());
        h.write_str(&self.primary_subtitle_locale);
        write_opt_str_hash(&mut h, self.secondary_subtitle_locale.as_deref());
        h.write_bool(self.bilingual_subtitles_enabled);
        h.write_u32(self.transport_state.discriminant());
        write_opt_str_hash(&mut h, self.active_line_key.as_deref());
        h.write_u32(self.playhead_ms);
        write_accessibility_hash(&mut h, &self.accessibility);
        write_filter_hash(&mut h, &self.filter);

        h.write_u64(self.ordered_line_keys.len() as u64);
        for key in &self.ordered_line_keys {
            if let Some(line) = self.lines.get(key) {
                h.write_str(&line.line_key);
                h.write_str(&line.scene_id);
                write_opt_str_hash(&mut h, line.speaker_id.as_deref());
                write_opt_str_hash(&mut h, line.speaker_label.as_deref());
                h.write_u32(line.sequence_index);
                h.write_u64(line.bindings.len() as u64);
                for binding in line.bindings.values() {
                    h.write_str(&binding.locale_tag);
                    h.write_str(&binding.origin_mount_id);
                    write_opt_str_hash(&mut h, binding.voiceover_audio_path.as_deref());
                    h.write_u32(binding.voiceover_duration_ms);
                    write_opt_str_hash(&mut h, binding.subtitle_key.as_deref());
                    write_opt_str_hash(&mut h, binding.fallback_subtitle_text.as_deref());
                    h.write_bool(binding.has_timeline_conflict);
                    h.write_i32(binding.audio_sync_offset_ms);
                    h.write_u64(binding.subtitle_cues.len() as u64);
                    for cue in &binding.subtitle_cues {
                        h.write_u32(cue.start_ms);
                        h.write_u32(cue.end_ms);
                        h.write_str(&cue.subtitle_key);
                        h.write_str(&cue.text);
                    }
                }
            }
        }
        h.finalize()
    }

    /// 返回内部状态指纹的 64 位小写十六进制字符串。
    #[must_use]
    pub fn state_digest_hex(&self) -> String {
        hash_to_hex(&self.state_digest_blake3())
    }

    /// 复用缓冲区 `out` 写入内部状态指纹的 64 位小写十六进制字符串。
    pub fn state_digest_hex_into(&self, out: &mut String) {
        let digest = self.state_digest_blake3();
        write_hex_32_into(out, &digest);
    }

    fn require_active_line_key(&self) -> Result<&str, NarrativeMediaSubtitleError> {
        self.active_line_key
            .as_deref()
            .ok_or(NarrativeMediaSubtitleError::NoActiveLine)
    }

    fn effective_line_duration_ms(&self, line_key: &str) -> u32 {
        let Some(line) = self.lines.get(line_key) else {
            return 0;
        };
        self.evaluate_line(line, 0).duration_ms
    }

    fn clamp_playhead_to_active_duration(&mut self) {
        if let Some(key) = self.active_line_key.clone() {
            let duration_ms = self.effective_line_duration_ms(&key);
            if self.playhead_ms > duration_ms {
                self.playhead_ms = duration_ms;
            }
        }
    }

    fn evaluate_line(&self, line: &NormalizedLine, playhead_ms: u32) -> LineEvaluation {
        let mut alerts = Vec::new();

        let (primary_voiceover, primary_vo_offset_ms) = resolve_voiceover_track(
            line,
            &self.voiceover_locale,
            &self.default_locale,
            false,
            &mut alerts,
        );

        let secondary_voiceover = self.secondary_voiceover_locale.as_deref().map(|sec_loc| {
            let (proj, _) =
                resolve_voiceover_track(line, sec_loc, &self.default_locale, true, &mut alerts);
            proj
        });

        let effective_sync_offset_ms =
            primary_vo_offset_ms.saturating_add(self.accessibility.manual_sync_offset_ms);
        let sync_drift_warning = effective_sync_offset_ms.unsigned_abs()
            > self.accessibility.sync_drift_warn_threshold_ms;
        if sync_drift_warning {
            alerts.push(MediaSubtitleAlertView {
                kind: MediaSubtitleAlertKind::AudioSubtitleSyncDrift,
                severity: MediaSubtitleAlertKind::AudioSubtitleSyncDrift.severity(),
                code: MediaSubtitleAlertKind::AudioSubtitleSyncDrift
                    .code()
                    .to_owned(),
                line_key: line.line_key.clone(),
                locale_tag: self.primary_subtitle_locale.clone(),
                detail: format!(
                    "offset_ms={effective_sync_offset_ms},threshold_ms={}",
                    self.accessibility.sync_drift_warn_threshold_ms
                ),
            });
        }

        let subtitle_query_ms =
            apply_sync_offset_to_playhead(playhead_ms, effective_sync_offset_ms);

        let (primary_subtitle, primary_sub_max_end_ms) = resolve_subtitle_track(
            line,
            &self.primary_subtitle_locale,
            &self.default_locale,
            subtitle_query_ms,
            self.accessibility.direction_hint,
            primary_voiceover.duration_ms,
            &mut alerts,
        );

        let (secondary_subtitle, secondary_sub_max_end_ms) = if self.bilingual_subtitles_enabled {
            match self.secondary_subtitle_locale.as_deref() {
                Some(sec_loc) => {
                    let (proj, max_end) = resolve_subtitle_track(
                        line,
                        sec_loc,
                        &self.default_locale,
                        subtitle_query_ms,
                        self.accessibility.direction_hint,
                        primary_voiceover.duration_ms,
                        &mut alerts,
                    );
                    (Some(proj), max_end)
                }
                None => (None, 0),
            }
        } else {
            (None, 0)
        };

        let duration_ms = primary_voiceover
            .duration_ms
            .max(primary_sub_max_end_ms)
            .max(secondary_sub_max_end_ms);

        let has_timeline_conflict = primary_subtitle.has_timeline_conflict
            || secondary_subtitle
                .as_ref()
                .is_some_and(|s| s.has_timeline_conflict);

        LineEvaluation {
            duration_ms,
            primary_voiceover,
            secondary_voiceover,
            primary_subtitle,
            secondary_subtitle,
            effective_sync_offset_ms,
            sync_drift_warning,
            has_timeline_conflict,
            alerts,
        }
    }
}

struct LineEvaluation {
    duration_ms: u32,
    primary_voiceover: VoiceoverTrackProjection,
    secondary_voiceover: Option<VoiceoverTrackProjection>,
    primary_subtitle: SubtitleTrackProjection,
    secondary_subtitle: Option<SubtitleTrackProjection>,
    effective_sync_offset_ms: i32,
    sync_drift_warning: bool,
    has_timeline_conflict: bool,
    alerts: Vec<MediaSubtitleAlertView>,
}

fn normalize_required_locale(raw: &str) -> Result<String, NarrativeMediaSubtitleError> {
    let normalized = normalize_locale_tag_canonical(raw);
    if normalized.is_empty()
        || !normalized
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return Err(NarrativeMediaSubtitleError::InvalidLocaleTag {
            locale_tag: raw.to_owned(),
        });
    }
    Ok(normalized)
}

fn build_fallback_chain(requested: &str, default_locale: &str) -> Vec<String> {
    let mut chain = Vec::new();
    let mut push_unique = |candidate: String| {
        if !candidate.is_empty() && !chain.iter().any(|existing| existing == &candidate) {
            chain.push(candidate);
        }
    };

    let parts: Vec<&str> = requested.split('-').collect();
    for len in (1..=parts.len()).rev() {
        push_unique(parts[..len].join("-"));
    }
    push_unique(default_locale.to_owned());
    let default_parts: Vec<&str> = default_locale.split('-').collect();
    for len in (1..default_parts.len()).rev() {
        push_unique(default_parts[..len].join("-"));
    }
    chain
}

fn detect_cue_timeline_conflict(
    cues: &[NarrativeMediaSubtitleCueInput],
    voiceover_duration_ms: u32,
) -> (bool, Option<String>) {
    let mut prev_end: Option<u32> = None;
    for (idx, cue) in cues.iter().enumerate() {
        if cue.start_ms >= cue.end_ms {
            return (
                true,
                Some(format!(
                    "invalid_cue_range:cue={idx},start_ms={},end_ms={}",
                    cue.start_ms, cue.end_ms
                )),
            );
        }
        if let Some(prev) = prev_end
            && cue.start_ms < prev
        {
            return (
                true,
                Some(format!(
                    "overlapping_or_non_monotonic:cue={idx},start_ms={},prev_end_ms={prev}",
                    cue.start_ms
                )),
            );
        }
        if voiceover_duration_ms > 0 && cue.end_ms > voiceover_duration_ms {
            return (
                true,
                Some(format!(
                    "cue_exceeds_audio_duration:cue={idx},end_ms={},duration_ms={voiceover_duration_ms}",
                    cue.end_ms
                )),
            );
        }
        prev_end = Some(cue.end_ms);
    }
    (false, None)
}

fn apply_sync_offset_to_playhead(playhead_ms: u32, offset_ms: i32) -> u32 {
    if offset_ms >= 0 {
        playhead_ms.saturating_add(offset_ms.unsigned_abs())
    } else {
        playhead_ms.saturating_sub(offset_ms.unsigned_abs())
    }
}

fn resolve_voiceover_track(
    line: &NormalizedLine,
    requested_locale: &str,
    default_locale: &str,
    is_secondary: bool,
    alerts: &mut Vec<MediaSubtitleAlertView>,
) -> (VoiceoverTrackProjection, i32) {
    let chain = build_fallback_chain(requested_locale, default_locale);
    for (depth, candidate) in chain.iter().enumerate() {
        if let Some(binding) = line.bindings.get(candidate)
            && let Some(audio_path) = &binding.voiceover_audio_path
        {
            let depth_u8 = u8::try_from(depth).unwrap_or(u8::MAX);
            let match_status = if depth == 0 {
                TrackMatchStatus::Exact
            } else {
                TrackMatchStatus::FallbackChain
            };
            if matches!(match_status, TrackMatchStatus::FallbackChain) {
                alerts.push(MediaSubtitleAlertView {
                    kind: MediaSubtitleAlertKind::VoiceoverFallbackDegraded,
                    severity: MediaSubtitleAlertKind::VoiceoverFallbackDegraded.severity(),
                    code: MediaSubtitleAlertKind::VoiceoverFallbackDegraded
                        .code()
                        .to_owned(),
                    line_key: line.line_key.clone(),
                    locale_tag: requested_locale.to_owned(),
                    detail: format!(
                        "matched_locale={candidate},depth={depth_u8},secondary={is_secondary}"
                    ),
                });
            }
            return (
                VoiceoverTrackProjection {
                    requested_locale: requested_locale.to_owned(),
                    matched_locale: Some(candidate.clone()),
                    origin_mount_id: Some(binding.origin_mount_id.clone()),
                    audio_path: Some(audio_path.clone()),
                    duration_ms: binding.voiceover_duration_ms,
                    match_status,
                    fallback_depth: Some(depth_u8),
                    muted_missing_badge: false,
                },
                binding.audio_sync_offset_ms,
            );
        }
    }

    let missing_kind = if is_secondary {
        MediaSubtitleAlertKind::SecondaryVoiceoverMissing
    } else {
        MediaSubtitleAlertKind::MissingVoiceover
    };
    alerts.push(MediaSubtitleAlertView {
        kind: missing_kind,
        severity: missing_kind.severity(),
        code: missing_kind.code().to_owned(),
        line_key: line.line_key.clone(),
        locale_tag: requested_locale.to_owned(),
        detail: format!("fallback_chain_exhausted:secondary={is_secondary}"),
    });

    (
        VoiceoverTrackProjection {
            requested_locale: requested_locale.to_owned(),
            matched_locale: None,
            origin_mount_id: None,
            audio_path: None,
            duration_ms: 0,
            match_status: TrackMatchStatus::MissingMuted,
            fallback_depth: None,
            muted_missing_badge: true,
        },
        0,
    )
}

fn resolve_subtitle_track(
    line: &NormalizedLine,
    requested_locale: &str,
    default_locale: &str,
    query_ms: u32,
    direction_hint: TextDirection,
    fallback_duration_ms: u32,
    alerts: &mut Vec<MediaSubtitleAlertView>,
) -> (SubtitleTrackProjection, u32) {
    let chain = build_fallback_chain(requested_locale, default_locale);
    for (depth, candidate) in chain.iter().enumerate() {
        if let Some(binding) = line.bindings.get(candidate) {
            let has_cues = !binding.subtitle_cues.is_empty();
            let has_fallback_text =
                binding.subtitle_key.is_some() || binding.fallback_subtitle_text.is_some();
            if !has_cues && !has_fallback_text {
                continue;
            }

            let depth_u8 = u8::try_from(depth).unwrap_or(u8::MAX);
            let match_status = if depth == 0 {
                TrackMatchStatus::Exact
            } else {
                TrackMatchStatus::FallbackChain
            };
            if matches!(match_status, TrackMatchStatus::FallbackChain) {
                alerts.push(MediaSubtitleAlertView {
                    kind: MediaSubtitleAlertKind::SubtitleFallbackDegraded,
                    severity: MediaSubtitleAlertKind::SubtitleFallbackDegraded.severity(),
                    code: MediaSubtitleAlertKind::SubtitleFallbackDegraded
                        .code()
                        .to_owned(),
                    line_key: line.line_key.clone(),
                    locale_tag: requested_locale.to_owned(),
                    detail: format!("matched_locale={candidate},depth={depth_u8}"),
                });
            }

            if binding.has_timeline_conflict {
                alerts.push(MediaSubtitleAlertView {
                    kind: MediaSubtitleAlertKind::TimelineCueConflict,
                    severity: MediaSubtitleAlertKind::TimelineCueConflict.severity(),
                    code: MediaSubtitleAlertKind::TimelineCueConflict
                        .code()
                        .to_owned(),
                    line_key: line.line_key.clone(),
                    locale_tag: candidate.clone(),
                    detail: binding
                        .timeline_conflict_detail
                        .clone()
                        .unwrap_or_else(|| "timeline_conflict".to_owned()),
                });
            }

            let (active_cue, total_cue_count, max_end_ms, sample_text) = if has_cues {
                let max_end = binding
                    .subtitle_cues
                    .iter()
                    .map(|c| c.end_ms)
                    .max()
                    .unwrap_or(0);
                let found = binding
                    .subtitle_cues
                    .iter()
                    .enumerate()
                    .find(|(_, cue)| {
                        cue.start_ms < cue.end_ms
                            && query_ms >= cue.start_ms
                            && query_ms < cue.end_ms
                    })
                    .map(|(idx, cue)| ActiveSubtitleCueView {
                        cue_index: u32::try_from(idx).unwrap_or(u32::MAX),
                        start_ms: cue.start_ms,
                        end_ms: cue.end_ms,
                        subtitle_key: cue.subtitle_key.clone(),
                        text: cue.text.clone(),
                        resolved_direction: resolve_text_direction(
                            candidate,
                            &cue.text,
                            direction_hint,
                        ),
                    });
                let first_text = binding
                    .subtitle_cues
                    .first()
                    .map_or("", |c| c.text.as_str());
                (
                    found,
                    u32::try_from(binding.subtitle_cues.len()).unwrap_or(u32::MAX),
                    max_end,
                    first_text,
                )
            } else {
                let end_ms = binding.voiceover_duration_ms.max(fallback_duration_ms);
                let key = binding
                    .subtitle_key
                    .clone()
                    .unwrap_or_else(|| line.line_key.clone());
                let text = binding
                    .fallback_subtitle_text
                    .clone()
                    .unwrap_or_else(|| key.clone());
                let active = if end_ms == 0 || query_ms < end_ms {
                    Some(ActiveSubtitleCueView {
                        cue_index: 0,
                        start_ms: 0,
                        end_ms,
                        subtitle_key: key,
                        text: text.clone(),
                        resolved_direction: resolve_text_direction(
                            candidate,
                            &text,
                            direction_hint,
                        ),
                    })
                } else {
                    None
                };
                (
                    active,
                    1,
                    end_ms,
                    binding.fallback_subtitle_text.as_deref().unwrap_or(""),
                )
            };

            let resolved_direction = active_cue.as_ref().map_or_else(
                || resolve_text_direction(candidate, sample_text, direction_hint),
                |cue| cue.resolved_direction,
            );

            return (
                SubtitleTrackProjection {
                    requested_locale: requested_locale.to_owned(),
                    matched_locale: Some(candidate.clone()),
                    origin_mount_id: Some(binding.origin_mount_id.clone()),
                    match_status,
                    fallback_depth: Some(depth_u8),
                    resolved_direction,
                    active_cue,
                    total_cue_count,
                    has_timeline_conflict: binding.has_timeline_conflict,
                },
                max_end_ms,
            );
        }
    }

    alerts.push(MediaSubtitleAlertView {
        kind: MediaSubtitleAlertKind::MissingSubtitle,
        severity: MediaSubtitleAlertKind::MissingSubtitle.severity(),
        code: MediaSubtitleAlertKind::MissingSubtitle.code().to_owned(),
        line_key: line.line_key.clone(),
        locale_tag: requested_locale.to_owned(),
        detail: "subtitle_fallback_chain_exhausted".to_owned(),
    });

    (
        SubtitleTrackProjection {
            requested_locale: requested_locale.to_owned(),
            matched_locale: None,
            origin_mount_id: None,
            match_status: TrackMatchStatus::MissingMuted,
            fallback_depth: None,
            resolved_direction: resolve_text_direction(requested_locale, "", direction_hint),
            active_cue: None,
            total_cue_count: 0,
            has_timeline_conflict: false,
        },
        0,
    )
}

fn compute_progress_permille(playhead_ms: u32, duration_ms: u32) -> u16 {
    if duration_ms == 0 {
        return 0;
    }
    let clamped = playhead_ms.min(duration_ms);
    let permille = u64::from(clamped) * 1_000 / u64::from(duration_ms);
    u16::try_from(permille.min(1_000)).unwrap_or(1_000)
}

fn alert_matches_filter(
    alert: &MediaSubtitleAlertView,
    filter: &NarrativeMediaSubtitleFilter,
    keyword_lower: &str,
) -> bool {
    if !filter.alert_kinds.is_empty() && !filter.alert_kinds.contains(&alert.kind) {
        return false;
    }
    if filter.missing_only && !alert.kind.is_missing() {
        return false;
    }
    if filter.fallback_only && !alert.kind.is_fallback() {
        return false;
    }
    if filter.timeline_conflict_only
        && !matches!(alert.kind, MediaSubtitleAlertKind::TimelineCueConflict)
    {
        return false;
    }
    if filter.sync_drift_only
        && !matches!(alert.kind, MediaSubtitleAlertKind::AudioSubtitleSyncDrift)
    {
        return false;
    }
    if keyword_lower.is_empty() {
        return true;
    }
    alert.line_key.to_ascii_lowercase().contains(keyword_lower)
        || alert
            .locale_tag
            .to_ascii_lowercase()
            .contains(keyword_lower)
        || alert.code.to_ascii_lowercase().contains(keyword_lower)
        || alert.detail.to_ascii_lowercase().contains(keyword_lower)
}

fn line_summary_matches_filter(
    summary: &NarrativeMediaLineSummaryView,
    line_alerts: &[MediaSubtitleAlertView],
    filter: &NarrativeMediaSubtitleFilter,
    keyword_lower: &str,
) -> bool {
    if filter.has_alert_predicate()
        && !line_alerts
            .iter()
            .any(|alert| alert_matches_filter(alert, filter, ""))
    {
        return false;
    }
    if keyword_lower.is_empty() {
        return true;
    }
    summary
        .line_key
        .to_ascii_lowercase()
        .contains(keyword_lower)
        || summary
            .scene_id
            .to_ascii_lowercase()
            .contains(keyword_lower)
        || summary
            .speaker_id
            .as_deref()
            .is_some_and(|s| s.to_ascii_lowercase().contains(keyword_lower))
        || line_alerts
            .iter()
            .any(|a| a.code.to_ascii_lowercase().contains(keyword_lower))
}

// ============================================================================
// 域隔离 BLAKE3 摘要计算
// ============================================================================

fn resolved_dir_str(dir: ResolvedTextDirection) -> &'static str {
    match dir {
        ResolvedTextDirection::Ltr => "ltr",
        ResolvedTextDirection::Rtl => "rtl",
    }
}

fn resolved_dir_from_str_strict(raw: &str) -> Option<ResolvedTextDirection> {
    match raw {
        "ltr" => Some(ResolvedTextDirection::Ltr),
        "rtl" => Some(ResolvedTextDirection::Rtl),
        _ => None,
    }
}

fn resolved_dir_discriminant(dir: ResolvedTextDirection) -> u32 {
    match dir {
        ResolvedTextDirection::Ltr => 1,
        ResolvedTextDirection::Rtl => 2,
    }
}

fn text_dir_from_str_strict(raw: &str) -> Option<TextDirection> {
    match raw {
        "ltr" => Some(TextDirection::Ltr),
        "rtl" => Some(TextDirection::Rtl),
        "auto" => Some(TextDirection::Auto),
        _ => None,
    }
}

fn write_opt_str_hash(h: &mut Blake3Hasher, value: Option<&str>) {
    match value {
        Some(text) => {
            h.write_bool(true);
            h.write_str(text);
        }
        None => h.write_bool(false),
    }
}

fn write_opt_u8_hash(h: &mut Blake3Hasher, value: Option<u8>) {
    match value {
        Some(num) => {
            h.write_bool(true);
            h.write_u32(u32::from(num));
        }
        None => h.write_bool(false),
    }
}

fn write_opt_match_status_hash(h: &mut Blake3Hasher, value: Option<TrackMatchStatus>) {
    match value {
        Some(status) => {
            h.write_bool(true);
            h.write_u32(status.discriminant());
        }
        None => h.write_bool(false),
    }
}

fn write_accessibility_hash(h: &mut Blake3Hasher, prefs: &SubtitleAccessibilityPrefs) {
    h.write_u32(prefs.font_scale.discriminant());
    h.write_bool(prefs.high_contrast_background);
    h.write_u32(prefs.position.discriminant());
    h.write_u32(prefs.direction_hint.discriminant());
    h.write_u32(prefs.sync_drift_warn_threshold_ms);
    h.write_i32(prefs.manual_sync_offset_ms);
}

fn write_filter_hash(h: &mut Blake3Hasher, filter: &NarrativeMediaSubtitleFilter) {
    h.write_u64(filter.alert_kinds.len() as u64);
    for kind in &filter.alert_kinds {
        h.write_u32(kind.discriminant());
    }
    h.write_bool(filter.missing_only);
    h.write_bool(filter.fallback_only);
    h.write_bool(filter.timeline_conflict_only);
    h.write_bool(filter.sync_drift_only);
    h.write_str(&filter.keyword);
}

fn write_voiceover_hash(h: &mut Blake3Hasher, vo: &VoiceoverTrackProjection) {
    h.write_str(&vo.requested_locale);
    write_opt_str_hash(h, vo.matched_locale.as_deref());
    write_opt_str_hash(h, vo.origin_mount_id.as_deref());
    write_opt_str_hash(h, vo.audio_path.as_deref());
    h.write_u32(vo.duration_ms);
    h.write_u32(vo.match_status.discriminant());
    write_opt_u8_hash(h, vo.fallback_depth);
    h.write_bool(vo.muted_missing_badge);
}

fn write_subtitle_hash(h: &mut Blake3Hasher, sub: &SubtitleTrackProjection) {
    h.write_str(&sub.requested_locale);
    write_opt_str_hash(h, sub.matched_locale.as_deref());
    write_opt_str_hash(h, sub.origin_mount_id.as_deref());
    h.write_u32(sub.match_status.discriminant());
    write_opt_u8_hash(h, sub.fallback_depth);
    h.write_u32(resolved_dir_discriminant(sub.resolved_direction));
    match &sub.active_cue {
        Some(cue) => {
            h.write_bool(true);
            h.write_u32(cue.cue_index);
            h.write_u32(cue.start_ms);
            h.write_u32(cue.end_ms);
            h.write_str(&cue.subtitle_key);
            h.write_str(&cue.text);
            h.write_u32(resolved_dir_discriminant(cue.resolved_direction));
        }
        None => h.write_bool(false),
    }
    h.write_u32(sub.total_cue_count);
    h.write_bool(sub.has_timeline_conflict);
}

fn compute_line_summary_digest(summary: &NarrativeMediaLineSummaryView) -> [u8; 32] {
    let mut h = Blake3Hasher::new();
    h.write_str(NARRATIVE_MEDIA_SUBTITLE_LINE_DIGEST_DOMAIN);
    h.write_u32(NARRATIVE_MEDIA_SUBTITLE_VIEW_SCHEMA_VERSION);
    h.write_str(&summary.line_key);
    h.write_str(&summary.scene_id);
    write_opt_str_hash(&mut h, summary.speaker_id.as_deref());
    h.write_u32(summary.sequence_index);
    h.write_bool(summary.is_active);
    h.write_u32(summary.duration_ms);
    h.write_u32(summary.primary_voiceover_status.discriminant());
    write_opt_match_status_hash(&mut h, summary.secondary_voiceover_status);
    h.write_u32(summary.primary_subtitle_status.discriminant());
    write_opt_match_status_hash(&mut h, summary.secondary_subtitle_status);
    h.write_bool(summary.has_timeline_conflict);
    h.write_bool(summary.has_sync_drift_warning);
    h.write_u32(summary.alert_count);
    h.finalize()
}

fn compute_view_digest(view: &NarrativeMediaSubtitleView) -> [u8; 32] {
    let mut h = Blake3Hasher::new();
    h.write_str(NARRATIVE_MEDIA_SUBTITLE_VIEW_DIGEST_DOMAIN);
    h.write_u32(view.schema_version);
    h.write_u64(view.view_revision);
    h.write_str(&view.default_locale);
    h.write_str(&view.voiceover_locale);
    write_opt_str_hash(&mut h, view.secondary_voiceover_locale.as_deref());
    h.write_str(&view.primary_subtitle_locale);
    write_opt_str_hash(&mut h, view.secondary_subtitle_locale.as_deref());
    h.write_bool(view.bilingual_subtitles_enabled);
    h.write_u32(view.transport_state.discriminant());
    write_opt_str_hash(&mut h, view.active_line_key.as_deref());
    h.write_u32(view.playhead_ms);
    write_accessibility_hash(&mut h, &view.accessibility);
    write_filter_hash(&mut h, &view.filter);

    match &view.active_playback {
        Some(active) => {
            h.write_bool(true);
            h.write_str(&active.line_key);
            h.write_str(&active.scene_id);
            write_opt_str_hash(&mut h, active.speaker_id.as_deref());
            write_opt_str_hash(&mut h, active.speaker_label.as_deref());
            h.write_u32(active.duration_ms);
            h.write_u32(active.playhead_ms);
            h.write_u32(u32::from(active.progress_permille));
            write_voiceover_hash(&mut h, &active.primary_voiceover);
            match &active.secondary_voiceover {
                Some(sec) => {
                    h.write_bool(true);
                    write_voiceover_hash(&mut h, sec);
                }
                None => h.write_bool(false),
            }
            write_subtitle_hash(&mut h, &active.primary_subtitle);
            match &active.secondary_subtitle {
                Some(sec) => {
                    h.write_bool(true);
                    write_subtitle_hash(&mut h, sec);
                }
                None => h.write_bool(false),
            }
            h.write_i32(active.effective_sync_offset_ms);
            h.write_bool(active.sync_drift_warning);
        }
        None => h.write_bool(false),
    }

    h.write_u32(view.total_line_count);
    h.write_u32(view.visible_line_count);
    h.write_u64(view.lines.len() as u64);
    for line in &view.lines {
        h.write_str(&line.line_key);
        h.write_str(&line.scene_id);
        write_opt_str_hash(&mut h, line.speaker_id.as_deref());
        h.write_u32(line.sequence_index);
        h.write_bool(line.is_active);
        h.write_u32(line.duration_ms);
        h.write_u32(line.primary_voiceover_status.discriminant());
        write_opt_match_status_hash(&mut h, line.secondary_voiceover_status);
        h.write_u32(line.primary_subtitle_status.discriminant());
        write_opt_match_status_hash(&mut h, line.secondary_subtitle_status);
        h.write_bool(line.has_timeline_conflict);
        h.write_bool(line.has_sync_drift_warning);
        h.write_u32(line.alert_count);
        h.write_bytes(&line.line_digest_blake3);
    }

    h.write_u32(view.total_alert_count);
    h.write_u32(view.visible_alert_count);
    h.write_u64(view.alerts.len() as u64);
    for alert in &view.alerts {
        h.write_u32(alert.kind.discriminant());
        h.write_u32(alert.severity.discriminant());
        h.write_str(&alert.code);
        h.write_str(&alert.line_key);
        h.write_str(&alert.locale_tag);
        h.write_str(&alert.detail);
    }

    h.finalize()
}

// ============================================================================
// 规范化 JSON 导出（含 *_into 复用缓冲版本）
// ============================================================================

/// 将 [`NarrativeMediaSubtitleView`] 格式化为确定性 LF 换行规范 JSON 字符串。
#[must_use]
pub fn format_narrative_media_subtitle_view_json(view: &NarrativeMediaSubtitleView) -> String {
    let mut out = String::new();
    format_narrative_media_subtitle_view_json_into(view, &mut out);
    out
}

/// 将 [`NarrativeMediaSubtitleView`] 写入复用缓冲区 `out`（清空后输出确定性 LF JSON）。
pub fn format_narrative_media_subtitle_view_json_into(
    view: &NarrativeMediaSubtitleView,
    out: &mut String,
) {
    out.clear();
    out.push_str("{\n");

    out.push_str("  \"schema_version\": ");
    push_u32_into(out, view.schema_version);
    out.push_str(",\n");

    out.push_str("  \"view_revision\": ");
    push_u64_into(out, view.view_revision);
    out.push_str(",\n");

    out.push_str("  \"default_locale\": ");
    push_json_str(out, &view.default_locale);
    out.push_str(",\n");

    out.push_str("  \"voiceover_locale\": ");
    push_json_str(out, &view.voiceover_locale);
    out.push_str(",\n");

    out.push_str("  \"secondary_voiceover_locale\": ");
    push_json_opt_str(out, view.secondary_voiceover_locale.as_deref());
    out.push_str(",\n");

    out.push_str("  \"primary_subtitle_locale\": ");
    push_json_str(out, &view.primary_subtitle_locale);
    out.push_str(",\n");

    out.push_str("  \"secondary_subtitle_locale\": ");
    push_json_opt_str(out, view.secondary_subtitle_locale.as_deref());
    out.push_str(",\n");

    out.push_str("  \"bilingual_subtitles_enabled\": ");
    push_bool_into(out, view.bilingual_subtitles_enabled);
    out.push_str(",\n");

    out.push_str("  \"transport_state\": ");
    push_json_str(out, view.transport_state.as_str());
    out.push_str(",\n");

    out.push_str("  \"active_line_key\": ");
    push_json_opt_str(out, view.active_line_key.as_deref());
    out.push_str(",\n");

    out.push_str("  \"playhead_ms\": ");
    push_u32_into(out, view.playhead_ms);
    out.push_str(",\n");

    out.push_str("  \"total_line_count\": ");
    push_u32_into(out, view.total_line_count);
    out.push_str(",\n");

    out.push_str("  \"visible_line_count\": ");
    push_u32_into(out, view.visible_line_count);
    out.push_str(",\n");

    out.push_str("  \"total_alert_count\": ");
    push_u32_into(out, view.total_alert_count);
    out.push_str(",\n");

    out.push_str("  \"visible_alert_count\": ");
    push_u32_into(out, view.visible_alert_count);
    out.push_str(",\n");

    out.push_str("  \"digest_blake3\": ");
    push_json_str(out, &view.digest_hex());
    out.push_str(",\n");

    out.push_str("  \"accessibility\": {\n");
    out.push_str("    \"font_scale\": ");
    push_json_str(out, view.accessibility.font_scale.as_str());
    out.push_str(",\n");
    out.push_str("    \"high_contrast_background\": ");
    push_bool_into(out, view.accessibility.high_contrast_background);
    out.push_str(",\n");
    out.push_str("    \"position\": ");
    push_json_str(out, view.accessibility.position.as_str());
    out.push_str(",\n");
    out.push_str("    \"direction_hint\": ");
    push_json_str(out, view.accessibility.direction_hint.as_str());
    out.push_str(",\n");
    out.push_str("    \"sync_drift_warn_threshold_ms\": ");
    push_u32_into(out, view.accessibility.sync_drift_warn_threshold_ms);
    out.push_str(",\n");
    out.push_str("    \"manual_sync_offset_ms\": ");
    push_i32_into(out, view.accessibility.manual_sync_offset_ms);
    out.push_str("\n  },\n");

    out.push_str("  \"filter\": {\n");
    out.push_str("    \"alert_kinds\": [");
    for (idx, kind) in view.filter.alert_kinds.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        push_json_str(out, kind.as_str());
    }
    out.push_str("],\n");
    out.push_str("    \"missing_only\": ");
    push_bool_into(out, view.filter.missing_only);
    out.push_str(",\n");
    out.push_str("    \"fallback_only\": ");
    push_bool_into(out, view.filter.fallback_only);
    out.push_str(",\n");
    out.push_str("    \"timeline_conflict_only\": ");
    push_bool_into(out, view.filter.timeline_conflict_only);
    out.push_str(",\n");
    out.push_str("    \"sync_drift_only\": ");
    push_bool_into(out, view.filter.sync_drift_only);
    out.push_str(",\n");
    out.push_str("    \"keyword\": ");
    push_json_str(out, &view.filter.keyword);
    out.push_str("\n  },\n");

    out.push_str("  \"active_playback\": ");
    match &view.active_playback {
        None => out.push_str("null,\n"),
        Some(active) => {
            out.push_str("{\n");
            out.push_str("    \"line_key\": ");
            push_json_str(out, &active.line_key);
            out.push_str(",\n");
            out.push_str("    \"scene_id\": ");
            push_json_str(out, &active.scene_id);
            out.push_str(",\n");
            out.push_str("    \"speaker_id\": ");
            push_json_opt_str(out, active.speaker_id.as_deref());
            out.push_str(",\n");
            out.push_str("    \"speaker_label\": ");
            push_json_opt_str(out, active.speaker_label.as_deref());
            out.push_str(",\n");
            out.push_str("    \"duration_ms\": ");
            push_u32_into(out, active.duration_ms);
            out.push_str(",\n");
            out.push_str("    \"playhead_ms\": ");
            push_u32_into(out, active.playhead_ms);
            out.push_str(",\n");
            out.push_str("    \"progress_permille\": ");
            push_u32_into(out, u32::from(active.progress_permille));
            out.push_str(",\n");
            out.push_str("    \"primary_voiceover\": ");
            push_json_voiceover(out, &active.primary_voiceover, 4);
            out.push_str(",\n");
            out.push_str("    \"secondary_voiceover\": ");
            match &active.secondary_voiceover {
                Some(sec) => push_json_voiceover(out, sec, 4),
                None => out.push_str("null"),
            }
            out.push_str(",\n");
            out.push_str("    \"primary_subtitle\": ");
            push_json_subtitle(out, &active.primary_subtitle, 4);
            out.push_str(",\n");
            out.push_str("    \"secondary_subtitle\": ");
            match &active.secondary_subtitle {
                Some(sec) => push_json_subtitle(out, sec, 4),
                None => out.push_str("null"),
            }
            out.push_str(",\n");
            out.push_str("    \"effective_sync_offset_ms\": ");
            push_i32_into(out, active.effective_sync_offset_ms);
            out.push_str(",\n");
            out.push_str("    \"sync_drift_warning\": ");
            push_bool_into(out, active.sync_drift_warning);
            out.push_str("\n  },\n");
        }
    }

    out.push_str("  \"lines\": [");
    if !view.lines.is_empty() {
        out.push('\n');
        for (idx, line) in view.lines.iter().enumerate() {
            out.push_str("    {\n");
            out.push_str("      \"line_key\": ");
            push_json_str(out, &line.line_key);
            out.push_str(",\n");
            out.push_str("      \"scene_id\": ");
            push_json_str(out, &line.scene_id);
            out.push_str(",\n");
            out.push_str("      \"speaker_id\": ");
            push_json_opt_str(out, line.speaker_id.as_deref());
            out.push_str(",\n");
            out.push_str("      \"sequence_index\": ");
            push_u32_into(out, line.sequence_index);
            out.push_str(",\n");
            out.push_str("      \"is_active\": ");
            push_bool_into(out, line.is_active);
            out.push_str(",\n");
            out.push_str("      \"duration_ms\": ");
            push_u32_into(out, line.duration_ms);
            out.push_str(",\n");
            out.push_str("      \"primary_voiceover_status\": ");
            push_json_str(out, line.primary_voiceover_status.as_str());
            out.push_str(",\n");
            out.push_str("      \"secondary_voiceover_status\": ");
            push_json_opt_str(
                out,
                line.secondary_voiceover_status
                    .map(TrackMatchStatus::as_str),
            );
            out.push_str(",\n");
            out.push_str("      \"primary_subtitle_status\": ");
            push_json_str(out, line.primary_subtitle_status.as_str());
            out.push_str(",\n");
            out.push_str("      \"secondary_subtitle_status\": ");
            push_json_opt_str(
                out,
                line.secondary_subtitle_status.map(TrackMatchStatus::as_str),
            );
            out.push_str(",\n");
            out.push_str("      \"has_timeline_conflict\": ");
            push_bool_into(out, line.has_timeline_conflict);
            out.push_str(",\n");
            out.push_str("      \"has_sync_drift_warning\": ");
            push_bool_into(out, line.has_sync_drift_warning);
            out.push_str(",\n");
            out.push_str("      \"alert_count\": ");
            push_u32_into(out, line.alert_count);
            out.push_str(",\n");
            out.push_str("      \"line_digest_blake3\": ");
            push_json_str(out, &line.line_digest_hex());
            out.push_str("\n    }");
            if idx + 1 < view.lines.len() {
                out.push(',');
            }
            out.push('\n');
        }
        out.push_str("  ");
    }
    out.push_str("],\n");

    out.push_str("  \"alerts\": [");
    if !view.alerts.is_empty() {
        out.push('\n');
        for (idx, alert) in view.alerts.iter().enumerate() {
            out.push_str("    {\n");
            out.push_str("      \"kind\": ");
            push_json_str(out, alert.kind.as_str());
            out.push_str(",\n");
            out.push_str("      \"severity\": ");
            push_json_str(out, alert.severity.as_str());
            out.push_str(",\n");
            out.push_str("      \"code\": ");
            push_json_str(out, &alert.code);
            out.push_str(",\n");
            out.push_str("      \"line_key\": ");
            push_json_str(out, &alert.line_key);
            out.push_str(",\n");
            out.push_str("      \"locale_tag\": ");
            push_json_str(out, &alert.locale_tag);
            out.push_str(",\n");
            out.push_str("      \"detail\": ");
            push_json_str(out, &alert.detail);
            out.push_str("\n    }");
            if idx + 1 < view.alerts.len() {
                out.push(',');
            }
            out.push('\n');
        }
        out.push_str("  ");
    }
    out.push_str("]\n}\n");
}

fn push_json_voiceover(out: &mut String, vo: &VoiceoverTrackProjection, indent: usize) {
    let pad = " ".repeat(indent);
    let inner = " ".repeat(indent + 2);
    out.push_str("{\n");
    out.push_str(&inner);
    out.push_str("\"requested_locale\": ");
    push_json_str(out, &vo.requested_locale);
    out.push_str(",\n");
    out.push_str(&inner);
    out.push_str("\"matched_locale\": ");
    push_json_opt_str(out, vo.matched_locale.as_deref());
    out.push_str(",\n");
    out.push_str(&inner);
    out.push_str("\"origin_mount_id\": ");
    push_json_opt_str(out, vo.origin_mount_id.as_deref());
    out.push_str(",\n");
    out.push_str(&inner);
    out.push_str("\"audio_path\": ");
    push_json_opt_str(out, vo.audio_path.as_deref());
    out.push_str(",\n");
    out.push_str(&inner);
    out.push_str("\"duration_ms\": ");
    push_u32_into(out, vo.duration_ms);
    out.push_str(",\n");
    out.push_str(&inner);
    out.push_str("\"match_status\": ");
    push_json_str(out, vo.match_status.as_str());
    out.push_str(",\n");
    out.push_str(&inner);
    out.push_str("\"fallback_depth\": ");
    push_json_opt_u32(out, vo.fallback_depth.map(u32::from));
    out.push_str(",\n");
    out.push_str(&inner);
    out.push_str("\"muted_missing_badge\": ");
    push_bool_into(out, vo.muted_missing_badge);
    out.push('\n');
    out.push_str(&pad);
    out.push('}');
}

fn push_json_subtitle(out: &mut String, sub: &SubtitleTrackProjection, indent: usize) {
    let pad = " ".repeat(indent);
    let inner = " ".repeat(indent + 2);
    let cue_inner = " ".repeat(indent + 4);
    out.push_str("{\n");
    out.push_str(&inner);
    out.push_str("\"requested_locale\": ");
    push_json_str(out, &sub.requested_locale);
    out.push_str(",\n");
    out.push_str(&inner);
    out.push_str("\"matched_locale\": ");
    push_json_opt_str(out, sub.matched_locale.as_deref());
    out.push_str(",\n");
    out.push_str(&inner);
    out.push_str("\"origin_mount_id\": ");
    push_json_opt_str(out, sub.origin_mount_id.as_deref());
    out.push_str(",\n");
    out.push_str(&inner);
    out.push_str("\"match_status\": ");
    push_json_str(out, sub.match_status.as_str());
    out.push_str(",\n");
    out.push_str(&inner);
    out.push_str("\"fallback_depth\": ");
    push_json_opt_u32(out, sub.fallback_depth.map(u32::from));
    out.push_str(",\n");
    out.push_str(&inner);
    out.push_str("\"resolved_direction\": ");
    push_json_str(out, resolved_dir_str(sub.resolved_direction));
    out.push_str(",\n");
    out.push_str(&inner);
    out.push_str("\"active_cue\": ");
    match &sub.active_cue {
        None => out.push_str("null"),
        Some(cue) => {
            out.push_str("{\n");
            out.push_str(&cue_inner);
            out.push_str("\"cue_index\": ");
            push_u32_into(out, cue.cue_index);
            out.push_str(",\n");
            out.push_str(&cue_inner);
            out.push_str("\"start_ms\": ");
            push_u32_into(out, cue.start_ms);
            out.push_str(",\n");
            out.push_str(&cue_inner);
            out.push_str("\"end_ms\": ");
            push_u32_into(out, cue.end_ms);
            out.push_str(",\n");
            out.push_str(&cue_inner);
            out.push_str("\"subtitle_key\": ");
            push_json_str(out, &cue.subtitle_key);
            out.push_str(",\n");
            out.push_str(&cue_inner);
            out.push_str("\"text\": ");
            push_json_str(out, &cue.text);
            out.push_str(",\n");
            out.push_str(&cue_inner);
            out.push_str("\"resolved_direction\": ");
            push_json_str(out, resolved_dir_str(cue.resolved_direction));
            out.push('\n');
            out.push_str(&inner);
            out.push('}');
        }
    }
    out.push_str(",\n");
    out.push_str(&inner);
    out.push_str("\"total_cue_count\": ");
    push_u32_into(out, sub.total_cue_count);
    out.push_str(",\n");
    out.push_str(&inner);
    out.push_str("\"has_timeline_conflict\": ");
    push_bool_into(out, sub.has_timeline_conflict);
    out.push('\n');
    out.push_str(&pad);
    out.push('}');
}

// ============================================================================
// 规范化 RON 导出（含 *_into 复用缓冲版本）
// ============================================================================

/// 将 [`NarrativeMediaSubtitleView`] 格式化为确定性 LF 换行规范 RON 字符串。
#[must_use]
pub fn format_narrative_media_subtitle_view_ron(view: &NarrativeMediaSubtitleView) -> String {
    let mut out = String::new();
    format_narrative_media_subtitle_view_ron_into(view, &mut out);
    out
}

/// 将 [`NarrativeMediaSubtitleView`] 写入复用缓冲区 `out`（清空后输出确定性 LF RON）。
pub fn format_narrative_media_subtitle_view_ron_into(
    view: &NarrativeMediaSubtitleView,
    out: &mut String,
) {
    out.clear();
    out.push_str("NarrativeMediaSubtitleView(\n");

    out.push_str("    schema_version: ");
    push_u32_into(out, view.schema_version);
    out.push_str(",\n");

    out.push_str("    view_revision: ");
    push_u64_into(out, view.view_revision);
    out.push_str(",\n");

    out.push_str("    default_locale: ");
    push_ron_str(out, &view.default_locale);
    out.push_str(",\n");

    out.push_str("    voiceover_locale: ");
    push_ron_str(out, &view.voiceover_locale);
    out.push_str(",\n");

    out.push_str("    secondary_voiceover_locale: ");
    push_ron_opt_str(out, view.secondary_voiceover_locale.as_deref());
    out.push_str(",\n");

    out.push_str("    primary_subtitle_locale: ");
    push_ron_str(out, &view.primary_subtitle_locale);
    out.push_str(",\n");

    out.push_str("    secondary_subtitle_locale: ");
    push_ron_opt_str(out, view.secondary_subtitle_locale.as_deref());
    out.push_str(",\n");

    out.push_str("    bilingual_subtitles_enabled: ");
    push_bool_into(out, view.bilingual_subtitles_enabled);
    out.push_str(",\n");

    out.push_str("    transport_state: ");
    push_ron_str(out, view.transport_state.as_str());
    out.push_str(",\n");

    out.push_str("    active_line_key: ");
    push_ron_opt_str(out, view.active_line_key.as_deref());
    out.push_str(",\n");

    out.push_str("    playhead_ms: ");
    push_u32_into(out, view.playhead_ms);
    out.push_str(",\n");

    out.push_str("    total_line_count: ");
    push_u32_into(out, view.total_line_count);
    out.push_str(",\n");

    out.push_str("    visible_line_count: ");
    push_u32_into(out, view.visible_line_count);
    out.push_str(",\n");

    out.push_str("    total_alert_count: ");
    push_u32_into(out, view.total_alert_count);
    out.push_str(",\n");

    out.push_str("    visible_alert_count: ");
    push_u32_into(out, view.visible_alert_count);
    out.push_str(",\n");

    out.push_str("    digest_blake3: ");
    push_ron_str(out, &view.digest_hex());
    out.push_str(",\n");

    out.push_str("    accessibility: SubtitleAccessibilityPrefs(\n");
    out.push_str("        font_scale: ");
    push_ron_str(out, view.accessibility.font_scale.as_str());
    out.push_str(",\n");
    out.push_str("        high_contrast_background: ");
    push_bool_into(out, view.accessibility.high_contrast_background);
    out.push_str(",\n");
    out.push_str("        position: ");
    push_ron_str(out, view.accessibility.position.as_str());
    out.push_str(",\n");
    out.push_str("        direction_hint: ");
    push_ron_str(out, view.accessibility.direction_hint.as_str());
    out.push_str(",\n");
    out.push_str("        sync_drift_warn_threshold_ms: ");
    push_u32_into(out, view.accessibility.sync_drift_warn_threshold_ms);
    out.push_str(",\n");
    out.push_str("        manual_sync_offset_ms: ");
    push_i32_into(out, view.accessibility.manual_sync_offset_ms);
    out.push_str(",\n    ),\n");

    out.push_str("    filter: NarrativeMediaSubtitleFilter(\n");
    out.push_str("        alert_kinds: [");
    for (idx, kind) in view.filter.alert_kinds.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        push_ron_str(out, kind.as_str());
    }
    out.push_str("],\n");
    out.push_str("        missing_only: ");
    push_bool_into(out, view.filter.missing_only);
    out.push_str(",\n");
    out.push_str("        fallback_only: ");
    push_bool_into(out, view.filter.fallback_only);
    out.push_str(",\n");
    out.push_str("        timeline_conflict_only: ");
    push_bool_into(out, view.filter.timeline_conflict_only);
    out.push_str(",\n");
    out.push_str("        sync_drift_only: ");
    push_bool_into(out, view.filter.sync_drift_only);
    out.push_str(",\n");
    out.push_str("        keyword: ");
    push_ron_str(out, &view.filter.keyword);
    out.push_str(",\n    ),\n");

    out.push_str("    active_playback: ");
    match &view.active_playback {
        None => out.push_str("None,\n"),
        Some(active) => {
            out.push_str("Some(ActivePlaybackProjection(\n");
            out.push_str("        line_key: ");
            push_ron_str(out, &active.line_key);
            out.push_str(",\n");
            out.push_str("        scene_id: ");
            push_ron_str(out, &active.scene_id);
            out.push_str(",\n");
            out.push_str("        speaker_id: ");
            push_ron_opt_str(out, active.speaker_id.as_deref());
            out.push_str(",\n");
            out.push_str("        speaker_label: ");
            push_ron_opt_str(out, active.speaker_label.as_deref());
            out.push_str(",\n");
            out.push_str("        duration_ms: ");
            push_u32_into(out, active.duration_ms);
            out.push_str(",\n");
            out.push_str("        playhead_ms: ");
            push_u32_into(out, active.playhead_ms);
            out.push_str(",\n");
            out.push_str("        progress_permille: ");
            push_u32_into(out, u32::from(active.progress_permille));
            out.push_str(",\n");
            out.push_str("        primary_voiceover: ");
            push_ron_voiceover(out, &active.primary_voiceover, 8);
            out.push_str(",\n");
            out.push_str("        secondary_voiceover: ");
            match &active.secondary_voiceover {
                Some(sec) => {
                    out.push_str("Some(");
                    push_ron_voiceover(out, sec, 8);
                    out.push(')');
                }
                None => out.push_str("None"),
            }
            out.push_str(",\n");
            out.push_str("        primary_subtitle: ");
            push_ron_subtitle(out, &active.primary_subtitle, 8);
            out.push_str(",\n");
            out.push_str("        secondary_subtitle: ");
            match &active.secondary_subtitle {
                Some(sec) => {
                    out.push_str("Some(");
                    push_ron_subtitle(out, sec, 8);
                    out.push(')');
                }
                None => out.push_str("None"),
            }
            out.push_str(",\n");
            out.push_str("        effective_sync_offset_ms: ");
            push_i32_into(out, active.effective_sync_offset_ms);
            out.push_str(",\n");
            out.push_str("        sync_drift_warning: ");
            push_bool_into(out, active.sync_drift_warning);
            out.push_str(",\n    )),\n");
        }
    }

    out.push_str("    lines: [");
    if !view.lines.is_empty() {
        out.push('\n');
        for line in &view.lines {
            out.push_str("        NarrativeMediaLineSummaryView(\n");
            out.push_str("            line_key: ");
            push_ron_str(out, &line.line_key);
            out.push_str(",\n");
            out.push_str("            scene_id: ");
            push_ron_str(out, &line.scene_id);
            out.push_str(",\n");
            out.push_str("            speaker_id: ");
            push_ron_opt_str(out, line.speaker_id.as_deref());
            out.push_str(",\n");
            out.push_str("            sequence_index: ");
            push_u32_into(out, line.sequence_index);
            out.push_str(",\n");
            out.push_str("            is_active: ");
            push_bool_into(out, line.is_active);
            out.push_str(",\n");
            out.push_str("            duration_ms: ");
            push_u32_into(out, line.duration_ms);
            out.push_str(",\n");
            out.push_str("            primary_voiceover_status: ");
            push_ron_str(out, line.primary_voiceover_status.as_str());
            out.push_str(",\n");
            out.push_str("            secondary_voiceover_status: ");
            push_ron_opt_str(
                out,
                line.secondary_voiceover_status
                    .map(TrackMatchStatus::as_str),
            );
            out.push_str(",\n");
            out.push_str("            primary_subtitle_status: ");
            push_ron_str(out, line.primary_subtitle_status.as_str());
            out.push_str(",\n");
            out.push_str("            secondary_subtitle_status: ");
            push_ron_opt_str(
                out,
                line.secondary_subtitle_status.map(TrackMatchStatus::as_str),
            );
            out.push_str(",\n");
            out.push_str("            has_timeline_conflict: ");
            push_bool_into(out, line.has_timeline_conflict);
            out.push_str(",\n");
            out.push_str("            has_sync_drift_warning: ");
            push_bool_into(out, line.has_sync_drift_warning);
            out.push_str(",\n");
            out.push_str("            alert_count: ");
            push_u32_into(out, line.alert_count);
            out.push_str(",\n");
            out.push_str("            line_digest_blake3: ");
            push_ron_str(out, &line.line_digest_hex());
            out.push_str(",\n        ),\n");
        }
        out.push_str("    ");
    }
    out.push_str("],\n");

    out.push_str("    alerts: [");
    if !view.alerts.is_empty() {
        out.push('\n');
        for alert in &view.alerts {
            out.push_str("        MediaSubtitleAlertView(\n");
            out.push_str("            kind: ");
            push_ron_str(out, alert.kind.as_str());
            out.push_str(",\n");
            out.push_str("            severity: ");
            push_ron_str(out, alert.severity.as_str());
            out.push_str(",\n");
            out.push_str("            code: ");
            push_ron_str(out, &alert.code);
            out.push_str(",\n");
            out.push_str("            line_key: ");
            push_ron_str(out, &alert.line_key);
            out.push_str(",\n");
            out.push_str("            locale_tag: ");
            push_ron_str(out, &alert.locale_tag);
            out.push_str(",\n");
            out.push_str("            detail: ");
            push_ron_str(out, &alert.detail);
            out.push_str(",\n        ),\n");
        }
        out.push_str("    ");
    }
    out.push_str("],\n)\n");
}

fn push_ron_voiceover(out: &mut String, vo: &VoiceoverTrackProjection, indent: usize) {
    let pad = " ".repeat(indent);
    let inner = " ".repeat(indent + 4);
    out.push_str("VoiceoverTrackProjection(\n");
    out.push_str(&inner);
    out.push_str("requested_locale: ");
    push_ron_str(out, &vo.requested_locale);
    out.push_str(",\n");
    out.push_str(&inner);
    out.push_str("matched_locale: ");
    push_ron_opt_str(out, vo.matched_locale.as_deref());
    out.push_str(",\n");
    out.push_str(&inner);
    out.push_str("origin_mount_id: ");
    push_ron_opt_str(out, vo.origin_mount_id.as_deref());
    out.push_str(",\n");
    out.push_str(&inner);
    out.push_str("audio_path: ");
    push_ron_opt_str(out, vo.audio_path.as_deref());
    out.push_str(",\n");
    out.push_str(&inner);
    out.push_str("duration_ms: ");
    push_u32_into(out, vo.duration_ms);
    out.push_str(",\n");
    out.push_str(&inner);
    out.push_str("match_status: ");
    push_ron_str(out, vo.match_status.as_str());
    out.push_str(",\n");
    out.push_str(&inner);
    out.push_str("fallback_depth: ");
    push_ron_opt_u32(out, vo.fallback_depth.map(u32::from));
    out.push_str(",\n");
    out.push_str(&inner);
    out.push_str("muted_missing_badge: ");
    push_bool_into(out, vo.muted_missing_badge);
    out.push_str(",\n");
    out.push_str(&pad);
    out.push(')');
}

fn push_ron_subtitle(out: &mut String, sub: &SubtitleTrackProjection, indent: usize) {
    let pad = " ".repeat(indent);
    let inner = " ".repeat(indent + 4);
    let cue_inner = " ".repeat(indent + 8);
    out.push_str("SubtitleTrackProjection(\n");
    out.push_str(&inner);
    out.push_str("requested_locale: ");
    push_ron_str(out, &sub.requested_locale);
    out.push_str(",\n");
    out.push_str(&inner);
    out.push_str("matched_locale: ");
    push_ron_opt_str(out, sub.matched_locale.as_deref());
    out.push_str(",\n");
    out.push_str(&inner);
    out.push_str("origin_mount_id: ");
    push_ron_opt_str(out, sub.origin_mount_id.as_deref());
    out.push_str(",\n");
    out.push_str(&inner);
    out.push_str("match_status: ");
    push_ron_str(out, sub.match_status.as_str());
    out.push_str(",\n");
    out.push_str(&inner);
    out.push_str("fallback_depth: ");
    push_ron_opt_u32(out, sub.fallback_depth.map(u32::from));
    out.push_str(",\n");
    out.push_str(&inner);
    out.push_str("resolved_direction: ");
    push_ron_str(out, resolved_dir_str(sub.resolved_direction));
    out.push_str(",\n");
    out.push_str(&inner);
    out.push_str("active_cue: ");
    match &sub.active_cue {
        None => out.push_str("None"),
        Some(cue) => {
            out.push_str("Some(ActiveSubtitleCueView(\n");
            out.push_str(&cue_inner);
            out.push_str("cue_index: ");
            push_u32_into(out, cue.cue_index);
            out.push_str(",\n");
            out.push_str(&cue_inner);
            out.push_str("start_ms: ");
            push_u32_into(out, cue.start_ms);
            out.push_str(",\n");
            out.push_str(&cue_inner);
            out.push_str("end_ms: ");
            push_u32_into(out, cue.end_ms);
            out.push_str(",\n");
            out.push_str(&cue_inner);
            out.push_str("subtitle_key: ");
            push_ron_str(out, &cue.subtitle_key);
            out.push_str(",\n");
            out.push_str(&cue_inner);
            out.push_str("text: ");
            push_ron_str(out, &cue.text);
            out.push_str(",\n");
            out.push_str(&cue_inner);
            out.push_str("resolved_direction: ");
            push_ron_str(out, resolved_dir_str(cue.resolved_direction));
            out.push_str(",\n");
            out.push_str(&inner);
            out.push_str("))");
        }
    }
    out.push_str(",\n");
    out.push_str(&inner);
    out.push_str("total_cue_count: ");
    push_u32_into(out, sub.total_cue_count);
    out.push_str(",\n");
    out.push_str(&inner);
    out.push_str("has_timeline_conflict: ");
    push_bool_into(out, sub.has_timeline_conflict);
    out.push_str(",\n");
    out.push_str(&pad);
    out.push(')');
}

// ============================================================================
// 严格 JSON / RON 解析与往返校验（等价于 #[serde(deny_unknown_fields)]）
// ============================================================================

/// 严格解析规范 JSON 为 [`NarrativeMediaSubtitleView`] 并校验模式版本、未知字段与 BLAKE3 指纹。
pub fn parse_narrative_media_subtitle_view_json_strict(
    source: &str,
) -> Result<NarrativeMediaSubtitleView, NarrativeMediaSubtitleCodecError> {
    let mut parser = JsonParser::new(source);
    let root = parser.parse_value("NarrativeMediaSubtitleView")?;
    parser.skip_ws();
    if !parser.is_eof() {
        return Err(NarrativeMediaSubtitleCodecError::SyntaxError {
            format: "json",
            offset: parser.pos,
            code: "E_UI_NARRATIVE_MEDIA_JSON_TRAILING_TOKENS",
        });
    }
    decode_view_value("json", root)
}

/// 严格解析规范 RON 为 [`NarrativeMediaSubtitleView`] 并校验模式版本、未知字段与 BLAKE3 指纹。
pub fn parse_narrative_media_subtitle_view_ron_strict(
    source: &str,
) -> Result<NarrativeMediaSubtitleView, NarrativeMediaSubtitleCodecError> {
    let mut parser = RonParser::new(source);
    let root = parser.parse_value("NarrativeMediaSubtitleView")?;
    parser.skip_ws_and_comments();
    if !parser.is_eof() {
        return Err(NarrativeMediaSubtitleCodecError::SyntaxError {
            format: "ron",
            offset: parser.pos,
            code: "E_UI_NARRATIVE_MEDIA_RON_TRAILING_TOKENS",
        });
    }
    decode_view_value("ron", root)
}

#[derive(Debug)]
enum WireValue {
    Null,
    Bool(bool),
    Int(i64),
    UInt(u64),
    Str(String),
    List(Vec<WireValue>),
    Map(BTreeMap<String, WireValue>),
}

fn decode_view_value(
    format: &'static str,
    root: WireValue,
) -> Result<NarrativeMediaSubtitleView, NarrativeMediaSubtitleCodecError> {
    const CTX: &str = "NarrativeMediaSubtitleView";
    let mut fields = expect_map(format, CTX, root)?;

    let schema_version = take_u32(format, CTX, &mut fields, "schema_version")?;
    if schema_version != NARRATIVE_MEDIA_SUBTITLE_VIEW_SCHEMA_VERSION {
        return Err(NarrativeMediaSubtitleCodecError::UnsupportedSchemaVersion {
            expected: NARRATIVE_MEDIA_SUBTITLE_VIEW_SCHEMA_VERSION,
            actual: schema_version,
        });
    }

    let view_revision = take_u64(format, CTX, &mut fields, "view_revision")?;
    let default_locale = take_str(format, CTX, &mut fields, "default_locale")?;
    let voiceover_locale = take_str(format, CTX, &mut fields, "voiceover_locale")?;
    let secondary_voiceover_locale =
        take_opt_str(format, CTX, &mut fields, "secondary_voiceover_locale")?;
    let primary_subtitle_locale = take_str(format, CTX, &mut fields, "primary_subtitle_locale")?;
    let secondary_subtitle_locale =
        take_opt_str(format, CTX, &mut fields, "secondary_subtitle_locale")?;
    let bilingual_subtitles_enabled =
        take_bool(format, CTX, &mut fields, "bilingual_subtitles_enabled")?;

    let transport_raw = take_str(format, CTX, &mut fields, "transport_state")?;
    let transport_state =
        PlaybackTransportState::from_str_strict(&transport_raw).ok_or_else(|| {
            NarrativeMediaSubtitleCodecError::InvalidValue {
                format,
                field: "transport_state",
                value: transport_raw,
            }
        })?;

    let active_line_key = take_opt_str(format, CTX, &mut fields, "active_line_key")?;
    let playhead_ms = take_u32(format, CTX, &mut fields, "playhead_ms")?;
    let total_line_count = take_u32(format, CTX, &mut fields, "total_line_count")?;
    let visible_line_count = take_u32(format, CTX, &mut fields, "visible_line_count")?;
    let total_alert_count = take_u32(format, CTX, &mut fields, "total_alert_count")?;
    let visible_alert_count = take_u32(format, CTX, &mut fields, "visible_alert_count")?;

    let digest_hex = take_str(format, CTX, &mut fields, "digest_blake3")?;
    let digest_blake3 =
        hex_to_hash(&digest_hex).ok_or_else(|| NarrativeMediaSubtitleCodecError::InvalidValue {
            format,
            field: "digest_blake3",
            value: digest_hex,
        })?;

    let accessibility = decode_accessibility(
        format,
        take_field(format, CTX, &mut fields, "accessibility")?,
    )?;
    let filter = decode_filter(format, take_field(format, CTX, &mut fields, "filter")?)?;
    let active_playback = match take_field(format, CTX, &mut fields, "active_playback")? {
        WireValue::Null => None,
        other => Some(decode_active_playback(format, other)?),
    };

    let lines_raw = expect_list(
        format,
        "lines",
        take_field(format, CTX, &mut fields, "lines")?,
    )?;
    let mut lines = Vec::with_capacity(lines_raw.len());
    for item in lines_raw {
        lines.push(decode_line_summary(format, item)?);
    }

    let alerts_raw = expect_list(
        format,
        "alerts",
        take_field(format, CTX, &mut fields, "alerts")?,
    )?;
    let mut alerts = Vec::with_capacity(alerts_raw.len());
    for item in alerts_raw {
        alerts.push(decode_alert(format, item)?);
    }

    reject_unknown_fields(format, CTX, &fields)?;

    let view = NarrativeMediaSubtitleView {
        schema_version,
        view_revision,
        default_locale,
        voiceover_locale,
        secondary_voiceover_locale,
        primary_subtitle_locale,
        secondary_subtitle_locale,
        bilingual_subtitles_enabled,
        transport_state,
        active_line_key,
        playhead_ms,
        accessibility,
        filter,
        active_playback,
        lines,
        total_line_count,
        visible_line_count,
        alerts,
        total_alert_count,
        visible_alert_count,
        digest_blake3,
    };

    let computed = view.compute_digest_blake3();
    if computed != view.digest_blake3 {
        return Err(NarrativeMediaSubtitleCodecError::DigestMismatch {
            context: CTX,
            declared_hex: hash_to_hex(&view.digest_blake3),
            computed_hex: hash_to_hex(&computed),
        });
    }

    Ok(view)
}

fn decode_accessibility(
    format: &'static str,
    val: WireValue,
) -> Result<SubtitleAccessibilityPrefs, NarrativeMediaSubtitleCodecError> {
    const CTX: &str = "SubtitleAccessibilityPrefs";
    let mut fields = expect_map(format, CTX, val)?;
    let font_raw = take_str(format, CTX, &mut fields, "font_scale")?;
    let font_scale = SubtitleFontScale::from_str_strict(&font_raw).ok_or_else(|| {
        NarrativeMediaSubtitleCodecError::InvalidValue {
            format,
            field: "font_scale",
            value: font_raw,
        }
    })?;
    let high_contrast_background = take_bool(format, CTX, &mut fields, "high_contrast_background")?;
    let pos_raw = take_str(format, CTX, &mut fields, "position")?;
    let position = SubtitlePosition::from_str_strict(&pos_raw).ok_or_else(|| {
        NarrativeMediaSubtitleCodecError::InvalidValue {
            format,
            field: "position",
            value: pos_raw,
        }
    })?;
    let dir_raw = take_str(format, CTX, &mut fields, "direction_hint")?;
    let direction_hint = text_dir_from_str_strict(&dir_raw).ok_or_else(|| {
        NarrativeMediaSubtitleCodecError::InvalidValue {
            format,
            field: "direction_hint",
            value: dir_raw,
        }
    })?;
    let sync_drift_warn_threshold_ms =
        take_u32(format, CTX, &mut fields, "sync_drift_warn_threshold_ms")?;
    let manual_sync_offset_ms = take_i32(format, CTX, &mut fields, "manual_sync_offset_ms")?;
    reject_unknown_fields(format, CTX, &fields)?;
    Ok(SubtitleAccessibilityPrefs {
        font_scale,
        high_contrast_background,
        position,
        direction_hint,
        sync_drift_warn_threshold_ms,
        manual_sync_offset_ms,
    })
}

fn decode_filter(
    format: &'static str,
    val: WireValue,
) -> Result<NarrativeMediaSubtitleFilter, NarrativeMediaSubtitleCodecError> {
    const CTX: &str = "NarrativeMediaSubtitleFilter";
    let mut fields = expect_map(format, CTX, val)?;
    let kinds_raw = expect_list(
        format,
        "alert_kinds",
        take_field(format, CTX, &mut fields, "alert_kinds")?,
    )?;
    let mut alert_kinds = BTreeSet::new();
    for item in kinds_raw {
        let raw = expect_str(format, "alert_kinds", item)?;
        let kind = MediaSubtitleAlertKind::from_str_strict(&raw).ok_or_else(|| {
            NarrativeMediaSubtitleCodecError::InvalidValue {
                format,
                field: "alert_kinds",
                value: raw,
            }
        })?;
        alert_kinds.insert(kind);
    }
    let missing_only = take_bool(format, CTX, &mut fields, "missing_only")?;
    let fallback_only = take_bool(format, CTX, &mut fields, "fallback_only")?;
    let timeline_conflict_only = take_bool(format, CTX, &mut fields, "timeline_conflict_only")?;
    let sync_drift_only = take_bool(format, CTX, &mut fields, "sync_drift_only")?;
    let keyword = take_str(format, CTX, &mut fields, "keyword")?;
    reject_unknown_fields(format, CTX, &fields)?;
    Ok(NarrativeMediaSubtitleFilter {
        alert_kinds,
        missing_only,
        fallback_only,
        timeline_conflict_only,
        sync_drift_only,
        keyword,
    })
}

fn decode_active_playback(
    format: &'static str,
    val: WireValue,
) -> Result<ActivePlaybackProjection, NarrativeMediaSubtitleCodecError> {
    const CTX: &str = "ActivePlaybackProjection";
    let mut fields = expect_map(format, CTX, val)?;
    let line_key = take_str(format, CTX, &mut fields, "line_key")?;
    let scene_id = take_str(format, CTX, &mut fields, "scene_id")?;
    let speaker_id = take_opt_str(format, CTX, &mut fields, "speaker_id")?;
    let speaker_label = take_opt_str(format, CTX, &mut fields, "speaker_label")?;
    let duration_ms = take_u32(format, CTX, &mut fields, "duration_ms")?;
    let playhead_ms = take_u32(format, CTX, &mut fields, "playhead_ms")?;
    let progress_permille = take_u16(format, CTX, &mut fields, "progress_permille")?;
    let primary_voiceover = decode_voiceover(
        format,
        take_field(format, CTX, &mut fields, "primary_voiceover")?,
    )?;
    let secondary_voiceover = match take_field(format, CTX, &mut fields, "secondary_voiceover")? {
        WireValue::Null => None,
        other => Some(decode_voiceover(format, other)?),
    };
    let primary_subtitle = decode_subtitle(
        format,
        take_field(format, CTX, &mut fields, "primary_subtitle")?,
    )?;
    let secondary_subtitle = match take_field(format, CTX, &mut fields, "secondary_subtitle")? {
        WireValue::Null => None,
        other => Some(decode_subtitle(format, other)?),
    };
    let effective_sync_offset_ms = take_i32(format, CTX, &mut fields, "effective_sync_offset_ms")?;
    let sync_drift_warning = take_bool(format, CTX, &mut fields, "sync_drift_warning")?;
    reject_unknown_fields(format, CTX, &fields)?;
    Ok(ActivePlaybackProjection {
        line_key,
        scene_id,
        speaker_id,
        speaker_label,
        duration_ms,
        playhead_ms,
        progress_permille,
        primary_voiceover,
        secondary_voiceover,
        primary_subtitle,
        secondary_subtitle,
        effective_sync_offset_ms,
        sync_drift_warning,
    })
}

fn decode_voiceover(
    format: &'static str,
    val: WireValue,
) -> Result<VoiceoverTrackProjection, NarrativeMediaSubtitleCodecError> {
    const CTX: &str = "VoiceoverTrackProjection";
    let mut fields = expect_map(format, CTX, val)?;
    let requested_locale = take_str(format, CTX, &mut fields, "requested_locale")?;
    let matched_locale = take_opt_str(format, CTX, &mut fields, "matched_locale")?;
    let origin_mount_id = take_opt_str(format, CTX, &mut fields, "origin_mount_id")?;
    let audio_path = take_opt_str(format, CTX, &mut fields, "audio_path")?;
    let duration_ms = take_u32(format, CTX, &mut fields, "duration_ms")?;
    let status_raw = take_str(format, CTX, &mut fields, "match_status")?;
    let match_status = TrackMatchStatus::from_str_strict(&status_raw).ok_or_else(|| {
        NarrativeMediaSubtitleCodecError::InvalidValue {
            format,
            field: "match_status",
            value: status_raw,
        }
    })?;
    let fallback_depth = take_opt_u8(format, CTX, &mut fields, "fallback_depth")?;
    let muted_missing_badge = take_bool(format, CTX, &mut fields, "muted_missing_badge")?;
    reject_unknown_fields(format, CTX, &fields)?;
    Ok(VoiceoverTrackProjection {
        requested_locale,
        matched_locale,
        origin_mount_id,
        audio_path,
        duration_ms,
        match_status,
        fallback_depth,
        muted_missing_badge,
    })
}

fn decode_subtitle(
    format: &'static str,
    val: WireValue,
) -> Result<SubtitleTrackProjection, NarrativeMediaSubtitleCodecError> {
    const CTX: &str = "SubtitleTrackProjection";
    let mut fields = expect_map(format, CTX, val)?;
    let requested_locale = take_str(format, CTX, &mut fields, "requested_locale")?;
    let matched_locale = take_opt_str(format, CTX, &mut fields, "matched_locale")?;
    let origin_mount_id = take_opt_str(format, CTX, &mut fields, "origin_mount_id")?;
    let status_raw = take_str(format, CTX, &mut fields, "match_status")?;
    let match_status = TrackMatchStatus::from_str_strict(&status_raw).ok_or_else(|| {
        NarrativeMediaSubtitleCodecError::InvalidValue {
            format,
            field: "match_status",
            value: status_raw,
        }
    })?;
    let fallback_depth = take_opt_u8(format, CTX, &mut fields, "fallback_depth")?;
    let dir_raw = take_str(format, CTX, &mut fields, "resolved_direction")?;
    let resolved_direction = resolved_dir_from_str_strict(&dir_raw).ok_or_else(|| {
        NarrativeMediaSubtitleCodecError::InvalidValue {
            format,
            field: "resolved_direction",
            value: dir_raw,
        }
    })?;
    let active_cue = match take_field(format, CTX, &mut fields, "active_cue")? {
        WireValue::Null => None,
        other => Some(decode_active_cue(format, other)?),
    };
    let total_cue_count = take_u32(format, CTX, &mut fields, "total_cue_count")?;
    let has_timeline_conflict = take_bool(format, CTX, &mut fields, "has_timeline_conflict")?;
    reject_unknown_fields(format, CTX, &fields)?;
    Ok(SubtitleTrackProjection {
        requested_locale,
        matched_locale,
        origin_mount_id,
        match_status,
        fallback_depth,
        resolved_direction,
        active_cue,
        total_cue_count,
        has_timeline_conflict,
    })
}

fn decode_active_cue(
    format: &'static str,
    val: WireValue,
) -> Result<ActiveSubtitleCueView, NarrativeMediaSubtitleCodecError> {
    const CTX: &str = "ActiveSubtitleCueView";
    let mut fields = expect_map(format, CTX, val)?;
    let cue_index = take_u32(format, CTX, &mut fields, "cue_index")?;
    let start_ms = take_u32(format, CTX, &mut fields, "start_ms")?;
    let end_ms = take_u32(format, CTX, &mut fields, "end_ms")?;
    let subtitle_key = take_str(format, CTX, &mut fields, "subtitle_key")?;
    let text = take_str(format, CTX, &mut fields, "text")?;
    let dir_raw = take_str(format, CTX, &mut fields, "resolved_direction")?;
    let resolved_direction = resolved_dir_from_str_strict(&dir_raw).ok_or_else(|| {
        NarrativeMediaSubtitleCodecError::InvalidValue {
            format,
            field: "resolved_direction",
            value: dir_raw,
        }
    })?;
    reject_unknown_fields(format, CTX, &fields)?;
    Ok(ActiveSubtitleCueView {
        cue_index,
        start_ms,
        end_ms,
        subtitle_key,
        text,
        resolved_direction,
    })
}

fn decode_line_summary(
    format: &'static str,
    val: WireValue,
) -> Result<NarrativeMediaLineSummaryView, NarrativeMediaSubtitleCodecError> {
    const CTX: &str = "NarrativeMediaLineSummaryView";
    let mut fields = expect_map(format, CTX, val)?;
    let line_key = take_str(format, CTX, &mut fields, "line_key")?;
    let scene_id = take_str(format, CTX, &mut fields, "scene_id")?;
    let speaker_id = take_opt_str(format, CTX, &mut fields, "speaker_id")?;
    let sequence_index = take_u32(format, CTX, &mut fields, "sequence_index")?;
    let is_active = take_bool(format, CTX, &mut fields, "is_active")?;
    let duration_ms = take_u32(format, CTX, &mut fields, "duration_ms")?;

    let pvo_raw = take_str(format, CTX, &mut fields, "primary_voiceover_status")?;
    let primary_voiceover_status =
        TrackMatchStatus::from_str_strict(&pvo_raw).ok_or_else(|| {
            NarrativeMediaSubtitleCodecError::InvalidValue {
                format,
                field: "primary_voiceover_status",
                value: pvo_raw,
            }
        })?;
    let secondary_voiceover_status =
        match take_opt_str(format, CTX, &mut fields, "secondary_voiceover_status")? {
            Some(raw) => Some(TrackMatchStatus::from_str_strict(&raw).ok_or_else(|| {
                NarrativeMediaSubtitleCodecError::InvalidValue {
                    format,
                    field: "secondary_voiceover_status",
                    value: raw,
                }
            })?),
            None => None,
        };
    let psub_raw = take_str(format, CTX, &mut fields, "primary_subtitle_status")?;
    let primary_subtitle_status =
        TrackMatchStatus::from_str_strict(&psub_raw).ok_or_else(|| {
            NarrativeMediaSubtitleCodecError::InvalidValue {
                format,
                field: "primary_subtitle_status",
                value: psub_raw,
            }
        })?;
    let secondary_subtitle_status =
        match take_opt_str(format, CTX, &mut fields, "secondary_subtitle_status")? {
            Some(raw) => Some(TrackMatchStatus::from_str_strict(&raw).ok_or_else(|| {
                NarrativeMediaSubtitleCodecError::InvalidValue {
                    format,
                    field: "secondary_subtitle_status",
                    value: raw,
                }
            })?),
            None => None,
        };

    let has_timeline_conflict = take_bool(format, CTX, &mut fields, "has_timeline_conflict")?;
    let has_sync_drift_warning = take_bool(format, CTX, &mut fields, "has_sync_drift_warning")?;
    let alert_count = take_u32(format, CTX, &mut fields, "alert_count")?;
    let digest_hex = take_str(format, CTX, &mut fields, "line_digest_blake3")?;
    let line_digest_blake3 =
        hex_to_hash(&digest_hex).ok_or_else(|| NarrativeMediaSubtitleCodecError::InvalidValue {
            format,
            field: "line_digest_blake3",
            value: digest_hex,
        })?;
    reject_unknown_fields(format, CTX, &fields)?;

    let summary = NarrativeMediaLineSummaryView {
        line_key,
        scene_id,
        speaker_id,
        sequence_index,
        is_active,
        duration_ms,
        primary_voiceover_status,
        secondary_voiceover_status,
        primary_subtitle_status,
        secondary_subtitle_status,
        has_timeline_conflict,
        has_sync_drift_warning,
        alert_count,
        line_digest_blake3,
    };
    let expected = compute_line_summary_digest(&summary);
    if expected != summary.line_digest_blake3 {
        return Err(NarrativeMediaSubtitleCodecError::DigestMismatch {
            context: CTX,
            declared_hex: hash_to_hex(&summary.line_digest_blake3),
            computed_hex: hash_to_hex(&expected),
        });
    }
    Ok(summary)
}

fn decode_alert(
    format: &'static str,
    val: WireValue,
) -> Result<MediaSubtitleAlertView, NarrativeMediaSubtitleCodecError> {
    const CTX: &str = "MediaSubtitleAlertView";
    let mut fields = expect_map(format, CTX, val)?;
    let kind_raw = take_str(format, CTX, &mut fields, "kind")?;
    let kind = MediaSubtitleAlertKind::from_str_strict(&kind_raw).ok_or_else(|| {
        NarrativeMediaSubtitleCodecError::InvalidValue {
            format,
            field: "kind",
            value: kind_raw,
        }
    })?;
    let sev_raw = take_str(format, CTX, &mut fields, "severity")?;
    let severity = MediaSubtitleAlertSeverity::from_str_strict(&sev_raw).ok_or_else(|| {
        NarrativeMediaSubtitleCodecError::InvalidValue {
            format,
            field: "severity",
            value: sev_raw,
        }
    })?;
    let code = take_str(format, CTX, &mut fields, "code")?;
    let line_key = take_str(format, CTX, &mut fields, "line_key")?;
    let locale_tag = take_str(format, CTX, &mut fields, "locale_tag")?;
    let detail = take_str(format, CTX, &mut fields, "detail")?;
    reject_unknown_fields(format, CTX, &fields)?;
    Ok(MediaSubtitleAlertView {
        kind,
        severity,
        code,
        line_key,
        locale_tag,
        detail,
    })
}

fn reject_unknown_fields(
    format: &'static str,
    context: &'static str,
    fields: &BTreeMap<String, WireValue>,
) -> Result<(), NarrativeMediaSubtitleCodecError> {
    if let Some(extra) = fields.keys().next() {
        return Err(NarrativeMediaSubtitleCodecError::UnknownField {
            format,
            context,
            field: extra.clone(),
        });
    }
    Ok(())
}

fn take_field(
    format: &'static str,
    context: &'static str,
    fields: &mut BTreeMap<String, WireValue>,
    name: &'static str,
) -> Result<WireValue, NarrativeMediaSubtitleCodecError> {
    fields
        .remove(name)
        .ok_or(NarrativeMediaSubtitleCodecError::MissingField {
            format,
            context,
            field: name,
        })
}

fn expect_map(
    format: &'static str,
    field: &'static str,
    val: WireValue,
) -> Result<BTreeMap<String, WireValue>, NarrativeMediaSubtitleCodecError> {
    match val {
        WireValue::Map(map) => Ok(map),
        other => Err(NarrativeMediaSubtitleCodecError::InvalidValue {
            format,
            field,
            value: format!("{other:?}"),
        }),
    }
}

fn expect_list(
    format: &'static str,
    field: &'static str,
    val: WireValue,
) -> Result<Vec<WireValue>, NarrativeMediaSubtitleCodecError> {
    match val {
        WireValue::List(list) => Ok(list),
        other => Err(NarrativeMediaSubtitleCodecError::InvalidValue {
            format,
            field,
            value: format!("{other:?}"),
        }),
    }
}

fn expect_str(
    format: &'static str,
    field: &'static str,
    val: WireValue,
) -> Result<String, NarrativeMediaSubtitleCodecError> {
    match val {
        WireValue::Str(text) => Ok(text),
        other => Err(NarrativeMediaSubtitleCodecError::InvalidValue {
            format,
            field,
            value: format!("{other:?}"),
        }),
    }
}

fn expect_u64(
    format: &'static str,
    field: &'static str,
    val: WireValue,
) -> Result<u64, NarrativeMediaSubtitleCodecError> {
    match val {
        WireValue::UInt(num) => Ok(num),
        WireValue::Int(num) if num >= 0 => Ok(num.cast_unsigned()),
        other => Err(NarrativeMediaSubtitleCodecError::InvalidValue {
            format,
            field,
            value: format!("{other:?}"),
        }),
    }
}

fn expect_u32(
    format: &'static str,
    field: &'static str,
    val: WireValue,
) -> Result<u32, NarrativeMediaSubtitleCodecError> {
    let raw = expect_u64(format, field, val)?;
    u32::try_from(raw).map_err(|_| NarrativeMediaSubtitleCodecError::InvalidValue {
        format,
        field,
        value: raw.to_string(),
    })
}

fn expect_u16(
    format: &'static str,
    field: &'static str,
    val: WireValue,
) -> Result<u16, NarrativeMediaSubtitleCodecError> {
    let raw = expect_u64(format, field, val)?;
    u16::try_from(raw).map_err(|_| NarrativeMediaSubtitleCodecError::InvalidValue {
        format,
        field,
        value: raw.to_string(),
    })
}

fn expect_u8(
    format: &'static str,
    field: &'static str,
    val: WireValue,
) -> Result<u8, NarrativeMediaSubtitleCodecError> {
    let raw = expect_u64(format, field, val)?;
    u8::try_from(raw).map_err(|_| NarrativeMediaSubtitleCodecError::InvalidValue {
        format,
        field,
        value: raw.to_string(),
    })
}

fn expect_i32(
    format: &'static str,
    field: &'static str,
    val: WireValue,
) -> Result<i32, NarrativeMediaSubtitleCodecError> {
    match val {
        WireValue::Int(num) => {
            i32::try_from(num).map_err(|_| NarrativeMediaSubtitleCodecError::InvalidValue {
                format,
                field,
                value: num.to_string(),
            })
        }
        WireValue::UInt(num) => {
            i32::try_from(num).map_err(|_| NarrativeMediaSubtitleCodecError::InvalidValue {
                format,
                field,
                value: num.to_string(),
            })
        }
        other => Err(NarrativeMediaSubtitleCodecError::InvalidValue {
            format,
            field,
            value: format!("{other:?}"),
        }),
    }
}

fn take_str(
    format: &'static str,
    context: &'static str,
    fields: &mut BTreeMap<String, WireValue>,
    name: &'static str,
) -> Result<String, NarrativeMediaSubtitleCodecError> {
    let val = take_field(format, context, fields, name)?;
    expect_str(format, name, val)
}

fn take_opt_str(
    format: &'static str,
    context: &'static str,
    fields: &mut BTreeMap<String, WireValue>,
    name: &'static str,
) -> Result<Option<String>, NarrativeMediaSubtitleCodecError> {
    match take_field(format, context, fields, name)? {
        WireValue::Null => Ok(None),
        WireValue::Str(text) => Ok(Some(text)),
        other => Err(NarrativeMediaSubtitleCodecError::InvalidValue {
            format,
            field: name,
            value: format!("{other:?}"),
        }),
    }
}

fn take_u64(
    format: &'static str,
    context: &'static str,
    fields: &mut BTreeMap<String, WireValue>,
    name: &'static str,
) -> Result<u64, NarrativeMediaSubtitleCodecError> {
    let val = take_field(format, context, fields, name)?;
    expect_u64(format, name, val)
}

fn take_u32(
    format: &'static str,
    context: &'static str,
    fields: &mut BTreeMap<String, WireValue>,
    name: &'static str,
) -> Result<u32, NarrativeMediaSubtitleCodecError> {
    let val = take_field(format, context, fields, name)?;
    expect_u32(format, name, val)
}

fn take_u16(
    format: &'static str,
    context: &'static str,
    fields: &mut BTreeMap<String, WireValue>,
    name: &'static str,
) -> Result<u16, NarrativeMediaSubtitleCodecError> {
    let val = take_field(format, context, fields, name)?;
    expect_u16(format, name, val)
}

fn take_opt_u8(
    format: &'static str,
    context: &'static str,
    fields: &mut BTreeMap<String, WireValue>,
    name: &'static str,
) -> Result<Option<u8>, NarrativeMediaSubtitleCodecError> {
    match take_field(format, context, fields, name)? {
        WireValue::Null => Ok(None),
        other => expect_u8(format, name, other).map(Some),
    }
}

fn take_i32(
    format: &'static str,
    context: &'static str,
    fields: &mut BTreeMap<String, WireValue>,
    name: &'static str,
) -> Result<i32, NarrativeMediaSubtitleCodecError> {
    let val = take_field(format, context, fields, name)?;
    expect_i32(format, name, val)
}

fn take_bool(
    format: &'static str,
    context: &'static str,
    fields: &mut BTreeMap<String, WireValue>,
    name: &'static str,
) -> Result<bool, NarrativeMediaSubtitleCodecError> {
    match take_field(format, context, fields, name)? {
        WireValue::Bool(flag) => Ok(flag),
        other => Err(NarrativeMediaSubtitleCodecError::InvalidValue {
            format,
            field: name,
            value: format!("{other:?}"),
        }),
    }
}

// ============================================================================
// 零依赖严格 JSON / RON 解析器
// ============================================================================

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    const fn new(source: &'a str) -> Self {
        Self {
            bytes: source.as_bytes(),
            pos: 0,
        }
    }

    const fn is_eof(&self) -> bool {
        self.pos >= self.bytes.len()
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\n' | b'\r' | b'\t') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn parse_value(
        &mut self,
        context: &'static str,
    ) -> Result<WireValue, NarrativeMediaSubtitleCodecError> {
        self.skip_ws();
        let Some(ch) = self.peek() else {
            return Err(NarrativeMediaSubtitleCodecError::SyntaxError {
                format: "json",
                offset: self.pos,
                code: "E_UI_NARRATIVE_MEDIA_JSON_UNEXPECTED_EOF",
            });
        };
        match ch {
            b'{' => self.parse_object(context),
            b'[' => self.parse_array(context),
            b'"' => self.parse_string().map(WireValue::Str),
            b't' => self.parse_literal(b"true", WireValue::Bool(true)),
            b'f' => self.parse_literal(b"false", WireValue::Bool(false)),
            b'n' => self.parse_literal(b"null", WireValue::Null),
            b'-' | b'0'..=b'9' => self.parse_number(),
            _ => Err(NarrativeMediaSubtitleCodecError::SyntaxError {
                format: "json",
                offset: self.pos,
                code: "E_UI_NARRATIVE_MEDIA_JSON_UNEXPECTED_TOKEN",
            }),
        }
    }

    fn parse_literal(
        &mut self,
        expected: &[u8],
        value: WireValue,
    ) -> Result<WireValue, NarrativeMediaSubtitleCodecError> {
        if self.bytes[self.pos..].starts_with(expected) {
            self.pos += expected.len();
            Ok(value)
        } else {
            Err(NarrativeMediaSubtitleCodecError::SyntaxError {
                format: "json",
                offset: self.pos,
                code: "E_UI_NARRATIVE_MEDIA_JSON_INVALID_LITERAL",
            })
        }
    }

    fn parse_number(&mut self) -> Result<WireValue, NarrativeMediaSubtitleCodecError> {
        let start = self.pos;
        let negative = if self.peek() == Some(b'-') {
            self.pos += 1;
            true
        } else {
            false
        };
        let digits_start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == digits_start {
            return Err(NarrativeMediaSubtitleCodecError::SyntaxError {
                format: "json",
                offset: start,
                code: "E_UI_NARRATIVE_MEDIA_JSON_INVALID_NUMBER",
            });
        }
        let slice = std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|_| {
            NarrativeMediaSubtitleCodecError::SyntaxError {
                format: "json",
                offset: start,
                code: "E_UI_NARRATIVE_MEDIA_JSON_INVALID_NUMBER",
            }
        })?;
        if negative {
            slice.parse::<i64>().map(WireValue::Int).map_err(|_| {
                NarrativeMediaSubtitleCodecError::SyntaxError {
                    format: "json",
                    offset: start,
                    code: "E_UI_NARRATIVE_MEDIA_JSON_NUMBER_OVERFLOW",
                }
            })
        } else {
            slice.parse::<u64>().map(WireValue::UInt).map_err(|_| {
                NarrativeMediaSubtitleCodecError::SyntaxError {
                    format: "json",
                    offset: start,
                    code: "E_UI_NARRATIVE_MEDIA_JSON_NUMBER_OVERFLOW",
                }
            })
        }
    }

    fn parse_string(&mut self) -> Result<String, NarrativeMediaSubtitleCodecError> {
        if self.peek() != Some(b'"') {
            return Err(NarrativeMediaSubtitleCodecError::SyntaxError {
                format: "json",
                offset: self.pos,
                code: "E_UI_NARRATIVE_MEDIA_JSON_EXPECTED_STRING",
            });
        }
        self.pos += 1;
        let mut out = String::new();
        while !self.is_eof() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    if self.is_eof() {
                        return Err(NarrativeMediaSubtitleCodecError::SyntaxError {
                            format: "json",
                            offset: self.pos,
                            code: "E_UI_NARRATIVE_MEDIA_JSON_UNTERMINATED_ESCAPE",
                        });
                    }
                    let esc = self.bytes[self.pos];
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code_unit = self.parse_hex4()?;
                            let ch = char::from_u32(u32::from(code_unit)).ok_or(
                                NarrativeMediaSubtitleCodecError::SyntaxError {
                                    format: "json",
                                    offset: self.pos,
                                    code: "E_UI_NARRATIVE_MEDIA_JSON_INVALID_UNICODE",
                                },
                            )?;
                            out.push(ch);
                        }
                        _ => {
                            return Err(NarrativeMediaSubtitleCodecError::SyntaxError {
                                format: "json",
                                offset: self.pos,
                                code: "E_UI_NARRATIVE_MEDIA_JSON_INVALID_ESCAPE",
                            });
                        }
                    }
                }
                0x00..=0x1F => {
                    return Err(NarrativeMediaSubtitleCodecError::SyntaxError {
                        format: "json",
                        offset: self.pos,
                        code: "E_UI_NARRATIVE_MEDIA_JSON_UNESCAPED_CONTROL",
                    });
                }
                _ => {
                    let start = self.pos - 1;
                    let rest = std::str::from_utf8(&self.bytes[start..]).map_err(|_| {
                        NarrativeMediaSubtitleCodecError::SyntaxError {
                            format: "json",
                            offset: start,
                            code: "E_UI_NARRATIVE_MEDIA_JSON_INVALID_UTF8",
                        }
                    })?;
                    let ch = rest.chars().next().ok_or(
                        NarrativeMediaSubtitleCodecError::SyntaxError {
                            format: "json",
                            offset: start,
                            code: "E_UI_NARRATIVE_MEDIA_JSON_INVALID_UTF8",
                        },
                    )?;
                    out.push(ch);
                    self.pos = start + ch.len_utf8();
                }
            }
        }
        Err(NarrativeMediaSubtitleCodecError::SyntaxError {
            format: "json",
            offset: self.pos,
            code: "E_UI_NARRATIVE_MEDIA_JSON_UNTERMINATED_STRING",
        })
    }

    fn parse_hex4(&mut self) -> Result<u16, NarrativeMediaSubtitleCodecError> {
        if self.pos + 4 > self.bytes.len() {
            return Err(NarrativeMediaSubtitleCodecError::SyntaxError {
                format: "json",
                offset: self.pos,
                code: "E_UI_NARRATIVE_MEDIA_JSON_SHORT_UNICODE",
            });
        }
        let hex = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4]).map_err(|_| {
            NarrativeMediaSubtitleCodecError::SyntaxError {
                format: "json",
                offset: self.pos,
                code: "E_UI_NARRATIVE_MEDIA_JSON_INVALID_UNICODE",
            }
        })?;
        self.pos += 4;
        u16::from_str_radix(hex, 16).map_err(|_| NarrativeMediaSubtitleCodecError::SyntaxError {
            format: "json",
            offset: self.pos,
            code: "E_UI_NARRATIVE_MEDIA_JSON_INVALID_UNICODE",
        })
    }

    fn parse_array(
        &mut self,
        context: &'static str,
    ) -> Result<WireValue, NarrativeMediaSubtitleCodecError> {
        self.pos += 1;
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(WireValue::List(items));
        }
        loop {
            items.push(self.parse_value(context)?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(WireValue::List(items));
                }
                _ => {
                    return Err(NarrativeMediaSubtitleCodecError::SyntaxError {
                        format: "json",
                        offset: self.pos,
                        code: "E_UI_NARRATIVE_MEDIA_JSON_EXPECTED_ARRAY_DELIM",
                    });
                }
            }
        }
    }

    fn parse_object(
        &mut self,
        context: &'static str,
    ) -> Result<WireValue, NarrativeMediaSubtitleCodecError> {
        self.pos += 1;
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(WireValue::Map(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(NarrativeMediaSubtitleCodecError::SyntaxError {
                    format: "json",
                    offset: self.pos,
                    code: "E_UI_NARRATIVE_MEDIA_JSON_EXPECTED_COLON",
                });
            }
            self.pos += 1;
            let value = self.parse_value(context)?;
            if map.insert(key.clone(), value).is_some() {
                return Err(NarrativeMediaSubtitleCodecError::DuplicateField {
                    format: "json",
                    context,
                    field: key,
                });
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(WireValue::Map(map));
                }
                _ => {
                    return Err(NarrativeMediaSubtitleCodecError::SyntaxError {
                        format: "json",
                        offset: self.pos,
                        code: "E_UI_NARRATIVE_MEDIA_JSON_EXPECTED_OBJECT_DELIM",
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
    const fn new(source: &'a str) -> Self {
        Self {
            bytes: source.as_bytes(),
            pos: 0,
        }
    }

    const fn is_eof(&self) -> bool {
        self.pos >= self.bytes.len()
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws_and_comments(&mut self) {
        loop {
            while let Some(b) = self.peek() {
                if matches!(b, b' ' | b'\n' | b'\r' | b'\t') {
                    self.pos += 1;
                } else {
                    break;
                }
            }
            if self.bytes[self.pos..].starts_with(b"//") {
                self.pos += 2;
                while let Some(b) = self.peek() {
                    self.pos += 1;
                    if b == b'\n' {
                        break;
                    }
                }
                continue;
            }
            break;
        }
    }

    fn parse_value(
        &mut self,
        context: &'static str,
    ) -> Result<WireValue, NarrativeMediaSubtitleCodecError> {
        self.skip_ws_and_comments();
        let Some(ch) = self.peek() else {
            return Err(NarrativeMediaSubtitleCodecError::SyntaxError {
                format: "ron",
                offset: self.pos,
                code: "E_UI_NARRATIVE_MEDIA_RON_UNEXPECTED_EOF",
            });
        };
        match ch {
            b'(' => self.parse_struct_body(context),
            b'[' => self.parse_list(context),
            b'"' => self.parse_string().map(WireValue::Str),
            b'-' | b'0'..=b'9' => self.parse_number(),
            b'A'..=b'Z' | b'a'..=b'z' | b'_' => {
                let ident = self.parse_ident()?;
                self.skip_ws_and_comments();
                match ident.as_str() {
                    "true" => Ok(WireValue::Bool(true)),
                    "false" => Ok(WireValue::Bool(false)),
                    "None" => Ok(WireValue::Null),
                    "Some" => {
                        if self.peek() != Some(b'(') {
                            return Err(NarrativeMediaSubtitleCodecError::SyntaxError {
                                format: "ron",
                                offset: self.pos,
                                code: "E_UI_NARRATIVE_MEDIA_RON_EXPECTED_SOME_LPAREN",
                            });
                        }
                        self.pos += 1;
                        let inner = self.parse_value(context)?;
                        self.skip_ws_and_comments();
                        if self.peek() != Some(b')') {
                            return Err(NarrativeMediaSubtitleCodecError::SyntaxError {
                                format: "ron",
                                offset: self.pos,
                                code: "E_UI_NARRATIVE_MEDIA_RON_EXPECTED_SOME_RPAREN",
                            });
                        }
                        self.pos += 1;
                        Ok(inner)
                    }
                    _ => {
                        if self.peek() == Some(b'(') {
                            self.parse_struct_body(context)
                        } else {
                            Err(NarrativeMediaSubtitleCodecError::SyntaxError {
                                format: "ron",
                                offset: self.pos,
                                code: "E_UI_NARRATIVE_MEDIA_RON_UNEXPECTED_IDENT",
                            })
                        }
                    }
                }
            }
            _ => Err(NarrativeMediaSubtitleCodecError::SyntaxError {
                format: "ron",
                offset: self.pos,
                code: "E_UI_NARRATIVE_MEDIA_RON_UNEXPECTED_TOKEN",
            }),
        }
    }

    fn parse_ident(&mut self) -> Result<String, NarrativeMediaSubtitleCodecError> {
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_alphanumeric() || b == b'_' {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(NarrativeMediaSubtitleCodecError::SyntaxError {
                format: "ron",
                offset: start,
                code: "E_UI_NARRATIVE_MEDIA_RON_EXPECTED_IDENT",
            });
        }
        std::str::from_utf8(&self.bytes[start..self.pos])
            .map(str::to_owned)
            .map_err(|_| NarrativeMediaSubtitleCodecError::SyntaxError {
                format: "ron",
                offset: start,
                code: "E_UI_NARRATIVE_MEDIA_RON_INVALID_UTF8",
            })
    }

    fn parse_number(&mut self) -> Result<WireValue, NarrativeMediaSubtitleCodecError> {
        let start = self.pos;
        let negative = if self.peek() == Some(b'-') {
            self.pos += 1;
            true
        } else {
            false
        };
        let digits_start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == digits_start {
            return Err(NarrativeMediaSubtitleCodecError::SyntaxError {
                format: "ron",
                offset: start,
                code: "E_UI_NARRATIVE_MEDIA_RON_INVALID_NUMBER",
            });
        }
        let slice = std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|_| {
            NarrativeMediaSubtitleCodecError::SyntaxError {
                format: "ron",
                offset: start,
                code: "E_UI_NARRATIVE_MEDIA_RON_INVALID_NUMBER",
            }
        })?;
        if negative {
            slice.parse::<i64>().map(WireValue::Int).map_err(|_| {
                NarrativeMediaSubtitleCodecError::SyntaxError {
                    format: "ron",
                    offset: start,
                    code: "E_UI_NARRATIVE_MEDIA_RON_NUMBER_OVERFLOW",
                }
            })
        } else {
            slice.parse::<u64>().map(WireValue::UInt).map_err(|_| {
                NarrativeMediaSubtitleCodecError::SyntaxError {
                    format: "ron",
                    offset: start,
                    code: "E_UI_NARRATIVE_MEDIA_RON_NUMBER_OVERFLOW",
                }
            })
        }
    }

    fn parse_string(&mut self) -> Result<String, NarrativeMediaSubtitleCodecError> {
        if self.peek() != Some(b'"') {
            return Err(NarrativeMediaSubtitleCodecError::SyntaxError {
                format: "ron",
                offset: self.pos,
                code: "E_UI_NARRATIVE_MEDIA_RON_EXPECTED_STRING",
            });
        }
        self.pos += 1;
        let mut out = String::new();
        while !self.is_eof() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    if self.is_eof() {
                        return Err(NarrativeMediaSubtitleCodecError::SyntaxError {
                            format: "ron",
                            offset: self.pos,
                            code: "E_UI_NARRATIVE_MEDIA_RON_UNTERMINATED_ESCAPE",
                        });
                    }
                    let esc = self.bytes[self.pos];
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            if self.peek() != Some(b'{') {
                                return Err(NarrativeMediaSubtitleCodecError::SyntaxError {
                                    format: "ron",
                                    offset: self.pos,
                                    code: "E_UI_NARRATIVE_MEDIA_RON_INVALID_UNICODE",
                                });
                            }
                            self.pos += 1;
                            let hex_start = self.pos;
                            while let Some(hb) = self.peek() {
                                if hb == b'}' {
                                    break;
                                }
                                self.pos += 1;
                            }
                            if self.peek() != Some(b'}') {
                                return Err(NarrativeMediaSubtitleCodecError::SyntaxError {
                                    format: "ron",
                                    offset: self.pos,
                                    code: "E_UI_NARRATIVE_MEDIA_RON_INVALID_UNICODE",
                                });
                            }
                            let hex = std::str::from_utf8(&self.bytes[hex_start..self.pos])
                                .map_err(|_| NarrativeMediaSubtitleCodecError::SyntaxError {
                                    format: "ron",
                                    offset: hex_start,
                                    code: "E_UI_NARRATIVE_MEDIA_RON_INVALID_UNICODE",
                                })?;
                            self.pos += 1;
                            let code = u32::from_str_radix(hex, 16).map_err(|_| {
                                NarrativeMediaSubtitleCodecError::SyntaxError {
                                    format: "ron",
                                    offset: hex_start,
                                    code: "E_UI_NARRATIVE_MEDIA_RON_INVALID_UNICODE",
                                }
                            })?;
                            let ch = char::from_u32(code).ok_or(
                                NarrativeMediaSubtitleCodecError::SyntaxError {
                                    format: "ron",
                                    offset: hex_start,
                                    code: "E_UI_NARRATIVE_MEDIA_RON_INVALID_UNICODE",
                                },
                            )?;
                            out.push(ch);
                        }
                        _ => {
                            return Err(NarrativeMediaSubtitleCodecError::SyntaxError {
                                format: "ron",
                                offset: self.pos,
                                code: "E_UI_NARRATIVE_MEDIA_RON_INVALID_ESCAPE",
                            });
                        }
                    }
                }
                _ => {
                    let start = self.pos - 1;
                    let rest = std::str::from_utf8(&self.bytes[start..]).map_err(|_| {
                        NarrativeMediaSubtitleCodecError::SyntaxError {
                            format: "ron",
                            offset: start,
                            code: "E_UI_NARRATIVE_MEDIA_RON_INVALID_UTF8",
                        }
                    })?;
                    let ch = rest.chars().next().ok_or(
                        NarrativeMediaSubtitleCodecError::SyntaxError {
                            format: "ron",
                            offset: start,
                            code: "E_UI_NARRATIVE_MEDIA_RON_INVALID_UTF8",
                        },
                    )?;
                    out.push(ch);
                    self.pos = start + ch.len_utf8();
                }
            }
        }
        Err(NarrativeMediaSubtitleCodecError::SyntaxError {
            format: "ron",
            offset: self.pos,
            code: "E_UI_NARRATIVE_MEDIA_RON_UNTERMINATED_STRING",
        })
    }

    fn parse_list(
        &mut self,
        context: &'static str,
    ) -> Result<WireValue, NarrativeMediaSubtitleCodecError> {
        self.pos += 1;
        let mut items = Vec::new();
        loop {
            self.skip_ws_and_comments();
            if self.peek() == Some(b']') {
                self.pos += 1;
                return Ok(WireValue::List(items));
            }
            items.push(self.parse_value(context)?);
            self.skip_ws_and_comments();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(WireValue::List(items));
                }
                _ => {
                    return Err(NarrativeMediaSubtitleCodecError::SyntaxError {
                        format: "ron",
                        offset: self.pos,
                        code: "E_UI_NARRATIVE_MEDIA_RON_EXPECTED_LIST_DELIM",
                    });
                }
            }
        }
    }

    fn parse_struct_body(
        &mut self,
        context: &'static str,
    ) -> Result<WireValue, NarrativeMediaSubtitleCodecError> {
        self.pos += 1;
        let mut map = BTreeMap::new();
        loop {
            self.skip_ws_and_comments();
            if self.peek() == Some(b')') {
                self.pos += 1;
                return Ok(WireValue::Map(map));
            }
            let field = self.parse_ident()?;
            self.skip_ws_and_comments();
            if self.peek() != Some(b':') {
                return Err(NarrativeMediaSubtitleCodecError::SyntaxError {
                    format: "ron",
                    offset: self.pos,
                    code: "E_UI_NARRATIVE_MEDIA_RON_EXPECTED_COLON",
                });
            }
            self.pos += 1;
            let value = self.parse_value(context)?;
            if map.insert(field.clone(), value).is_some() {
                return Err(NarrativeMediaSubtitleCodecError::DuplicateField {
                    format: "ron",
                    context,
                    field,
                });
            }
            self.skip_ws_and_comments();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b')') => {
                    self.pos += 1;
                    return Ok(WireValue::Map(map));
                }
                _ => {
                    return Err(NarrativeMediaSubtitleCodecError::SyntaxError {
                        format: "ron",
                        offset: self.pos,
                        code: "E_UI_NARRATIVE_MEDIA_RON_EXPECTED_STRUCT_DELIM",
                    });
                }
            }
        }
    }
}

// ============================================================================
// 格式化辅助函数
// ============================================================================

fn write_hex_32_into(out: &mut String, bytes: &[u8; 32]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    out.clear();
    out.reserve(64);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
}

fn push_u32_into(out: &mut String, value: u32) {
    let _ = write!(out, "{value}");
}

fn push_u64_into(out: &mut String, value: u64) {
    let _ = write!(out, "{value}");
}

fn push_i32_into(out: &mut String, value: i32) {
    let _ = write!(out, "{value}");
}

fn push_bool_into(out: &mut String, value: bool) {
    out.push_str(if value { "true" } else { "false" });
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
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn push_json_opt_str(out: &mut String, value: Option<&str>) {
    match value {
        Some(text) => push_json_str(out, text),
        None => out.push_str("null"),
    }
}

fn push_json_opt_u32(out: &mut String, value: Option<u32>) {
    match value {
        Some(num) => push_u32_into(out, num),
        None => out.push_str("null"),
    }
}

fn push_ron_str(out: &mut String, value: &str) {
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{{{:x}}}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn push_ron_opt_str(out: &mut String, value: Option<&str>) {
    match value {
        Some(text) => {
            out.push_str("Some(");
            push_ron_str(out, text);
            out.push(')');
        }
        None => out.push_str("None"),
    }
}

fn push_ron_opt_u32(out: &mut String, value: Option<u32>) {
    match value {
        Some(num) => {
            out.push_str("Some(");
            push_u32_into(out, num);
            out.push(')');
        }
        None => out.push_str("None"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_lines() -> Vec<NarrativePlaybackLineInput> {
        vec![
            NarrativePlaybackLineInput::new("ch1.intro.001", "scene.ch1_intro", 1)
                .with_speaker("narrator", "Narrator")
                .with_binding(
                    NarrativeTrackBindingInput::new("en-US", "base")
                        .with_voiceover("audio/vo/en-US/ch1_intro_001.ogg", 2_500)
                        .with_subtitle_cues(vec![
                            NarrativeMediaSubtitleCueInput::new(
                                0,
                                1_200,
                                "narrative.ch1.intro.001.p1",
                                "The northern spire awakens.",
                            ),
                            NarrativeMediaSubtitleCueInput::new(
                                1_200,
                                2_500,
                                "narrative.ch1.intro.001.p2",
                                "Hold fast to the lantern.",
                            ),
                        ]),
                )
                .with_binding(
                    NarrativeTrackBindingInput::new("zh-Hant", "base")
                        .with_voiceover("audio/vo/zh-Hant/ch1_intro_001.ogg", 2_600)
                        .with_subtitle_cues(vec![NarrativeMediaSubtitleCueInput::new(
                            0,
                            2_600,
                            "narrative.ch1.intro.001.zh_hant",
                            "北方尖塔正在甦醒，握緊你的提燈。",
                        )]),
                ),
            NarrativePlaybackLineInput::new("ch1.intro.002", "scene.ch1_intro", 2)
                .with_speaker("hero", "Hero")
                .with_binding(
                    NarrativeTrackBindingInput::new("en-US", "base")
                        .with_subtitle_key("narrative.ch1.intro.002", "Wait—what was that sound?"),
                ),
        ]
    }

    #[test]
    fn timeline_playback_and_roundtrip_work() {
        let mut vm = NarrativeMediaSubtitleViewModel::from_lines("en-US", "en-US", &sample_lines())
            .expect("build model");
        let res = vm
            .dispatch(NarrativeMediaSubtitleAction::ResumePlayback)
            .expect("resume");
        assert_eq!(res.view.transport_state, PlaybackTransportState::Playing);
        assert_eq!(
            res.view
                .active_playback
                .as_ref()
                .expect("active")
                .primary_subtitle
                .active_cue
                .as_ref()
                .expect("cue 0")
                .subtitle_key,
            "narrative.ch1.intro.001.p1"
        );

        let adv = vm
            .dispatch(NarrativeMediaSubtitleAction::AdvanceTimeline { delta_ms: 1_500 })
            .expect("advance");
        assert_eq!(
            adv.view
                .active_playback
                .as_ref()
                .expect("active")
                .primary_subtitle
                .active_cue
                .as_ref()
                .expect("cue 1")
                .subtitle_key,
            "narrative.ch1.intro.001.p2"
        );

        let json = adv.view.to_json();
        let ron = adv.view.to_ron();
        assert_eq!(
            parse_narrative_media_subtitle_view_json_strict(&json).expect("json"),
            adv.view
        );
        assert_eq!(
            parse_narrative_media_subtitle_view_ron_strict(&ron).expect("ron"),
            adv.view
        );
    }
}
