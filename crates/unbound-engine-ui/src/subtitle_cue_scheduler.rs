//! 确定性多轨字幕 Cue 排队调度器、说话人色标与阅读速率自适应停留引擎。
//!
//! 本模块是 `unbound-engine-ui` 多轨字幕调度的单一真值源（SSOT），在无头纯 Rust 环境下
//! 提供跨平台逐比特一致、零 Panic、完整兼容 `--no-default-features` 的字幕治理管线：
//! - **三类字幕轨道与优先级仲裁**：统一调度 [`SubtitleTrack::Dialogue`]（主对话）、
//!   [`SubtitleTrack::ClosedCaption`]（无障碍封闭字幕）与 [`SubtitleTrack::Ambient`]（环境语音）。
//! - **纯整数阅读速率自适应停留**：根据拉丁词数、CJK 表意字数与标点符号数，按
//!   `reading_speed_permille` 与逻辑 Tick 频率以纯整数算术计算最小/最大停留 Tick，避免短句闪退
//!   与长句霸屏。
//! - **同屏槽位上限、优先级抢占与同说话人替换**：支持 `max_visible_slots` 限制、优先级抢占、
//!   `replace_same_speaker` 实时顶替、方向提示标记、说话人确定性色标与过期自动退场。
//! - **显式边界防御**：对空文本/空 ID/空本地化键、零阅读速率、零槽位上限与逆序 Tick 做显式
//!   校验与安全降级（零 Panic）。
//! - **域隔离 BLAKE3 哈希与 PIE 零残留**：全量采用 `BTreeMap`/`BTreeSet` 与整数逻辑 Tick，
//!   提供 [`SubtitleCueScheduler::state_hash`] 与 [`SubtitleCueScheduler::frame_hash`]，并完整
//!   实现 [`PieParticipant`] 快照捕获、复位与退出恢复。

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use unbound_engine_core::{Blake3Hasher, PieParticipant, hash_to_hex};

/// [`SubtitleCueScheduler::state_hash`] 使用的域隔离 BLAKE3 前缀。
pub const SUBTITLE_CUE_STATE_HASH_DOMAIN: &str =
    "unbound-engine-ui.subtitle-cue-scheduler.state.v1";

/// [`SubtitleCueScheduler::frame_hash`] 使用的域隔离 BLAKE3 前缀。
pub const SUBTITLE_CUE_FRAME_HASH_DOMAIN: &str =
    "unbound-engine-ui.subtitle-cue-scheduler.frame.v1";

/// 说话人默认色标派生使用的域隔离 BLAKE3 前缀。
pub const SUBTITLE_SPEAKER_COLOR_HASH_DOMAIN: &str =
    "unbound-engine-ui.subtitle-cue-scheduler.speaker-color.v1";

/// [`PieParticipant::participant_name`] 规范标识。
pub const SUBTITLE_CUE_PIE_PARTICIPANT_NAME: &str = "ui_subtitle_cue_scheduler";

/// 默认逻辑仿真帧率（Ticks / 秒）。
pub const DEFAULT_SUBTITLE_TICKS_PER_SECOND: u32 = 60;

/// 默认同屏最大可见字幕槽位上限。
pub const DEFAULT_SUBTITLE_MAX_VISIBLE_SLOTS: usize = 3;

/// 默认排队缓冲区最大容量。
pub const DEFAULT_SUBTITLE_MAX_PENDING_QUEUE: usize = 32;

/// 默认无障碍阅读速率倍率（千分比，1000 = 1.0x 标准速率）。
pub const DEFAULT_SUBTITLE_READING_SPEED_PERMILLE: u32 = 1000;

/// 允许的最小阅读速率倍率（千分比，250 = 0.25x 极慢阅读）。
pub const MIN_SUBTITLE_READING_SPEED_PERMILLE: u32 = 250;

/// 允许的最大阅读速率倍率（千分比，4000 = 4.0x 极快阅读）。
pub const MAX_SUBTITLE_READING_SPEED_PERMILLE: u32 = 4000;

/// 基础起读引导时长（按 60Hz 基准计，36 Ticks = 0.6s）。
pub const SUBTITLE_BASE_LEAD_IN_TICKS: u32 = 36;

/// SSOT 权重：单个拉丁词标准阅读微秒数（320ms ≈ 187.5 WPM）。
pub const SUBTITLE_LATIN_WORD_WEIGHT_US: u64 = 320_000;

/// SSOT 权重：单个 CJK 表意/假名/韩文字符标准阅读微秒数（160ms ≈ 375 字/分）。
pub const SUBTITLE_CJK_CHAR_WEIGHT_US: u64 = 160_000;

/// SSOT 权重：单个标点/符号/数字等附加停顿微秒数（50ms）。
pub const SUBTITLE_SYMBOL_CHAR_WEIGHT_US: u64 = 50_000;

/// 默认最小可读停留时长（60Hz 下 90 Ticks = 1.5s，防短句闪退）。
pub const DEFAULT_SUBTITLE_MIN_HOLD_TICKS: u32 = 90;

/// 默认最大单条停留时长（60Hz 下 600 Ticks = 10.0s，防长句霸屏）。
pub const DEFAULT_SUBTITLE_MAX_HOLD_TICKS: u32 = 600;

/// 默认说话人活跃冷却窗口（Ticks）。
pub const DEFAULT_SUBTITLE_SPEAKER_COOLDOWN_TICKS: u32 = 15;

/// 默认说话人高对比度色标调色板（RGBA，8 色循环映射）。
pub const DEFAULT_SUBTITLE_SPEAKER_PALETTE: [SubtitleSpeakerColor; 8] = [
    SubtitleSpeakerColor::rgba(245, 208, 97, 255), // 琥珀金
    SubtitleSpeakerColor::rgba(116, 199, 236, 255), // 天空蓝
    SubtitleSpeakerColor::rgba(166, 227, 161, 255), // 薄荷绿
    SubtitleSpeakerColor::rgba(243, 139, 168, 255), // 珊瑚粉
    SubtitleSpeakerColor::rgba(203, 166, 247, 255), // 薰衣草紫
    SubtitleSpeakerColor::rgba(250, 179, 135, 255), // 柔橘色
    SubtitleSpeakerColor::rgba(148, 226, 213, 255), // 青碧色
    SubtitleSpeakerColor::rgba(242, 205, 205, 255), // 柔白粉
];

/// 字幕轨道类型。
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SubtitleTrack {
    /// 主对话轨道（默认最高轨道优先级）。
    Dialogue,
    /// 无障碍封闭字幕轨道（Closed Caption，重要音效与状态提示）。
    ClosedCaption,
    /// NPC 环境语音与背景闲聊轨道。
    Ambient,
}

impl SubtitleTrack {
    /// 返回用于哈希与序列化的稳定判别值。
    #[must_use]
    pub const fn discriminant(self) -> u32 {
        match self {
            Self::Dialogue => 1,
            Self::ClosedCaption => 2,
            Self::Ambient => 3,
        }
    }

    /// 返回轨道固有排序权重（数值越大优先级越高）。
    #[must_use]
    pub const fn track_rank(self) -> u8 {
        match self {
            Self::Dialogue => 3,
            Self::ClosedCaption => 2,
            Self::Ambient => 1,
        }
    }

    /// 返回该轨道的推荐默认优先级数值。
    #[must_use]
    pub const fn default_priority(self) -> u16 {
        match self {
            Self::Dialogue => 300,
            Self::ClosedCaption => 200,
            Self::Ambient => 100,
        }
    }
}

/// 字幕声源方向提示标记（用于无障碍定向指示箭头）。
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SubtitleDirectionHint {
    /// 无方向指示。
    #[default]
    None,
    /// 声源位于左侧。
    Left,
    /// 声源位于右侧。
    Right,
    /// 声源位于前方。
    Front,
    /// 声源位于后方。
    Behind,
    /// 声源位于上方。
    Above,
    /// 声源位于下方。
    Below,
}

impl SubtitleDirectionHint {
    /// 返回用于哈希与序列化的稳定判别值。
    #[must_use]
    pub const fn discriminant(self) -> u32 {
        match self {
            Self::None => 0,
            Self::Left => 1,
            Self::Right => 2,
            Self::Front => 3,
            Self::Behind => 4,
            Self::Above => 5,
            Self::Below => 6,
        }
    }
}

/// 说话人色标（RGBA8）。
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SubtitleSpeakerColor {
    /// 红色通道。
    pub r: u8,
    /// 绿色通道。
    pub g: u8,
    /// 蓝色通道。
    pub b: u8,
    /// 透明度通道。
    pub a: u8,
}

impl SubtitleSpeakerColor {
    /// 构造 RGBA 说话人色标。
    #[must_use]
    pub const fn rgba(r: u8, g: u8, b: u8, a: u8) -> Self {
        Self { r, g, b, a }
    }

    /// 打包为大端 `0xRRGGBBAA` 整数。
    #[must_use]
    pub const fn to_u32(self) -> u32 {
        ((self.r as u32) << 24) | ((self.g as u32) << 16) | ((self.b as u32) << 8) | (self.a as u32)
    }
}

impl Default for SubtitleSpeakerColor {
    fn default() -> Self {
        DEFAULT_SUBTITLE_SPEAKER_PALETTE[0]
    }
}

/// 字幕文本长度统计指标（区分拉丁词、CJK 字符与标点符号）。
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SubtitleTextMetrics {
    /// 拉丁/字母数字单词数量。
    pub latin_words: u32,
    /// 中日韩表意文字、假名与韩文音节数量。
    pub cjk_chars: u32,
    /// 标点、符号与其他非空白可见字符数量。
    pub symbol_chars: u32,
    /// 非空白可见字符总数。
    pub total_chars: u32,
}

impl SubtitleTextMetrics {
    /// 从 UTF-8 字幕文本确定性地统计拉丁词数、CJK 字数与标点符号数。
    #[must_use]
    pub fn from_text(text: &str) -> Self {
        let mut latin_words: u32 = 0;
        let mut cjk_chars: u32 = 0;
        let mut symbol_chars: u32 = 0;
        let mut total_chars: u32 = 0;
        let mut in_latin_word = false;

        for ch in text.chars() {
            if ch.is_whitespace() || ch.is_control() {
                in_latin_word = false;
                continue;
            }
            total_chars = total_chars.saturating_add(1);
            if is_cjk_char(ch) {
                in_latin_word = false;
                cjk_chars = cjk_chars.saturating_add(1);
            } else if ch.is_alphanumeric() {
                if !in_latin_word {
                    latin_words = latin_words.saturating_add(1);
                    in_latin_word = true;
                }
            } else {
                in_latin_word = false;
                symbol_chars = symbol_chars.saturating_add(1);
            }
        }

        Self {
            latin_words,
            cjk_chars,
            symbol_chars,
            total_chars,
        }
    }

    /// 判断文本指标是否为空（无任何有效可读内容）。
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.latin_words == 0
            && self.cjk_chars == 0
            && self.symbol_chars == 0
            && self.total_chars == 0
    }
}

/// 单条字幕停留时长计算结果。
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SubtitleHoldBounds {
    /// 未钳制前的原始计算（或显式指定）停留 Tick。
    pub computed_ticks: u32,
    /// 本次生效的最小停留 Tick 下限。
    pub min_ticks: u32,
    /// 本次生效的最大停留 Tick 上限。
    pub max_ticks: u32,
    /// 最终钳制后的确定性停留 Tick。
    pub clamped_ticks: u32,
}

/// 字幕调度器配置。
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SubtitleSchedulerConfig {
    /// 同屏最大可见字幕槽位数（允许设为 0，此时不展示任何槽位且零 Panic）。
    pub max_visible_slots: usize,
    /// 排队缓冲区最大容量。
    pub max_pending_queue: usize,
    /// 逻辑仿真帧率（Ticks / 秒）。
    pub ticks_per_second: u32,
    /// 无障碍阅读速率倍率（千分比，1000 = 1.0x）。
    pub reading_speed_permille: u32,
    /// 最小可读停留时长（Ticks）。
    pub min_hold_ticks: u32,
    /// 最大单条停留时长（Ticks）。
    pub max_hold_ticks: u32,
    /// 说话人冷却记录窗口（Ticks）。
    pub speaker_cooldown_ticks: u32,
}

impl Default for SubtitleSchedulerConfig {
    fn default() -> Self {
        Self {
            max_visible_slots: DEFAULT_SUBTITLE_MAX_VISIBLE_SLOTS,
            max_pending_queue: DEFAULT_SUBTITLE_MAX_PENDING_QUEUE,
            ticks_per_second: DEFAULT_SUBTITLE_TICKS_PER_SECOND,
            reading_speed_permille: DEFAULT_SUBTITLE_READING_SPEED_PERMILLE,
            min_hold_ticks: DEFAULT_SUBTITLE_MIN_HOLD_TICKS,
            max_hold_ticks: DEFAULT_SUBTITLE_MAX_HOLD_TICKS,
            speaker_cooldown_ticks: DEFAULT_SUBTITLE_SPEAKER_COOLDOWN_TICKS,
        }
    }
}

impl SubtitleSchedulerConfig {
    /// 显式校验配置中的非法边界参数（零阅读速率、零帧率或倒置停留区间）。
    pub fn validate(&self) -> Result<(), SubtitleCueError> {
        if self.reading_speed_permille == 0 {
            return Err(SubtitleCueError::ZeroReadingSpeed);
        }
        if self.ticks_per_second == 0 {
            return Err(SubtitleCueError::ZeroTicksPerSecond);
        }
        if self.min_hold_ticks > self.max_hold_ticks {
            return Err(SubtitleCueError::InvalidHoldBounds {
                min_hold_ticks: self.min_hold_ticks,
                max_hold_ticks: self.max_hold_ticks,
            });
        }
        Ok(())
    }

    /// 返回经过安全防呆钳制后的配置副本（永不除零、永不倒置上下界）。
    #[must_use]
    pub const fn sanitized(self) -> Self {
        let ticks_per_second = if self.ticks_per_second == 0 {
            DEFAULT_SUBTITLE_TICKS_PER_SECOND
        } else {
            self.ticks_per_second
        };
        let reading_speed_permille = if self.reading_speed_permille == 0 {
            DEFAULT_SUBTITLE_READING_SPEED_PERMILLE
        } else if self.reading_speed_permille < MIN_SUBTITLE_READING_SPEED_PERMILLE {
            MIN_SUBTITLE_READING_SPEED_PERMILLE
        } else if self.reading_speed_permille > MAX_SUBTITLE_READING_SPEED_PERMILLE {
            MAX_SUBTITLE_READING_SPEED_PERMILLE
        } else {
            self.reading_speed_permille
        };
        let min_hold_ticks = if self.min_hold_ticks == 0 {
            1
        } else {
            self.min_hold_ticks
        };
        let max_hold_ticks = if self.max_hold_ticks < min_hold_ticks {
            min_hold_ticks
        } else {
            self.max_hold_ticks
        };
        Self {
            max_visible_slots: self.max_visible_slots,
            max_pending_queue: self.max_pending_queue,
            ticks_per_second,
            reading_speed_permille,
            min_hold_ticks,
            max_hold_ticks,
            speaker_cooldown_ticks: self.speaker_cooldown_ticks,
        }
    }
}

/// 字幕调度器校验与边界防御错误。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SubtitleCueError {
    /// `cue_id` 为空或全空白。
    EmptyCueId,
    /// `loc_key` 为空或全空白。
    EmptyLocKey,
    /// 字幕文本统计指标为空（无可读字符或词数）。
    EmptyTextMetrics,
    /// 无障碍阅读速率倍率为 0。
    ZeroReadingSpeed,
    /// 逻辑帧率为 0。
    ZeroTicksPerSecond,
    /// 最小/最大停留 Tick 上下界倒置。
    InvalidHoldBounds {
        /// 配置的最小停留 Tick。
        min_hold_ticks: u32,
        /// 配置的最大停留 Tick。
        max_hold_ticks: u32,
    },
    /// 同屏可见槽位上限为 0，无法分配可见槽。
    ZeroVisibleSlots,
    /// 推进 Tick 小于当前已推进的逻辑 Tick（逆序 Tick）。
    RetrogradeTick {
        /// 调度器当前逻辑 Tick。
        current_tick: u64,
        /// 请求推进的目标逻辑 Tick。
        requested_tick: u64,
    },
}

impl fmt::Display for SubtitleCueError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyCueId => write!(f, "subtitle cue_id must not be empty"),
            Self::EmptyLocKey => write!(f, "subtitle loc_key must not be empty"),
            Self::EmptyTextMetrics => {
                write!(f, "subtitle text_metrics must contain readable content")
            }
            Self::ZeroReadingSpeed => write!(f, "reading_speed_permille must be greater than zero"),
            Self::ZeroTicksPerSecond => write!(f, "ticks_per_second must be greater than zero"),
            Self::InvalidHoldBounds {
                min_hold_ticks,
                max_hold_ticks,
            } => write!(
                f,
                "invalid hold bounds: min_hold_ticks ({min_hold_ticks}) > max_hold_ticks ({max_hold_ticks})"
            ),
            Self::ZeroVisibleSlots => {
                write!(f, "max_visible_slots is zero; subtitle cannot be displayed")
            }
            Self::RetrogradeTick {
                current_tick,
                requested_tick,
            } => write!(
                f,
                "retrograde tick ignored: requested_tick ({requested_tick}) < current_tick ({current_tick})"
            ),
        }
    }
}

impl std::error::Error for SubtitleCueError {}

/// 单条字幕调度请求。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubtitleCueRequest {
    /// 字幕 Cue 唯一标识（同时作为同 Tick 乱序提交时的规范决胜键）。
    pub cue_id: String,
    /// 所属字幕轨道。
    pub track: SubtitleTrack,
    /// 说话人标识（可用于色标映射、冷却追踪与同说话人替换）。
    pub speaker_id: String,
    /// 本地化键。
    pub loc_key: String,
    /// 文本长度统计指标（拉丁词/CJK 字数/标点）。
    pub text_metrics: SubtitleTextMetrics,
    /// 调度优先级（数值越大优先级越高）。
    pub priority: u16,
    /// 可选显式停留时长（Ticks）；为 `None` 或 `Some(0)` 时使用阅读速率自适应引擎。
    pub explicit_duration_ticks: Option<u32>,
    /// 若为 `true`，新字幕激活或入队时将替换同说话人现有字幕。
    pub replace_same_speaker: bool,
    /// 声源方向提示标记。
    pub direction_hint: SubtitleDirectionHint,
    /// 可选单条说话人色标覆盖。
    pub speaker_color_override: Option<SubtitleSpeakerColor>,
}

impl SubtitleCueRequest {
    /// 便捷构造一条带文本自动度量的字幕请求。
    #[must_use]
    pub fn from_text(
        cue_id: impl Into<String>,
        track: SubtitleTrack,
        speaker_id: impl Into<String>,
        loc_key: impl Into<String>,
        rendered_text: &str,
    ) -> Self {
        Self {
            cue_id: cue_id.into(),
            track,
            speaker_id: speaker_id.into(),
            loc_key: loc_key.into(),
            text_metrics: SubtitleTextMetrics::from_text(rendered_text),
            priority: track.default_priority(),
            explicit_duration_ticks: None,
            replace_same_speaker: false,
            direction_hint: SubtitleDirectionHint::None,
            speaker_color_override: None,
        }
    }

    /// 显式校验请求字段合法性。
    pub fn validate(&self) -> Result<(), SubtitleCueError> {
        if self.cue_id.trim().is_empty() {
            return Err(SubtitleCueError::EmptyCueId);
        }
        if self.loc_key.trim().is_empty() {
            return Err(SubtitleCueError::EmptyLocKey);
        }
        if self.text_metrics.is_empty() {
            return Err(SubtitleCueError::EmptyTextMetrics);
        }
        Ok(())
    }
}

/// 当前正在屏幕呈现的活跃字幕槽位。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActiveSubtitleSlot {
    /// 当前帧规范槽位索引（`0..max_visible_slots`）。
    pub slot_index: usize,
    /// 字幕 Cue 唯一标识。
    pub cue_id: String,
    /// 所属字幕轨道。
    pub track: SubtitleTrack,
    /// 说话人标识。
    pub speaker_id: String,
    /// 解析后的说话人色标。
    pub speaker_color: SubtitleSpeakerColor,
    /// 本地化键。
    pub loc_key: String,
    /// 调度优先级。
    pub priority: u16,
    /// 声源方向提示标记。
    pub direction_hint: SubtitleDirectionHint,
    /// 激活起始逻辑 Tick。
    pub start_tick: u64,
    /// 预计过期逻辑 Tick（`start_tick + duration_ticks`）。
    pub expire_tick: u64,
    /// 总计划停留时长（Ticks）。
    pub duration_ticks: u32,
    /// 截至当前 Tick 的剩余停留时长（Ticks）。
    pub remaining_ticks: u32,
    /// 是否启用了同说话人替换策略。
    pub replace_same_speaker: bool,
}

/// 单步逻辑 Tick 推进后的调度报告。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SubtitleStepReport {
    /// 本步结算后的调度器当前逻辑 Tick。
    pub tick: u64,
    /// 若本步收到逆序 Tick 且被安全忽略，则为 `true`。
    pub retrograde_ignored: bool,
    /// 本步因到期自然退场的 `cue_id` 列表（确定性有序）。
    pub expired_cue_ids: Vec<String>,
    /// 本步从排队缓冲新激活上屏的 `cue_id` 列表。
    pub activated_cue_ids: Vec<String>,
    /// 本步因高优先级抢占而被提前淘汰的 `cue_id` 列表。
    pub preempted_cue_ids: Vec<String>,
    /// 本步因 `replace_same_speaker` 被同说话人新句顶替的 `cue_id` 列表。
    pub replaced_cue_ids: Vec<String>,
    /// 本步因队列容量上限或 0 槽位上限被丢弃的 `cue_id` 列表。
    pub dropped_cue_ids: Vec<String>,
    /// 本步结算后的活跃可见槽位数量。
    pub active_count: usize,
    /// 本步结算后的排队缓冲数量。
    pub pending_count: usize,
    /// 本步结算后的可见槽位域隔离 BLAKE3 帧摘要。
    pub frame_hash: [u8; 32],
}

/// 字幕调度器累计遥测计数（纯整数，参与状态哈希）。
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct SubtitleSchedulerTelemetry {
    /// 累计受理的合法字幕请求数。
    pub submitted_count: u64,
    /// 累计被校验拒绝的非法请求数。
    pub rejected_count: u64,
    /// 累计激活上屏的字幕数。
    pub activated_count: u64,
    /// 累计自然过期退场的字幕数。
    pub expired_count: u64,
    /// 累计因高优先级抢占退场的字幕数。
    pub preempted_count: u64,
    /// 累计因同说话人替换退场的字幕数。
    pub replaced_count: u64,
    /// 累计因缓冲满或零槽位上限被丢弃的字幕数。
    pub dropped_count: u64,
    /// 累计拦截并忽略的逆序 Tick 次数。
    pub retrograde_tick_count: u64,
}

/// 排队缓冲中的确定性排序键（不依赖同 Tick 提交顺序）。
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct PendingSortKey {
    priority_desc: Reverse<u16>,
    track_rank_desc: Reverse<u8>,
    enqueued_tick: u64,
    cue_id: String,
}

/// 排队缓冲中的字幕条目。
#[derive(Clone, Debug, PartialEq, Eq)]
struct PendingSubtitleCue {
    cue_id: String,
    track: SubtitleTrack,
    speaker_id: String,
    speaker_color: SubtitleSpeakerColor,
    loc_key: String,
    priority: u16,
    duration_ticks: u32,
    replace_same_speaker: bool,
    direction_hint: SubtitleDirectionHint,
    enqueued_tick: u64,
}

impl PendingSubtitleCue {
    fn sort_key(&self) -> PendingSortKey {
        PendingSortKey {
            priority_desc: Reverse(self.priority),
            track_rank_desc: Reverse(self.track.track_rank()),
            enqueued_tick: self.enqueued_tick,
            cue_id: self.cue_id.clone(),
        }
    }
}

/// PIE 快照载荷（私有，不直接参与 `state_hash`）。
#[derive(Clone, Debug, PartialEq, Eq)]
struct SubtitleSchedulerPieSnapshot {
    config: SubtitleSchedulerConfig,
    current_tick: u64,
    has_ticked: bool,
    speaker_palette: BTreeMap<String, SubtitleSpeakerColor>,
    speaker_cooldowns: BTreeMap<String, u64>,
    staged_inbox: BTreeMap<String, SubtitleCueRequest>,
    pending: BTreeMap<PendingSortKey, PendingSubtitleCue>,
    active_slots: Vec<ActiveSubtitleSlot>,
    telemetry: SubtitleSchedulerTelemetry,
}

/// 确定性多轨字幕 Cue 排队调度器与阅读速率自适应停留引擎。
#[derive(Clone, Debug)]
pub struct SubtitleCueScheduler {
    config: SubtitleSchedulerConfig,
    current_tick: u64,
    has_ticked: bool,
    speaker_palette: BTreeMap<String, SubtitleSpeakerColor>,
    speaker_cooldowns: BTreeMap<String, u64>,
    staged_inbox: BTreeMap<String, SubtitleCueRequest>,
    pending: BTreeMap<PendingSortKey, PendingSubtitleCue>,
    active_slots: Vec<ActiveSubtitleSlot>,
    telemetry: SubtitleSchedulerTelemetry,
    pie_snapshot: Option<SubtitleSchedulerPieSnapshot>,
}

impl Default for SubtitleCueScheduler {
    fn default() -> Self {
        Self::new(SubtitleSchedulerConfig::default())
    }
}

impl SubtitleCueScheduler {
    /// 使用指定配置创建调度器（自动执行防呆钳制，零 Panic）。
    #[must_use]
    pub fn new(config: SubtitleSchedulerConfig) -> Self {
        Self {
            config: config.sanitized(),
            current_tick: 0,
            has_ticked: false,
            speaker_palette: BTreeMap::new(),
            speaker_cooldowns: BTreeMap::new(),
            staged_inbox: BTreeMap::new(),
            pending: BTreeMap::new(),
            active_slots: Vec::new(),
            telemetry: SubtitleSchedulerTelemetry::default(),
            pie_snapshot: None,
        }
    }

    /// 使用严格校验构造调度器；若配置含零阅读速率、零帧率或非法上下界则返回错误。
    pub fn try_new(config: SubtitleSchedulerConfig) -> Result<Self, SubtitleCueError> {
        config.validate()?;
        Ok(Self::new(config))
    }

    /// 获取当前生效配置。
    #[must_use]
    pub const fn config(&self) -> SubtitleSchedulerConfig {
        self.config
    }

    /// 获取当前逻辑 Tick。
    #[must_use]
    pub const fn current_tick(&self) -> u64 {
        self.current_tick
    }

    /// 获取累计调度遥测。
    #[must_use]
    pub const fn telemetry(&self) -> SubtitleSchedulerTelemetry {
        self.telemetry
    }

    /// 获取当前所有可见活跃字幕槽位（已按确定性规范排序）。
    #[must_use]
    pub fn active_slots(&self) -> &[ActiveSubtitleSlot] {
        &self.active_slots
    }

    /// 获取当前排队缓冲区中的字幕数量。
    #[must_use]
    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }

    /// 获取当前尚未推进结算的暂存收件箱条目数。
    #[must_use]
    pub fn staged_len(&self) -> usize {
        self.staged_inbox.len()
    }

    /// 获取当前说话人冷却表（说话人 ID -> 冷却截止 Tick）。
    #[must_use]
    pub fn speaker_cooldowns(&self) -> &BTreeMap<String, u64> {
        &self.speaker_cooldowns
    }

    /// 动态调整无障碍阅读速率倍率（千分比）；若为 0 则显式拒绝并返回错误。
    pub fn set_reading_speed_permille(
        &mut self,
        reading_speed_permille: u32,
    ) -> Result<u32, SubtitleCueError> {
        if reading_speed_permille == 0 {
            return Err(SubtitleCueError::ZeroReadingSpeed);
        }
        let clamped = reading_speed_permille.clamp(
            MIN_SUBTITLE_READING_SPEED_PERMILLE,
            MAX_SUBTITLE_READING_SPEED_PERMILLE,
        );
        self.config.reading_speed_permille = clamped;
        Ok(clamped)
    }

    /// 动态调整同屏最大可见槽位上限（支持设为 0，零 Panic，超出槽位将立即裁剪）。
    pub fn set_max_visible_slots(&mut self, max_visible_slots: usize) {
        self.config.max_visible_slots = max_visible_slots;
        if self.active_slots.len() > max_visible_slots {
            self.active_slots.truncate(max_visible_slots);
            self.reindex_active_slots();
        }
    }

    /// 为指定说话人注册显式色标。
    pub fn register_speaker_color(
        &mut self,
        speaker_id: impl Into<String>,
        color: SubtitleSpeakerColor,
    ) {
        let key = speaker_id.into();
        if !key.trim().is_empty() {
            self.speaker_palette.insert(key, color);
        }
    }

    /// 解析说话人确定性色标：优先单条覆盖 > 已注册色标 > 基于 BLAKE3 的默认调色板映射。
    #[must_use]
    pub fn resolve_speaker_color(
        &self,
        speaker_id: &str,
        override_color: Option<SubtitleSpeakerColor>,
    ) -> SubtitleSpeakerColor {
        if let Some(color) = override_color {
            return color;
        }
        if let Some(&color) = self.speaker_palette.get(speaker_id) {
            return color;
        }
        deterministic_speaker_color(speaker_id)
    }

    /// 提交一条字幕请求到当前逻辑 Tick 暂存收件箱。
    ///
    /// - 显式校验空 `cue_id`、空 `loc_key` 与空 `text_metrics`，非法请求直接拒绝且零 Panic。
    /// - 同 Tick 内无论以何种顺序提交多条不同 `cue_id` 的请求，进入 `BTreeMap` 收件箱后，
    ///   在 [`Self::advance_to_tick`] 结算时均产出逐比特一致的状态与帧哈希。
    pub fn submit(
        &mut self,
        request: SubtitleCueRequest,
    ) -> Result<SubtitleHoldBounds, SubtitleCueError> {
        if let Err(err) = request.validate() {
            self.telemetry.rejected_count = self.telemetry.rejected_count.saturating_add(1);
            return Err(err);
        }
        if self.config.max_visible_slots == 0 {
            self.telemetry.rejected_count = self.telemetry.rejected_count.saturating_add(1);
            return Err(SubtitleCueError::ZeroVisibleSlots);
        }
        let bounds = compute_subtitle_hold_bounds(
            request.text_metrics,
            request.explicit_duration_ticks,
            &self.config,
        );
        self.staged_inbox.insert(request.cue_id.clone(), request);
        self.telemetry.submitted_count = self.telemetry.submitted_count.saturating_add(1);
        Ok(bounds)
    }

    /// 推进调度器至目标逻辑 Tick `tick`，完成过期退场、同说话人替换、优先级排队与抢占。
    ///
    /// - 若 `tick < self.current_tick`（且已推进过），安全拦截逆序 Tick，保持原状态不变且零 Panic。
    pub fn advance_to_tick(&mut self, tick: u64) -> SubtitleStepReport {
        if self.has_ticked && tick < self.current_tick {
            self.telemetry.retrograde_tick_count =
                self.telemetry.retrograde_tick_count.saturating_add(1);
            return SubtitleStepReport {
                tick: self.current_tick,
                retrograde_ignored: true,
                expired_cue_ids: Vec::new(),
                activated_cue_ids: Vec::new(),
                preempted_cue_ids: Vec::new(),
                replaced_cue_ids: Vec::new(),
                dropped_cue_ids: Vec::new(),
                active_count: self.active_slots.len(),
                pending_count: self.pending.len(),
                frame_hash: self.frame_hash(),
            };
        }

        self.current_tick = tick;
        self.has_ticked = true;

        let mut report = SubtitleStepReport {
            tick,
            ..SubtitleStepReport::default()
        };

        // 1. 清理到期活跃槽位与到期说话人冷却记录。
        let mut retained_slots = Vec::with_capacity(self.active_slots.len());
        for mut slot in self.active_slots.drain(..) {
            if slot.expire_tick <= tick {
                report.expired_cue_ids.push(slot.cue_id);
                self.telemetry.expired_count = self.telemetry.expired_count.saturating_add(1);
            } else {
                slot.remaining_ticks =
                    u32::try_from(slot.expire_tick.saturating_sub(tick)).unwrap_or(u32::MAX);
                retained_slots.push(slot);
            }
        }
        self.active_slots = retained_slots;
        self.speaker_cooldowns
            .retain(|_, cooldown_until| *cooldown_until > tick);

        // 2. 将本 Tick 暂存收件箱中的请求按规范确定性顺序吸收到排队缓冲。
        let staged_batch = std::mem::take(&mut self.staged_inbox);
        let mut canonical_incoming: Vec<SubtitleCueRequest> = staged_batch.into_values().collect();
        canonical_incoming.sort_by(|a, b| {
            b.priority
                .cmp(&a.priority)
                .then_with(|| b.track.track_rank().cmp(&a.track.track_rank()))
                .then_with(|| a.cue_id.cmp(&b.cue_id))
        });

        let mut replaced_speakers_in_batch: BTreeSet<String> = BTreeSet::new();

        for req in canonical_incoming {
            let bounds = compute_subtitle_hold_bounds(
                req.text_metrics,
                req.explicit_duration_ticks,
                &self.config,
            );
            let speaker_color =
                self.resolve_speaker_color(&req.speaker_id, req.speaker_color_override);

            // 若启用同说话人替换，先移除排队中同说话人旧请求，并按规范顺序仅保留同批最高优先级那条。
            if req.replace_same_speaker && !req.speaker_id.is_empty() {
                if !replaced_speakers_in_batch.insert(req.speaker_id.clone()) {
                    // 同 Tick 批次内该说话人已有更高优先级（或字典序靠前）的替换句，低优先级旧句直接替换退场。
                    report.replaced_cue_ids.push(req.cue_id);
                    self.telemetry.replaced_count = self.telemetry.replaced_count.saturating_add(1);
                    continue;
                }
                let keys_to_remove: Vec<PendingSortKey> = self
                    .pending
                    .iter()
                    .filter(|(_, item)| item.speaker_id == req.speaker_id)
                    .map(|(k, _)| k.clone())
                    .collect();
                for key in keys_to_remove {
                    if let Some(removed) = self.pending.remove(&key) {
                        report.replaced_cue_ids.push(removed.cue_id);
                        self.telemetry.replaced_count =
                            self.telemetry.replaced_count.saturating_add(1);
                    }
                }
            }

            // 去除同 cue_id 的旧排队项避免重复。
            let dup_keys: Vec<PendingSortKey> = self
                .pending
                .iter()
                .filter(|(_, item)| item.cue_id == req.cue_id)
                .map(|(k, _)| k.clone())
                .collect();
            for key in dup_keys {
                self.pending.remove(&key);
            }

            let pending_item = PendingSubtitleCue {
                cue_id: req.cue_id,
                track: req.track,
                speaker_id: req.speaker_id,
                speaker_color,
                loc_key: req.loc_key,
                priority: req.priority,
                duration_ticks: bounds.clamped_ticks,
                replace_same_speaker: req.replace_same_speaker,
                direction_hint: req.direction_hint,
                enqueued_tick: tick,
            };
            self.pending.insert(pending_item.sort_key(), pending_item);
        }

        // 3. 若当前可见槽位上限为 0，清空可见槽并丢弃待激活项（零 Panic）。
        if self.config.max_visible_slots == 0 {
            for slot in self.active_slots.drain(..) {
                report.dropped_cue_ids.push(slot.cue_id);
                self.telemetry.dropped_count = self.telemetry.dropped_count.saturating_add(1);
            }
            while let Some((_, dropped)) = self.pending.pop_first() {
                report.dropped_cue_ids.push(dropped.cue_id);
                self.telemetry.dropped_count = self.telemetry.dropped_count.saturating_add(1);
            }
        } else {
            // 4. 从排队缓冲中按最高优先级依次尝试激活（支持同说话人替换、空槽填充与高优先级抢占）。
            while let Some((front_key, front_item)) = self.pending.first_key_value() {
                let front_key = front_key.clone();

                // 4a. 同说话人活跃替换优先：即使槽位已满，也直接顶替该说话人的现有活跃槽。
                if front_item.replace_same_speaker
                    && !front_item.speaker_id.is_empty()
                    && let Some(pos) = self
                        .active_slots
                        .iter()
                        .position(|slot| slot.speaker_id == front_item.speaker_id)
                {
                    let Some(candidate) = self.pending.remove(&front_key) else {
                        break;
                    };
                    let old_slot = self.active_slots.remove(pos);
                    report.replaced_cue_ids.push(old_slot.cue_id);
                    self.telemetry.replaced_count = self.telemetry.replaced_count.saturating_add(1);
                    self.activate_candidate(candidate, tick, &mut report);
                    continue;
                }

                // 4b. 若仍有空闲槽位，直接激活。
                if self.active_slots.len() < self.config.max_visible_slots {
                    let Some(candidate) = self.pending.remove(&front_key) else {
                        break;
                    };
                    self.activate_candidate(candidate, tick, &mut report);
                    continue;
                }

                // 4c. 槽位已满：检查是否可抢占当前活跃槽中优先级最低的槽位。
                if let Some(victim_idx) = self.find_preempt_victim_index(front_item) {
                    let Some(candidate) = self.pending.remove(&front_key) else {
                        break;
                    };
                    let victim = self.active_slots.remove(victim_idx);
                    report.preempted_cue_ids.push(victim.cue_id);
                    self.telemetry.preempted_count =
                        self.telemetry.preempted_count.saturating_add(1);
                    self.activate_candidate(candidate, tick, &mut report);
                    continue;
                }

                // 队首最高优先级条目仍无法上屏，其余更低优先级条目也必然无法上屏，停止本步激活循环。
                break;
            }

            // 5. 队列容量上限裁剪：淘汰队尾最低优先级项。
            while self.pending.len() > self.config.max_pending_queue {
                if let Some((_, dropped)) = self.pending.pop_last() {
                    report.dropped_cue_ids.push(dropped.cue_id);
                    self.telemetry.dropped_count = self.telemetry.dropped_count.saturating_add(1);
                } else {
                    break;
                }
            }
        }

        // 6. 规范化活跃槽位排序与索引。
        self.reindex_active_slots();

        report.active_count = self.active_slots.len();
        report.pending_count = self.pending.len();
        report.frame_hash = self.frame_hash();
        report
    }

    /// 清空全部活跃槽位、排队缓冲、暂存收件箱与说话人冷却记录（保留配置与已注册色标）。
    pub fn clear_runtime_state(&mut self) {
        self.current_tick = 0;
        self.has_ticked = false;
        self.speaker_cooldowns.clear();
        self.staged_inbox.clear();
        self.pending.clear();
        self.active_slots.clear();
        self.telemetry = SubtitleSchedulerTelemetry::default();
    }

    /// 计算调度器完整内部状态的域隔离 BLAKE3 摘要。
    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_str(SUBTITLE_CUE_STATE_HASH_DOMAIN);

        // 配置
        hasher.write_u64(self.config.max_visible_slots as u64);
        hasher.write_u64(self.config.max_pending_queue as u64);
        hasher.write_u32(self.config.ticks_per_second);
        hasher.write_u32(self.config.reading_speed_permille);
        hasher.write_u32(self.config.min_hold_ticks);
        hasher.write_u32(self.config.max_hold_ticks);
        hasher.write_u32(self.config.speaker_cooldown_ticks);

        // 时钟与遥测
        hasher.write_u64(self.current_tick);
        hasher.write_bool(self.has_ticked);
        hasher.write_u64(self.telemetry.submitted_count);
        hasher.write_u64(self.telemetry.rejected_count);
        hasher.write_u64(self.telemetry.activated_count);
        hasher.write_u64(self.telemetry.expired_count);
        hasher.write_u64(self.telemetry.preempted_count);
        hasher.write_u64(self.telemetry.replaced_count);
        hasher.write_u64(self.telemetry.dropped_count);
        hasher.write_u64(self.telemetry.retrograde_tick_count);

        // 说话人色标表（BTreeMap 确定性顺序）
        hasher.write_u64(self.speaker_palette.len() as u64);
        for (speaker, color) in &self.speaker_palette {
            hasher.write_str(speaker);
            hasher.write_u32(color.to_u32());
        }

        // 说话人冷却记录（BTreeMap 确定性顺序）
        hasher.write_u64(self.speaker_cooldowns.len() as u64);
        for (speaker, until_tick) in &self.speaker_cooldowns {
            hasher.write_str(speaker);
            hasher.write_u64(*until_tick);
        }

        // 暂存收件箱（BTreeMap 确定性顺序）
        hasher.write_u64(self.staged_inbox.len() as u64);
        for (cue_id, req) in &self.staged_inbox {
            hasher.write_str(cue_id);
            hasher.write_u32(req.track.discriminant());
            hasher.write_str(&req.speaker_id);
            hasher.write_str(&req.loc_key);
            hasher.write_u32(req.text_metrics.latin_words);
            hasher.write_u32(req.text_metrics.cjk_chars);
            hasher.write_u32(req.text_metrics.symbol_chars);
            hasher.write_u32(req.text_metrics.total_chars);
            hasher.write_u32(u32::from(req.priority));
            hasher.write_bool(req.explicit_duration_ticks.is_some());
            hasher.write_u32(req.explicit_duration_ticks.unwrap_or(0));
            hasher.write_bool(req.replace_same_speaker);
            hasher.write_u32(req.direction_hint.discriminant());
            hasher.write_bool(req.speaker_color_override.is_some());
            hasher.write_u32(
                req.speaker_color_override
                    .map_or(0, SubtitleSpeakerColor::to_u32),
            );
        }

        // 排队缓冲（BTreeMap 确定性顺序）
        hasher.write_u64(self.pending.len() as u64);
        for item in self.pending.values() {
            hasher.write_str(&item.cue_id);
            hasher.write_u32(item.track.discriminant());
            hasher.write_str(&item.speaker_id);
            hasher.write_u32(item.speaker_color.to_u32());
            hasher.write_str(&item.loc_key);
            hasher.write_u32(u32::from(item.priority));
            hasher.write_u32(item.duration_ticks);
            hasher.write_bool(item.replace_same_speaker);
            hasher.write_u32(item.direction_hint.discriminant());
            hasher.write_u64(item.enqueued_tick);
        }

        // 活跃可见槽位
        hasher.write_u64(self.active_slots.len() as u64);
        for slot in &self.active_slots {
            write_active_slot_to_hasher(&mut hasher, slot);
        }

        hasher.finalize()
    }

    /// 返回十六进制编码的完整调度状态摘要。
    #[must_use]
    pub fn state_hash_hex(&self) -> String {
        hash_to_hex(&self.state_hash())
    }

    /// 计算当前可见字幕槽位帧快照的域隔离 BLAKE3 摘要。
    #[must_use]
    pub fn frame_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_str(SUBTITLE_CUE_FRAME_HASH_DOMAIN);
        hasher.write_u64(self.current_tick);
        hasher.write_u64(self.active_slots.len() as u64);
        for slot in &self.active_slots {
            write_active_slot_to_hasher(&mut hasher, slot);
        }
        hasher.finalize()
    }

    /// 返回十六进制编码的当前可见帧摘要。
    #[must_use]
    pub fn frame_hash_hex(&self) -> String {
        hash_to_hex(&self.frame_hash())
    }

    fn activate_candidate(
        &mut self,
        candidate: PendingSubtitleCue,
        tick: u64,
        report: &mut SubtitleStepReport,
    ) {
        let expire_tick = tick.saturating_add(u64::from(candidate.duration_ticks));
        if !candidate.speaker_id.is_empty() && self.config.speaker_cooldown_ticks > 0 {
            let cooldown_until = tick.saturating_add(u64::from(self.config.speaker_cooldown_ticks));
            self.speaker_cooldowns
                .insert(candidate.speaker_id.clone(), cooldown_until);
        }
        report.activated_cue_ids.push(candidate.cue_id.clone());
        self.telemetry.activated_count = self.telemetry.activated_count.saturating_add(1);
        self.active_slots.push(ActiveSubtitleSlot {
            slot_index: 0,
            cue_id: candidate.cue_id,
            track: candidate.track,
            speaker_id: candidate.speaker_id,
            speaker_color: candidate.speaker_color,
            loc_key: candidate.loc_key,
            priority: candidate.priority,
            direction_hint: candidate.direction_hint,
            start_tick: tick,
            expire_tick,
            duration_ticks: candidate.duration_ticks,
            remaining_ticks: candidate.duration_ticks,
            replace_same_speaker: candidate.replace_same_speaker,
        });
    }

    fn find_preempt_victim_index(&self, candidate: &PendingSubtitleCue) -> Option<usize> {
        type VictimKey<'a> = (u16, u8, u64, &'a str);
        let candidate_rank = (candidate.priority, candidate.track.track_rank());
        let mut best_victim: Option<(usize, VictimKey<'_>)> = None;

        for (idx, slot) in self.active_slots.iter().enumerate() {
            let slot_rank = (slot.priority, slot.track.track_rank());
            if candidate_rank > slot_rank {
                let victim_key = (
                    slot.priority,
                    slot.track.track_rank(),
                    slot.start_tick,
                    slot.cue_id.as_str(),
                );
                let replace_best = match best_victim {
                    None => true,
                    Some((_, current_key)) => victim_key < current_key,
                };
                if replace_best {
                    best_victim = Some((idx, victim_key));
                }
            }
        }

        best_victim.map(|(idx, _)| idx)
    }

    fn reindex_active_slots(&mut self) {
        self.active_slots.sort_by(|a, b| {
            b.priority
                .cmp(&a.priority)
                .then_with(|| b.track.track_rank().cmp(&a.track.track_rank()))
                .then_with(|| a.start_tick.cmp(&b.start_tick))
                .then_with(|| a.cue_id.cmp(&b.cue_id))
        });
        for (idx, slot) in self.active_slots.iter_mut().enumerate() {
            slot.slot_index = idx;
        }
    }
}

impl PieParticipant for SubtitleCueScheduler {
    fn participant_name(&self) -> &'static str {
        SUBTITLE_CUE_PIE_PARTICIPANT_NAME
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(SubtitleSchedulerPieSnapshot {
            config: self.config,
            current_tick: self.current_tick,
            has_ticked: self.has_ticked,
            speaker_palette: self.speaker_palette.clone(),
            speaker_cooldowns: self.speaker_cooldowns.clone(),
            staged_inbox: self.staged_inbox.clone(),
            pending: self.pending.clone(),
            active_slots: self.active_slots.clone(),
            telemetry: self.telemetry,
        });
    }

    fn reset_pie_state(&mut self) {
        self.clear_runtime_state();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.config = snapshot.config;
            self.current_tick = snapshot.current_tick;
            self.has_ticked = snapshot.has_ticked;
            self.speaker_palette = snapshot.speaker_palette;
            self.speaker_cooldowns = snapshot.speaker_cooldowns;
            self.staged_inbox = snapshot.staged_inbox;
            self.pending = snapshot.pending;
            self.active_slots = snapshot.active_slots;
            self.telemetry = snapshot.telemetry;
        } else {
            self.clear_runtime_state();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        SubtitleCueScheduler::state_hash(self)
    }
}

/// 纯整数计算字幕自适应最小/最大与最终停留 Tick（SSOT 算法，零浮点、零 Panic）。
#[must_use]
pub fn compute_subtitle_hold_bounds(
    metrics: SubtitleTextMetrics,
    explicit_duration_ticks: Option<u32>,
    config: &SubtitleSchedulerConfig,
) -> SubtitleHoldBounds {
    let safe = config.sanitized();
    let min_ticks = safe.min_hold_ticks;
    let max_ticks = safe.max_hold_ticks;

    let computed_ticks = match explicit_duration_ticks {
        Some(explicit) if explicit > 0 => explicit,
        _ => {
            let latin_us =
                u128::from(metrics.latin_words) * u128::from(SUBTITLE_LATIN_WORD_WEIGHT_US);
            let cjk_us = u128::from(metrics.cjk_chars) * u128::from(SUBTITLE_CJK_CHAR_WEIGHT_US);
            let sym_us =
                u128::from(metrics.symbol_chars) * u128::from(SUBTITLE_SYMBOL_CHAR_WEIGHT_US);
            let raw_reading_us = latin_us.saturating_add(cjk_us).saturating_add(sym_us);

            let speed = u128::from(safe.reading_speed_permille);
            let scaled_us = raw_reading_us
                .saturating_mul(1000)
                .saturating_add(speed / 2)
                / speed;

            let tps = u128::from(safe.ticks_per_second);
            let reading_ticks_u128 =
                scaled_us.saturating_mul(tps).saturating_add(999_999) / 1_000_000;

            let lead_in_u128 = u128::from(SUBTITLE_BASE_LEAD_IN_TICKS)
                .saturating_mul(tps)
                .saturating_add(u128::from(DEFAULT_SUBTITLE_TICKS_PER_SECOND) / 2)
                / u128::from(DEFAULT_SUBTITLE_TICKS_PER_SECOND);

            let total_u128 = lead_in_u128.saturating_add(reading_ticks_u128);
            u32::try_from(total_u128).unwrap_or(u32::MAX)
        }
    };

    let clamped_ticks = computed_ticks.clamp(min_ticks, max_ticks);
    SubtitleHoldBounds {
        computed_ticks,
        min_ticks,
        max_ticks,
        clamped_ticks,
    }
}

/// 基于 BLAKE3 从 `speaker_id` 确定性派生默认说话人色标。
#[must_use]
pub fn deterministic_speaker_color(speaker_id: &str) -> SubtitleSpeakerColor {
    let mut hasher = Blake3Hasher::new();
    hasher.write_str(SUBTITLE_SPEAKER_COLOR_HASH_DOMAIN);
    hasher.write_str(speaker_id);
    let digest = hasher.finalize();
    let idx = usize::from(digest[0]) % DEFAULT_SUBTITLE_SPEAKER_PALETTE.len();
    DEFAULT_SUBTITLE_SPEAKER_PALETTE[idx]
}

fn write_active_slot_to_hasher(hasher: &mut Blake3Hasher, slot: &ActiveSubtitleSlot) {
    hasher.write_u64(slot.slot_index as u64);
    hasher.write_str(&slot.cue_id);
    hasher.write_u32(slot.track.discriminant());
    hasher.write_str(&slot.speaker_id);
    hasher.write_u32(slot.speaker_color.to_u32());
    hasher.write_str(&slot.loc_key);
    hasher.write_u32(u32::from(slot.priority));
    hasher.write_u32(slot.direction_hint.discriminant());
    hasher.write_u64(slot.start_tick);
    hasher.write_u64(slot.expire_tick);
    hasher.write_u32(slot.duration_ticks);
    hasher.write_u32(slot.remaining_ticks);
    hasher.write_bool(slot.replace_same_speaker);
}

#[inline]
const fn is_cjk_char(ch: char) -> bool {
    let cp = ch as u32;
    matches!(
        cp,
        0x3040..=0x309F // Hiragana
            | 0x30A0..=0x30FF // Katakana
            | 0x3400..=0x4DBF // CJK Unified Ideographs Extension A
            | 0x4E00..=0x9FFF // CJK Unified Ideographs
            | 0xAC00..=0xD7AF // Hangul Syllables
            | 0xF900..=0xFAFF // CJK Compatibility Ideographs
            | 0x20000..=0x2A6DF // CJK Extension B
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_metrics_distinguishes_latin_cjk_and_symbols() {
        let m = SubtitleTextMetrics::from_text("Hello world! 你好世界。");
        assert_eq!(m.latin_words, 2);
        assert_eq!(m.cjk_chars, 4);
        assert_eq!(m.symbol_chars, 2);
        assert!(!m.is_empty());

        let empty = SubtitleTextMetrics::from_text("   \t\n ");
        assert!(empty.is_empty());
    }

    #[test]
    fn hold_bounds_scales_with_reading_speed_and_clamps() {
        let metrics = SubtitleTextMetrics::from_text("Welcome commander, report your status.");
        let normal = SubtitleSchedulerConfig::default();
        let slow = SubtitleSchedulerConfig {
            reading_speed_permille: 500,
            ..normal
        };
        let fast = SubtitleSchedulerConfig {
            reading_speed_permille: 2000,
            ..normal
        };

        let b_normal = compute_subtitle_hold_bounds(metrics, None, &normal);
        let b_slow = compute_subtitle_hold_bounds(metrics, None, &slow);
        let b_fast = compute_subtitle_hold_bounds(metrics, None, &fast);

        assert!(b_slow.computed_ticks > b_normal.computed_ticks);
        assert!(b_normal.computed_ticks > b_fast.computed_ticks);
        assert!(b_fast.clamped_ticks >= normal.min_hold_ticks);
        assert!(b_slow.clamped_ticks <= normal.max_hold_ticks);
    }

    #[test]
    fn zero_reading_speed_and_zero_slots_are_defended_without_panic() {
        let bad_cfg = SubtitleSchedulerConfig {
            reading_speed_permille: 0,
            ..SubtitleSchedulerConfig::default()
        };
        assert_eq!(
            SubtitleCueScheduler::try_new(bad_cfg).unwrap_err(),
            SubtitleCueError::ZeroReadingSpeed
        );

        // Even with raw unsanitized config passed to pure helper, never panics.
        let bounds = compute_subtitle_hold_bounds(
            SubtitleTextMetrics::from_text("测试防零除"),
            None,
            &bad_cfg,
        );
        assert!(bounds.clamped_ticks >= DEFAULT_SUBTITLE_MIN_HOLD_TICKS);

        let mut zero_slot_sched = SubtitleCueScheduler::new(SubtitleSchedulerConfig {
            max_visible_slots: 0,
            ..SubtitleSchedulerConfig::default()
        });
        let req = SubtitleCueRequest::from_text(
            "cue-zero",
            SubtitleTrack::Dialogue,
            "hero",
            "dlg.hero.hello",
            "Hello",
        );
        assert_eq!(
            zero_slot_sched.submit(req).unwrap_err(),
            SubtitleCueError::ZeroVisibleSlots
        );
        let step = zero_slot_sched.advance_to_tick(10);
        assert_eq!(step.active_count, 0);
    }
}
