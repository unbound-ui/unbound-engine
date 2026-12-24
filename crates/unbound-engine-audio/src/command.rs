//! 音频命令事件、长短音频路由规则、OGG/WAV 无缝循环约束与 3D 距离衰减计算。

use std::path::{Path, PathBuf};

use unbound_engine_core::Vec3;

use crate::bus::AudioBus;
use crate::synth::SfxPatch;

/// 短音效静态解码阈值（小于 `5.0` 秒走 `StaticSoundData`）。
pub const STATIC_SFX_MAX_SECS: f32 = 5.0;

/// 长音频流式解码阈值（大于 `10.0` 秒走 `StreamingSoundData`）。
pub const STREAMING_BGM_MIN_SECS: f32 = 10.0;

/// 音频素材容器/编码格式。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AudioFormat {
    /// 未压缩 PCM WAV（支持无缝循环）。
    Wav,
    /// Ogg Vorbis（支持无缝循环）。
    Ogg,
    /// MP3（因帧填充不支持无缝循环）。
    Mp3,
    /// FLAC 无损压缩（本项目循环素材显式限定 OGG/WAV）。
    Flac,
    /// 纯 CPU 占位波形合成器产物（支持无缝循环）。
    Procedural,
    /// 未知格式。
    Unknown,
}

impl AudioFormat {
    /// 按文件路径扩展名推断音频格式（大小写不敏感）。
    #[must_use]
    pub fn from_path(path: &Path) -> Self {
        let Some(ext) = path.extension().and_then(|s| s.to_str()) else {
            return Self::Unknown;
        };
        match ext.to_ascii_lowercase().as_str() {
            "wav" | "wave" => Self::Wav,
            "ogg" | "oga" => Self::Ogg,
            "mp3" => Self::Mp3,
            "flac" => Self::Flac,
            _ => Self::Unknown,
        }
    }

    /// 返回该格式是否允许启用无缝循环（文件资产严格限定 OGG / WAV）。
    #[must_use]
    pub const fn supports_seamless_loop(self) -> bool {
        matches!(self, Self::Wav | Self::Ogg | Self::Procedural)
    }

    /// 返回格式的英文诊断名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Wav => "wav",
            Self::Ogg => "ogg",
            Self::Mp3 => "mp3",
            Self::Flac => "flac",
            Self::Procedural => "procedural",
            Self::Unknown => "unknown",
        }
    }
}

/// 底层解码与内存播放路由分类。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AudioRouting {
    /// `<5s` 短音效或程序化合成波形，全量解码常驻内存（对应 `kira::StaticSoundData`）。
    StaticSound,
    /// `>10s` BGM 或长环境音，按需流式解码（对应 `kira::StreamingSoundData`）。
    StreamingSound,
}

/// 无缝循环配置。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct LoopConfig {
    /// 是否启用循环播放。
    pub enabled: bool,
    /// 循环起点（秒）。
    pub start_secs: f64,
    /// 循环终点（秒，`None` 表示循环至音频末尾）。
    pub end_secs: Option<f64>,
}

impl Default for LoopConfig {
    fn default() -> Self {
        Self::none()
    }
}

impl LoopConfig {
    /// 禁用循环（单次播放）。
    #[must_use]
    pub const fn none() -> Self {
        Self {
            enabled: false,
            start_secs: 0.0,
            end_secs: None,
        }
    }

    /// 全段无缝循环。
    #[must_use]
    pub const fn full() -> Self {
        Self {
            enabled: true,
            start_secs: 0.0,
            end_secs: None,
        }
    }

    /// 指定时间区间无缝循环。
    #[must_use]
    pub const fn region(start_secs: f64, end_secs: Option<f64>) -> Self {
        Self {
            enabled: true,
            start_secs,
            end_secs,
        }
    }
}

/// 3D 空间音频距离衰减曲线类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AttenuationCurve {
    /// 线性衰减。
    Linear,
    /// 反距离衰减（末尾 `10%` 距离平滑归零）。
    InverseDistance,
    /// 对数截断衰减（末尾 `10%` 距离平滑归零）。
    LogarithmicCutoff,
}

impl AttenuationCurve {
    /// 在纯 CPU 侧计算给定距离下的衰减增益（单调非增，范围 `0.0..=1.0`）。
    #[must_use]
    pub fn compute_gain(self, distance: f32, min_distance: f32, max_distance: f32) -> f32 {
        if !distance.is_finite() || !min_distance.is_finite() || !max_distance.is_finite() {
            return 0.0;
        }
        let min_d = min_distance.max(0.0);
        let max_d = max_distance.max(min_d + 1e-4);
        if distance <= min_d {
            return 1.0;
        }
        if distance >= max_d {
            return 0.0;
        }

        let span = max_d - min_d;
        let normalized = ((distance - min_d) / span).clamp(0.0, 1.0);
        let raw = match self {
            Self::Linear => 1.0 - normalized,
            Self::InverseDistance => {
                let ref_d = min_d.max(0.25);
                ref_d / (ref_d + (distance - min_d))
            }
            Self::LogarithmicCutoff => {
                let k = 9.0_f32;
                1.0 - (1.0 + k * normalized).ln() / (1.0 + k).ln()
            }
        };

        // 末尾 10% 距离平滑归零，消除截断边界突变。
        let tail_factor = if normalized > 0.9 {
            ((1.0 - normalized) / 0.1).clamp(0.0, 1.0)
        } else {
            1.0
        };
        (raw * tail_factor).clamp(0.0, 1.0)
    }
}

/// 3D 空间声源参数。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SpatialAudioParams {
    /// 声源世界坐标。
    pub position: Vec3,
    /// 无衰减近场半径（米）。
    pub min_distance: f32,
    /// 最大可听距离（米，超过则纯 CPU 早剔除不占槽位）。
    pub max_distance: f32,
    /// 衰减曲线。
    pub curve: AttenuationCurve,
}

impl SpatialAudioParams {
    /// 创建 3D 空间声源参数。
    #[must_use]
    pub const fn new(
        position: Vec3,
        min_distance: f32,
        max_distance: f32,
        curve: AttenuationCurve,
    ) -> Self {
        Self {
            position,
            min_distance,
            max_distance,
            curve,
        }
    }

    /// 计算声源到听众的欧氏距离（任一坐标非有限时返回 `None`）。
    #[must_use]
    pub fn distance_to(&self, listener_position: Vec3) -> Option<f32> {
        if !self.position.is_finite() || !listener_position.is_finite() {
            return None;
        }
        let distance = self.position.distance(listener_position);
        distance.is_finite().then_some(distance)
    }

    /// 返回声源是否处于最大可听距离内（不触发调度层超距早剔除）。
    #[must_use]
    pub fn is_within_range(&self, listener_position: Vec3) -> bool {
        self.evaluate_gain(listener_position).is_some()
    }

    /// 评估相对听众位置的衰减增益；超过或等于 `max_distance` 时返回 `None` 触发早剔除。
    #[must_use]
    pub fn evaluate_gain(&self, listener_position: Vec3) -> Option<f32> {
        let distance = self.distance_to(listener_position)?;
        if !self.max_distance.is_finite() || distance >= self.max_distance {
            return None;
        }
        let gain = self
            .curve
            .compute_gain(distance, self.min_distance, self.max_distance);
        if gain <= 0.0 { None } else { Some(gain) }
    }
}

/// 3D 空间听众状态。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct AudioListenerState {
    /// 听众世界坐标。
    pub position: Vec3,
    /// 听众前向单位向量。
    pub forward: Vec3,
    /// 听众上向单位向量。
    pub up: Vec3,
}

impl Default for AudioListenerState {
    fn default() -> Self {
        Self {
            position: Vec3::ZERO,
            forward: Vec3::NEG_Z,
            up: Vec3::Y,
        }
    }
}

/// 音频播放输入源（统一收敛文件资产、内存 PCM 与 `synth.rs` 占位合成器）。
#[derive(Debug, Clone, PartialEq)]
pub enum AudioSource {
    /// 通过 `synth.rs` 占位合成器实时合成的程序化短音效。
    Procedural(SfxPatch),
    /// 内存单声道 PCM 缓冲（走 `StaticSound`）。
    PcmBuffer {
        /// 单声道浮点采样序列（`-1.0..=1.0`）。
        samples: Vec<f32>,
        /// 源采样率（Hz）。
        sample_rate_hz: u32,
    },
    /// 磁盘音频文件（按时长 `<5s` / `>10s` 与总线自动区分静态解码与流式解码）。
    File {
        /// 文件路径。
        path: PathBuf,
        /// 已知资产时长（秒，`None` 时回退按总线路由）。
        duration_secs: Option<f32>,
    },
}

impl AudioSource {
    /// 构造文件音频源。
    #[must_use]
    pub fn file(path: impl Into<PathBuf>, duration_secs: Option<f32>) -> Self {
        Self::File {
            path: path.into(),
            duration_secs,
        }
    }

    /// 返回该音频源的格式。
    #[must_use]
    pub fn format(&self) -> AudioFormat {
        match self {
            Self::Procedural(_) | Self::PcmBuffer { .. } => AudioFormat::Procedural,
            Self::File { path, .. } => AudioFormat::from_path(path),
        }
    }

    /// 估算该音频源播放时长（秒），供无头生命周期跟踪与长短分流使用。
    #[must_use]
    pub fn estimated_duration_secs(&self) -> Option<f32> {
        match self {
            Self::Procedural(patch) => Some(patch.total_duration_secs().max(0.01)),
            Self::PcmBuffer {
                samples,
                sample_rate_hz,
            } => {
                let sr = (*sample_rate_hz).max(8_000) as f32;
                Some((samples.len() as f32 / sr).max(0.01))
            }
            Self::File { duration_secs, .. } => duration_secs.filter(|d| d.is_finite() && *d > 0.0),
        }
    }

    /// 按架构护栏解析静态解码或流式解码路由：
    /// - `<5s` 短音效与占位合成器走 [`AudioRouting::StaticSound`]；
    /// - `>10s` BGM 走 [`AudioRouting::StreamingSound`]；
    /// - 中间区间或未知时长按所属总线判定（`BgmAmbience` 走流式，其余走静态）。
    #[must_use]
    pub fn resolve_routing(&self, bus: AudioBus) -> AudioRouting {
        match self {
            Self::Procedural(_) | Self::PcmBuffer { .. } => AudioRouting::StaticSound,
            Self::File { duration_secs, .. } => match duration_secs {
                Some(secs) if secs.is_finite() && *secs > STREAMING_BGM_MIN_SECS => {
                    AudioRouting::StreamingSound
                }
                Some(secs) if secs.is_finite() && *secs < STATIC_SFX_MAX_SECS => {
                    AudioRouting::StaticSound
                }
                _ => {
                    if bus == AudioBus::BgmAmbience {
                        AudioRouting::StreamingSound
                    } else {
                        AudioRouting::StaticSound
                    }
                }
            },
        }
    }
}

/// 单个音频播放请求。
#[derive(Debug, Clone, PartialEq)]
pub struct AudioPlayRequest {
    /// 逻辑音效标识（用于 `30–60ms` 冷却去重与同 Cue 并发控制）。
    pub cue_id: String,
    /// 目标语义总线。
    pub bus: AudioBus,
    /// 音频输入源。
    pub source: AudioSource,
    /// 请求线性音量（`0.0..=1.0`）。
    pub volume: f32,
    /// 基础播放倍速 / 音高（默认 `1.0`）。
    pub pitch: f32,
    /// 无缝循环配置。
    pub loop_config: LoopConfig,
    /// 可选 3D 空间衰减参数。
    pub spatial: Option<SpatialAudioParams>,
    /// 是否应用总线配置的受控 RNG 音高微抖动。
    pub apply_pitch_jitter: bool,
    /// 显式覆盖生命周期估算时长（秒，主要用于无头占位或外部资产）。
    pub duration_override_secs: Option<f32>,
}

impl AudioPlayRequest {
    /// 创建通用音频播放请求。
    #[must_use]
    pub fn new(cue_id: impl Into<String>, bus: AudioBus, source: AudioSource) -> Self {
        let apply_pitch_jitter = matches!(bus, AudioBus::WorldSfx | AudioBus::PlayerCritical);
        Self {
            cue_id: cue_id.into(),
            bus,
            source,
            volume: 1.0,
            pitch: 1.0,
            loop_config: LoopConfig::none(),
            spatial: None,
            apply_pitch_jitter,
            duration_override_secs: None,
        }
    }

    /// 创建 `synth.rs` 占位合成器播放请求。
    #[must_use]
    pub fn procedural(cue_id: impl Into<String>, bus: AudioBus, patch: SfxPatch) -> Self {
        Self::new(cue_id, bus, AudioSource::Procedural(patch))
    }

    /// 创建文件短音效播放请求（默认路由至 [`AudioBus::WorldSfx`]）。
    #[must_use]
    pub fn sfx_file(
        cue_id: impl Into<String>,
        path: impl Into<PathBuf>,
        duration_secs: Option<f32>,
    ) -> Self {
        Self::new(
            cue_id,
            AudioBus::WorldSfx,
            AudioSource::file(path, duration_secs),
        )
    }

    /// 创建 BGM 文件播放请求（默认路由至 [`AudioBus::BgmAmbience`] 并启用无缝循环）。
    #[must_use]
    pub fn bgm_file(
        cue_id: impl Into<String>,
        path: impl Into<PathBuf>,
        duration_secs: Option<f32>,
    ) -> Self {
        Self::new(
            cue_id,
            AudioBus::BgmAmbience,
            AudioSource::file(path, duration_secs),
        )
        .with_loop(LoopConfig::full())
    }

    /// 设置请求音量。
    #[must_use]
    pub const fn with_volume(mut self, volume: f32) -> Self {
        self.volume = volume;
        self
    }

    /// 设置基础播放音高倍率。
    #[must_use]
    pub const fn with_pitch(mut self, pitch: f32) -> Self {
        self.pitch = pitch;
        self
    }

    /// 设置无缝循环配置。
    #[must_use]
    pub const fn with_loop(mut self, loop_config: LoopConfig) -> Self {
        self.loop_config = loop_config;
        self
    }

    /// 设置 3D 空间衰减参数。
    #[must_use]
    pub const fn with_spatial(mut self, spatial: SpatialAudioParams) -> Self {
        self.spatial = Some(spatial);
        self
    }

    /// 设置是否启用音高微抖动。
    #[must_use]
    pub const fn with_pitch_jitter(mut self, enabled: bool) -> Self {
        self.apply_pitch_jitter = enabled;
        self
    }

    /// 设置估算时长覆盖值（秒）。
    #[must_use]
    pub const fn with_duration_secs(mut self, duration_secs: f32) -> Self {
        self.duration_override_secs = Some(duration_secs);
        self
    }
}

/// 发往音频服务的命令类型。
#[derive(Debug, Clone, PartialEq)]
pub enum AudioCommand {
    /// 播放一条音频请求。
    Play(AudioPlayRequest),
    /// 淡出并停止指定活跃声部。
    StopVoice(u64),
    /// 淡出并停止指定语义总线上的全部声部。
    StopBus(AudioBus),
    /// 一键淡出清场所有声部并清空冷却表（供 PIE 退出调用）。
    StopAll,
    /// 更新 3D 空间听众位置与朝向。
    SetListener(AudioListenerState),
}

/// 在 `FixedUpdate` 阶段发射、在 `Update` 阶段统一消费的带 `sim_tick` 幂等音频事件。
#[derive(Debug, Clone, PartialEq)]
pub struct AudioCommandEvent {
    /// 发射该事件时的确定性仿真刻编号。
    pub sim_tick: u64,
    /// 同一仿真刻内的单调事件序号（与 `sim_tick` 组成幂等去重键）。
    pub event_seq: u32,
    /// 具体音频命令负载。
    pub command: AudioCommand,
}

impl AudioCommandEvent {
    /// 构造一条带 `sim_tick` 与 `event_seq` 的幂等播放事件。
    #[must_use]
    pub const fn play(sim_tick: u64, event_seq: u32, request: AudioPlayRequest) -> Self {
        Self {
            sim_tick,
            event_seq,
            command: AudioCommand::Play(request),
        }
    }

    /// 构造一条带 `sim_tick` 的全局清场事件。
    #[must_use]
    pub const fn stop_all(sim_tick: u64, event_seq: u32) -> Self {
        Self {
            sim_tick,
            event_seq,
            command: AudioCommand::StopAll,
        }
    }
}
