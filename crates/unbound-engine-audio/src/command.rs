//! 音频命令事件、长短音频路由规则、OGG/WAV 无缝循环约束与 3D 距离衰减计算。

use std::path::{Path, PathBuf};

use unbound_engine_core::Vec3;

use crate::bus::AudioBus;
use crate::priority_group::PriorityGroupPolicy;
use crate::reverb::ReverbZone;
use crate::spatial::sanitize_attenuation_rolloff;
use crate::synth::SfxPatch;

/// 短音效静态解码阈值（小于 `5.0` 秒走 `StaticSoundData`）。
pub const STATIC_SFX_MAX_SECS: f32 = 5.0;

/// 长音频流式解码阈值（大于 `10.0` 秒走 `StreamingSoundData`）。
pub const STREAMING_BGM_MIN_SECS: f32 = 10.0;

/// Default suggested low-pass cutoff frequency (Hz) when unoccluded.
pub const DEFAULT_UNOCCLUDED_LPF_CUTOFF_HZ: f32 = 20_000.0;

/// Default suggested low-pass cutoff frequency (Hz) when fully occluded.
pub const DEFAULT_OCCLUDED_LPF_CUTOFF_HZ: f32 = 800.0;

/// Lower safety bound for suggested low-pass cutoff frequency (Hz).
pub const MIN_LPF_CUTOFF_HZ: f32 = 120.0;

/// Upper safety bound for suggested low-pass cutoff frequency (Hz).
pub const MAX_LPF_CUTOFF_HZ: f32 = 22_050.0;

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

    /// 清洗非有限或倒置的循环区间参数，保证送入底层解码器前零 NaN/±Inf。
    #[must_use]
    pub fn sanitized(self) -> Self {
        if !self.enabled {
            return Self::none();
        }
        let start_secs = if self.start_secs.is_finite() && self.start_secs >= 0.0 {
            self.start_secs
        } else {
            0.0
        };
        let end_secs = self
            .end_secs
            .filter(|end| end.is_finite() && *end > start_secs);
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
    /// 反比钳制衰减（支持可调滚降系数并在 `[min_distance, max_distance]` 内钳制，末尾 `10%` 平滑归零）。
    InverseClamped,
    /// 指数衰减曲线（按参考距离与滚降指数平滑衰减，末尾 `10%` 平滑归零）。
    Exponential,
    /// 对数截断衰减（末尾 `10%` 距离平滑归零）。
    LogarithmicCutoff,
}

impl AttenuationCurve {
    /// 在纯 CPU 侧计算给定距离下的衰减增益（单调非增，范围 `0.0..=1.0`）。
    #[must_use]
    pub fn compute_gain(self, distance: f32, min_distance: f32, max_distance: f32) -> f32 {
        self.compute_gain_with_rolloff(distance, min_distance, max_distance, 1.0)
    }

    /// 在纯 CPU 侧按可调滚降系数计算给定距离下的衰减增益（单调非增，范围 `0.0..=1.0`）。
    ///
    /// 对非有限距离/参考距离/最大距离、负距离、零或负最大距离、倒置区间及畸形滚降系数均执行零 panic 清洗与确定性钳制。
    #[must_use]
    pub fn compute_gain_with_rolloff(
        self,
        distance: f32,
        min_distance: f32,
        max_distance: f32,
        rolloff: f32,
    ) -> f32 {
        if !distance.is_finite() || !min_distance.is_finite() || !max_distance.is_finite() {
            return 0.0;
        }
        if max_distance <= 0.0 || distance >= max_distance {
            return 0.0;
        }
        let clamped_distance = distance.max(0.0);
        let min_d = if min_distance < 0.0 || min_distance >= max_distance {
            0.0
        } else {
            min_distance
        };
        if clamped_distance <= min_d {
            return 1.0;
        }

        let clean_rolloff = sanitize_attenuation_rolloff(rolloff);
        let span = max_distance - min_d;
        let normalized = ((clamped_distance - min_d) / span).clamp(0.0, 1.0);
        let raw = match self {
            Self::Linear => (1.0 - normalized).powf(clean_rolloff),
            Self::InverseDistance => {
                let ref_d = min_d.max(0.25);
                ref_d / (ref_d + (clamped_distance - min_d))
            }
            Self::InverseClamped => {
                let ref_d = min_d.max(0.25);
                let excess = (clamped_distance - min_d).clamp(0.0, span);
                ref_d / (ref_d + clean_rolloff * excess)
            }
            Self::Exponential => {
                let ref_d = min_d.max(0.25);
                let ratio = (ref_d + (clamped_distance - min_d)) / ref_d;
                ratio.powf(-clean_rolloff)
            }
            Self::LogarithmicCutoff => {
                let k = 9.0_f32;
                1.0 - (1.0 + k * normalized).ln() / (1.0 + k).ln()
            }
        };

        // Smoothly taper to zero over the final 10% of the span to avoid cutoff clicks.
        let tail_factor = if normalized > 0.9 {
            ((1.0 - normalized) / 0.1).clamp(0.0, 1.0)
        } else {
            1.0
        };
        let gain = raw * tail_factor;
        if gain.is_finite() {
            gain.clamp(0.0, 1.0)
        } else {
            0.0
        }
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

    /// Returns `true` if coordinates or distance bounds are non-finite or violate
    /// `0.0 <= min_distance < max_distance`.
    #[must_use]
    pub fn has_malformed_params(&self) -> bool {
        !self.position.is_finite()
            || !self.min_distance.is_finite()
            || !self.max_distance.is_finite()
            || self.min_distance < 0.0
            || self.max_distance <= 0.0
            || self.min_distance >= self.max_distance
    }

    /// Sanitizes distance bounds for safe evaluation.
    ///
    /// Returns `None` when the position or `max_distance` is non-finite or `max_distance <= 0.0`.
    /// When `min_distance` is non-finite, negative, or `>= max_distance`, it is clamped to `0.0`.
    #[must_use]
    pub fn sanitized(self) -> Option<Self> {
        if !self.position.is_finite() || !self.max_distance.is_finite() || self.max_distance <= 0.0
        {
            return None;
        }
        let min_distance = if !self.min_distance.is_finite()
            || self.min_distance < 0.0
            || self.min_distance >= self.max_distance
        {
            0.0
        } else {
            self.min_distance
        };
        Some(Self {
            position: self.position,
            min_distance,
            max_distance: self.max_distance,
            curve: self.curve,
        })
    }

    /// Evaluates distance attenuation relative to the listener; returns `None` to early-cull
    /// when `distance >= max_distance` or spatial parameters cannot be sanitized.
    #[must_use]
    pub fn evaluate_gain(&self, listener_position: Vec3) -> Option<f32> {
        let clean = self.sanitized()?;
        let distance = clean.distance_to(listener_position)?;
        if distance >= clean.max_distance {
            return None;
        }
        let gain = clean
            .curve
            .compute_gain(distance, clean.min_distance, clean.max_distance);
        if !gain.is_finite() || gain <= 0.0 {
            None
        } else {
            Some(gain)
        }
    }

    /// Evaluates combined distance and data-driven occlusion attenuation relative to a listener.
    #[must_use]
    pub fn evaluate_with_occlusion(
        &self,
        listener_position: Vec3,
        occlusion: Option<AudioOcclusionParams>,
    ) -> Option<SpatialGainEvaluation> {
        evaluate_spatial_gain(self, listener_position, occlusion)
    }
}

fn sanitize_unit_scalar(value: f32, nan_fallback: f32) -> f32 {
    if value.is_nan() {
        nan_fallback.clamp(0.0, 1.0)
    } else if value == f32::INFINITY {
        1.0
    } else if value == f32::NEG_INFINITY {
        0.0
    } else {
        value.clamp(0.0, 1.0)
    }
}

/// Pure data-driven 3D occlusion parameters (non-raytraced acoustic approximation).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct AudioOcclusionParams {
    /// Normalized occlusion factor in `[0.0, 1.0]` (`0.0` = clear, `1.0` = fully occluded).
    pub occlusion: f32,
    /// Minimum linear gain retained at full occlusion (`1.0`), clamped to `[0.0, 1.0]`.
    pub min_gain_scale: f32,
    /// Suggested low-pass cutoff frequency (Hz) at `occlusion == 0.0`.
    pub unoccluded_lpf_hz: f32,
    /// Suggested low-pass cutoff frequency (Hz) at `occlusion == 1.0`.
    pub occluded_lpf_hz: f32,
    /// Curve exponent shaping the smooth occlusion rolloff (`0.25..=4.0`, default `1.5`).
    pub curve_exponent: f32,
}

impl Default for AudioOcclusionParams {
    fn default() -> Self {
        Self::clear()
    }
}

impl AudioOcclusionParams {
    /// Creates default unoccluded parameters (`occlusion == 0.0`).
    #[must_use]
    pub const fn clear() -> Self {
        Self {
            occlusion: 0.0,
            min_gain_scale: 0.2,
            unoccluded_lpf_hz: DEFAULT_UNOCCLUDED_LPF_CUTOFF_HZ,
            occluded_lpf_hz: DEFAULT_OCCLUDED_LPF_CUTOFF_HZ,
            curve_exponent: 1.5,
        }
    }

    /// Creates occlusion parameters with the given normalized occlusion factor.
    #[must_use]
    pub const fn with_factor(occlusion: f32) -> Self {
        Self {
            occlusion,
            ..Self::clear()
        }
    }

    /// Returns `true` if any occlusion parameter is non-finite or outside its valid range.
    #[must_use]
    pub fn has_malformed_params(&self) -> bool {
        !self.occlusion.is_finite()
            || !(0.0..=1.0).contains(&self.occlusion)
            || !self.min_gain_scale.is_finite()
            || !(0.0..=1.0).contains(&self.min_gain_scale)
            || !self.unoccluded_lpf_hz.is_finite()
            || !(MIN_LPF_CUTOFF_HZ..=MAX_LPF_CUTOFF_HZ).contains(&self.unoccluded_lpf_hz)
            || !self.occluded_lpf_hz.is_finite()
            || !(MIN_LPF_CUTOFF_HZ..=self.unoccluded_lpf_hz).contains(&self.occluded_lpf_hz)
            || !self.curve_exponent.is_finite()
            || !(0.25..=4.0).contains(&self.curve_exponent)
    }

    /// Returns sanitized parameters with all fields finite and clamped to valid bounds.
    #[must_use]
    pub fn sanitized(self) -> Self {
        let occlusion = sanitize_unit_scalar(self.occlusion, 0.0);
        let min_gain_scale = sanitize_unit_scalar(self.min_gain_scale, 0.2);
        let unoccluded_lpf_hz = if self.unoccluded_lpf_hz.is_finite() {
            self.unoccluded_lpf_hz
                .clamp(MIN_LPF_CUTOFF_HZ, MAX_LPF_CUTOFF_HZ)
        } else {
            DEFAULT_UNOCCLUDED_LPF_CUTOFF_HZ
        };
        let occluded_lpf_hz = if self.occluded_lpf_hz.is_finite() {
            self.occluded_lpf_hz
                .clamp(MIN_LPF_CUTOFF_HZ, unoccluded_lpf_hz)
        } else {
            DEFAULT_OCCLUDED_LPF_CUTOFF_HZ.min(unoccluded_lpf_hz)
        };
        let curve_exponent = if self.curve_exponent.is_finite() && self.curve_exponent > 0.0 {
            self.curve_exponent.clamp(0.25, 4.0)
        } else {
            1.5
        };
        Self {
            occlusion,
            min_gain_scale,
            unoccluded_lpf_hz,
            occluded_lpf_hz,
            curve_exponent,
        }
    }

    /// Evaluates the smooth monotonic occlusion response in `[0.0, 1.0]`.
    #[must_use]
    pub fn smooth_factor(&self) -> f32 {
        let clean = self.sanitized();
        let t = clean.occlusion;
        let smoothstep = (t * t * (3.0 - 2.0 * t)).clamp(0.0, 1.0);
        smoothstep.powf(clean.curve_exponent).clamp(0.0, 1.0)
    }

    /// Evaluates the linear gain multiplier in `[min_gain_scale, 1.0]`.
    #[must_use]
    pub fn evaluate_gain_scale(&self) -> f32 {
        let clean = self.sanitized();
        let shaped = clean.smooth_factor();
        (1.0 - (1.0 - clean.min_gain_scale) * shaped).clamp(0.0, 1.0)
    }

    /// Evaluates the suggested low-pass cutoff frequency (Hz) on a logarithmic perceptual curve.
    #[must_use]
    pub fn evaluate_lpf_cutoff_hz(&self) -> f32 {
        let clean = self.sanitized();
        let shaped = clean.smooth_factor();
        let ratio = (clean.occluded_lpf_hz / clean.unoccluded_lpf_hz).clamp(1e-4, 1.0);
        (clean.unoccluded_lpf_hz * ratio.powf(shaped))
            .clamp(clean.occluded_lpf_hz, clean.unoccluded_lpf_hz)
    }
}

/// Deterministic combined output of 3D distance attenuation and data-driven occlusion.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SpatialGainEvaluation {
    /// Distance attenuation factor in `(0.0, 1.0]`.
    pub distance_gain: f32,
    /// Occlusion gain multiplier in `[0.0, 1.0]`.
    pub occlusion_gain: f32,
    /// Combined spatial linear gain (`distance_gain * occlusion_gain`) in `(0.0, 1.0]`.
    pub combined_gain: f32,
    /// Sanitized occlusion factor in `[0.0, 1.0]`.
    pub occlusion_factor: f32,
    /// Suggested low-pass cutoff frequency (Hz).
    pub suggested_lpf_cutoff_hz: f32,
}

/// Evaluates deterministic 3D distance attenuation combined with optional data-driven occlusion.
///
/// Returns `None` when the source exceeds `max_distance`, has non-finite coordinates, or is fully
/// attenuated to zero gain so the scheduler can early-cull without allocating a voice slot.
#[must_use]
pub fn evaluate_spatial_gain(
    spatial: &SpatialAudioParams,
    listener_position: Vec3,
    occlusion: Option<AudioOcclusionParams>,
) -> Option<SpatialGainEvaluation> {
    let distance_gain = spatial.evaluate_gain(listener_position)?;
    let clean_occlusion = occlusion.unwrap_or_default().sanitized();
    let occlusion_gain = clean_occlusion.evaluate_gain_scale();
    let suggested_lpf_cutoff_hz = clean_occlusion.evaluate_lpf_cutoff_hz();
    let combined_gain = (distance_gain * occlusion_gain).clamp(0.0, 1.0);
    if !combined_gain.is_finite() || combined_gain <= 0.0 {
        return None;
    }
    Some(SpatialGainEvaluation {
        distance_gain,
        occlusion_gain,
        combined_gain,
        occlusion_factor: clean_occlusion.occlusion,
        suggested_lpf_cutoff_hz,
    })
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

impl AudioListenerState {
    /// 检查听众位置与正交朝向是否均有限且非退化。
    #[must_use]
    pub fn is_valid(&self) -> bool {
        self.position.is_finite()
            && self.forward.is_finite()
            && self.up.is_finite()
            && self.forward.length_squared() > 1e-8
            && self.up.length_squared() > 1e-8
            && self.forward.cross(self.up).length_squared() > 1e-8
    }

    /// 清洗并正交归一化听众朝向；若位置本身非有限则返回 `None`。
    #[must_use]
    pub fn sanitized(self) -> Option<Self> {
        if !self.position.is_finite() {
            return None;
        }
        let forward = if self.forward.is_finite() && self.forward.length_squared() > 1e-8 {
            self.forward.normalize()
        } else {
            Vec3::NEG_Z
        };
        let raw_up = if self.up.is_finite() && self.up.length_squared() > 1e-8 {
            self.up.normalize()
        } else {
            Vec3::Y
        };
        let right = forward.cross(raw_up);
        let up = if right.is_finite() && right.length_squared() > 1e-8 {
            right.normalize().cross(forward).normalize()
        } else {
            let fallback_axis = if forward.y.abs() < 0.9 {
                Vec3::Y
            } else {
                Vec3::X
            };
            forward
                .cross(fallback_axis)
                .normalize()
                .cross(forward)
                .normalize()
        };
        Some(Self {
            position: self.position,
            forward,
            up,
        })
    }
}

/// 多听众场景下距离最近有效听众的 3D 空间衰减评估结果。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct MultiListenerEvaluation {
    /// 被选中的最近有效听众标识（`0` 表示主听众，平票时优先较小标识）。
    pub listener_id: u32,
    /// 声源到该听众的欧氏距离（米）。
    pub distance: f32,
    /// 对应的空间衰减与遮挡评估结果。
    pub evaluation: SpatialGainEvaluation,
}

/// 在多个听众（如分屏或多相机）中确定性选取距离声源最近的有效听众并评估 3D 空间衰减。
///
/// 忽略非有限坐标听众；若所有听众均超距或非有限，返回 `None` 触发早剔除。
#[must_use]
pub fn evaluate_multi_listener_spatial_gain(
    spatial: &SpatialAudioParams,
    listeners: &[(u32, AudioListenerState)],
    occlusion: Option<AudioOcclusionParams>,
) -> Option<MultiListenerEvaluation> {
    let clean = spatial.sanitized()?;
    let mut best: Option<(u32, f32)> = None;
    for &(listener_id, state) in listeners {
        let Some(dist) = clean.distance_to(state.position) else {
            continue;
        };
        if dist >= clean.max_distance {
            continue;
        }
        let replace = match best {
            None => true,
            Some((best_id, best_dist)) => match dist.total_cmp(&best_dist) {
                std::cmp::Ordering::Less => true,
                std::cmp::Ordering::Greater => false,
                std::cmp::Ordering::Equal => listener_id < best_id,
            },
        };
        if replace {
            best = Some((listener_id, dist));
        }
    }

    let (listener_id, distance) = best?;
    let listener_pos = listeners
        .iter()
        .find(|&&(id, _)| id == listener_id)?
        .1
        .position;
    let evaluation = evaluate_spatial_gain(&clean, listener_pos, occlusion)?;
    Some(MultiListenerEvaluation {
        listener_id,
        distance,
        evaluation,
    })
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
    /// Optional pure data-driven 3D occlusion parameters.
    pub occlusion: Option<AudioOcclusionParams>,
    /// 是否应用总线配置的受控 RNG 音高微抖动。
    pub apply_pitch_jitter: bool,
    /// 显式覆盖生命周期估算时长（秒，主要用于无头占位或外部资产）。
    pub duration_override_secs: Option<f32>,
    /// 可选 3D 声源瞬时速度（米/秒，用于多普勒频移计算）。
    pub source_velocity: Option<Vec3>,
    /// 可选优先级语音组名称（命中已注册组时启用组级并发限流与固定刻冷却）。
    pub priority_group: Option<String>,
    /// 可选单声部优先级覆盖值（数值越大优先级越高，覆盖组默认优先级）。
    pub voice_priority: Option<i32>,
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
            occlusion: None,
            apply_pitch_jitter,
            duration_override_secs: None,
            source_velocity: None,
            priority_group: None,
            voice_priority: None,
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

    /// Sets optional data-driven 3D occlusion parameters.
    #[must_use]
    pub const fn with_occlusion(mut self, occlusion: AudioOcclusionParams) -> Self {
        self.occlusion = Some(occlusion);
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

    /// 设置 3D 声源瞬时速度（米/秒，用于多普勒频移计算）。
    #[must_use]
    pub const fn with_source_velocity(mut self, velocity: Vec3) -> Self {
        self.source_velocity = Some(velocity);
        self
    }

    /// 绑定目标优先级语音组名称。
    #[must_use]
    pub fn with_priority_group(mut self, group: impl Into<String>) -> Self {
        self.priority_group = Some(group.into());
        self
    }

    /// 设置单声部优先级覆盖值（数值越大优先级越高）。
    #[must_use]
    pub const fn with_voice_priority(mut self, priority: i32) -> Self {
        self.voice_priority = Some(priority);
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
    /// 更新指定活跃声部的数据驱动遮挡参数。
    SetVoiceOcclusion {
        /// 目标活跃声部标识。
        voice_id: u64,
        /// 更新后的遮挡参数。
        occlusion: AudioOcclusionParams,
    },
    /// 新增或更新次级 3D 听众（用于分屏/多听众空间定位，`listener_id >= 1`）。
    SetSecondaryListener {
        /// 次级听众标识。
        listener_id: u32,
        /// 听众位姿状态。
        listener: AudioListenerState,
    },
    /// 移除指定次级 3D 听众。
    RemoveSecondaryListener(u32),
    /// 单独静音或恢复指定语义总线。
    SetBusMuted {
        /// 目标语义总线。
        bus: AudioBus,
        /// 是否静音。
        muted: bool,
    },
    /// 新增或更新空间混响区。
    UpsertReverbZone(ReverbZone),
    /// 移除指定空间混响区。
    RemoveReverbZone(u64),
    /// 激活命名多总线音频快照并启动平滑过渡。
    ActivateBusSnapshot {
        /// 目标快照名称。
        name: String,
        /// 平滑过渡时长（秒，非正或非有限值自动清洗为立即生效）。
        transition_secs: f32,
    },
    /// 停用命名多总线音频快照并平滑淡回次高优先级快照或默认基线。
    DeactivateBusSnapshot {
        /// 待停用快照名称。
        name: String,
        /// 平滑过渡时长（秒）。
        transition_secs: f32,
    },
    /// 注册或覆盖优先级语音组策略。
    RegisterPriorityGroup(PriorityGroupPolicy),
    /// 移除指定优先级语音组。
    RemovePriorityGroup(String),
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
