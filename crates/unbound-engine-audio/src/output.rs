//! 纯 CPU 多声部软件混音引擎（含 4 语义总线叠加、淡出/淡入无咔哒抢占与 `-1.0 dBFS` 主总线防削波）与兼容音频输出句柄。

use std::fmt;

use crate::bus::{AudioBus, MasterDynamicsConfig, MasterDynamicsProcessor};
use crate::command::DEFAULT_UNOCCLUDED_LPF_CUTOFF_HZ;
use crate::dsp::{OnePoleLowPass, SoftLimiter};
use crate::snapshot::AudioBusBlendedState;

/// 同时叠加播放的最大声部上限，防止高频战斗事件引发过载或爆音。
pub const MAX_CONCURRENT_VOICES: usize = 16;

/// 默认淡出抢占时长（毫秒，消除被抢占声部硬截断咔哒声）。
const STEAL_FADE_OUT_MS: f32 = 15.0;

/// 触发抢占时新入队声部的微淡入时长（毫秒，消除反相满幅替换引起的阶跃跳变）。
const STEAL_FADE_IN_MS: f32 = 4.0;

/// 淡出尾音队列上限（允许连续抢占而不提前硬切断刚入队的淡出声部）。
const MAX_FADING_VOICES: usize = MAX_CONCURRENT_VOICES * 2;

/// 单个正在播放的音频声部。
#[derive(Debug, Clone)]
struct ActiveVoice {
    sequence_id: u64,
    samples: Vec<f32>,
    cursor: f64,
    step: f64,
    priority: u8,
    fade_in_elapsed_frames: usize,
    fade_in_total_frames: usize,
    fade_out_remaining_frames: Option<usize>,
    fade_out_total_frames: usize,
}

impl ActiveVoice {
    fn is_fading_out(&self) -> bool {
        self.fade_out_remaining_frames.is_some()
    }

    fn begin_fade_in(&mut self, fade_frames: usize) {
        self.fade_in_elapsed_frames = 0;
        self.fade_in_total_frames = fade_frames.max(1);
    }

    fn begin_fade_out(&mut self, fade_frames: usize) {
        let frames = fade_frames.max(1);
        if self.fade_out_remaining_frames.is_none() {
            self.fade_out_remaining_frames = Some(frames);
            self.fade_out_total_frames = frames;
        }
    }

    fn next_sample(&mut self) -> Option<f32> {
        let idx = self.cursor as usize;
        if idx >= self.samples.len() {
            return None;
        }
        let s0 = self.samples[idx];
        let s1 = self.samples.get(idx + 1).copied().unwrap_or(0.0);
        let frac = (self.cursor - (idx as f64)) as f32;
        let mut sample = if s0.is_finite() && s1.is_finite() {
            s0 + (s1 - s0) * frac
        } else {
            0.0
        };
        self.cursor += self.step;

        if self.fade_in_total_frames > 0 && self.fade_in_elapsed_frames < self.fade_in_total_frames
        {
            let gain = (self.fade_in_elapsed_frames as f32 / self.fade_in_total_frames as f32)
                .clamp(0.0, 1.0);
            sample *= gain;
            self.fade_in_elapsed_frames += 1;
        }

        if let Some(remaining) = self.fade_out_remaining_frames {
            if remaining == 0 {
                return None;
            }
            let gain =
                (remaining as f32 / self.fade_out_total_frames.max(1) as f32).clamp(0.0, 1.0);
            sample *= gain;
            self.fade_out_remaining_frames = Some(remaining - 1);
        }

        Some(if sample.is_finite() { sample } else { 0.0 })
    }

    fn is_finished(&self) -> bool {
        (self.cursor as usize) >= self.samples.len()
            || matches!(self.fade_out_remaining_frames, Some(0))
    }
}

/// 纯软件多声部重采样混音器，负责声部并发控制、无咔哒交叉淡变抢占、线性重采样与 `-1.0 dBFS` 动态防削波。
#[derive(Debug)]
pub struct AudioMixEngine {
    device_sample_rate_hz: u32,
    max_concurrent_voices: usize,
    next_sequence_id: u64,
    active_voices: Vec<ActiveVoice>,
    fading_voices: Vec<ActiveVoice>,
    dynamics: MasterDynamicsProcessor,
    soft_limiter: SoftLimiter,
    master_lowpass: Option<OnePoleLowPass>,
    stolen_voices: u64,
    peak_abs_sample: f32,
    sanitized_inputs: u64,
    sanitized_samples: u64,
}

impl AudioMixEngine {
    /// 按目标设备采样率构造混音器（使用默认 `-6 dBFS` 压缩器 + `-1.0 dBFS` 硬限幅配置）。
    #[must_use]
    pub fn new(device_sample_rate_hz: u32) -> Self {
        Self::with_dynamics(device_sample_rate_hz, MasterDynamicsConfig::default())
    }

    /// 按目标设备采样率与自定义主总线动态配置构造混音器。
    #[must_use]
    pub fn with_dynamics(device_sample_rate_hz: u32, dynamics: MasterDynamicsConfig) -> Self {
        Self::with_max_voices(device_sample_rate_hz, MAX_CONCURRENT_VOICES, dynamics)
    }

    /// 按目标设备采样率、自定义最大并发声部数与动态配置构造混音器。
    #[must_use]
    pub fn with_max_voices(
        device_sample_rate_hz: u32,
        max_concurrent_voices: usize,
        dynamics: MasterDynamicsConfig,
    ) -> Self {
        let sr = device_sample_rate_hz.max(8_000);
        let max_voices = max_concurrent_voices.max(1);
        let max_fading = max_voices.saturating_mul(2).max(MAX_FADING_VOICES);
        let dynamics_proc = MasterDynamicsProcessor::new(sr, dynamics);
        let ceiling = dynamics_proc.ceiling_linear();
        let soft_limiter = SoftLimiter::new(ceiling * 0.85, ceiling);
        Self {
            device_sample_rate_hz: sr,
            max_concurrent_voices: max_voices,
            next_sequence_id: 0,
            active_voices: Vec::with_capacity(max_voices),
            fading_voices: Vec::with_capacity(max_fading),
            dynamics: dynamics_proc,
            soft_limiter,
            master_lowpass: None,
            stolen_voices: 0,
            peak_abs_sample: 0.0,
            sanitized_inputs: 0,
            sanitized_samples: 0,
        }
    }

    /// 返回混音器配置的最大并发活跃声部上限。
    #[must_use]
    pub const fn max_concurrent_voices(&self) -> usize {
        self.max_concurrent_voices
    }

    /// 返回当前全部活跃声部的确定性 `(sequence_id, priority)` 顺序快照（供抢占淘汰顺序测试断言）。
    #[must_use]
    pub fn active_voice_sequences(&self) -> Vec<(u64, u8)> {
        self.active_voices
            .iter()
            .map(|voice| (voice.sequence_id, voice.priority))
            .collect()
    }

    /// 返回当前混音器目标设备采样率（Hz）。
    #[must_use]
    pub const fn device_sample_rate_hz(&self) -> u32 {
        self.device_sample_rate_hz
    }

    /// 返回当前正在播放的活跃声部数量（不含已进入淡出尾音的被抢占声部）。
    #[must_use]
    pub fn active_voice_count(&self) -> usize {
        self.active_voices.len()
    }

    /// Returns the number of active voices whose priority is at least `min_priority`.
    #[must_use]
    pub fn active_voices_with_priority_at_least(&self, min_priority: u8) -> usize {
        self.active_voices
            .iter()
            .filter(|voice| voice.priority >= min_priority)
            .count()
    }

    /// 返回当前正在执行平滑淡出尾音的被抢占声部数量。
    #[must_use]
    pub fn fading_voice_count(&self) -> usize {
        self.fading_voices.len()
    }

    /// 返回累计触发平滑淡出抢占的次数。
    #[must_use]
    pub const fn stolen_voice_count(&self) -> u64 {
        self.stolen_voices
    }

    /// 返回自上次清场以来观测到的最大绝对采样峰值。
    #[must_use]
    pub const fn peak_abs_sample(&self) -> f32 {
        self.peak_abs_sample
    }

    /// 返回当前生效的主总线硬限幅线性天花板。
    #[must_use]
    pub fn ceiling_linear(&self) -> f32 {
        self.dynamics
            .ceiling_linear()
            .min(self.soft_limiter.ceiling())
    }

    /// 返回当前挂载的主总线软限幅器。
    #[must_use]
    pub const fn soft_limiter(&self) -> SoftLimiter {
        self.soft_limiter
    }

    /// 覆盖主总线软限幅器配置（天花板严格不超过 `1.0`）。
    pub fn set_soft_limiter(&mut self, limiter: SoftLimiter) {
        self.soft_limiter = limiter;
    }

    /// 启用或关闭主总线单极点低通滤波器（`None` 表示旁路；畸形截止频率自动清洗且计入遥测）。
    pub fn set_master_lowpass_cutoff_hz(&mut self, cutoff_hz: Option<f32>) {
        match cutoff_hz {
            Some(hz) => {
                if !hz.is_finite() || hz <= 0.0 {
                    self.sanitized_inputs = self.sanitized_inputs.saturating_add(1);
                }
                match &mut self.master_lowpass {
                    Some(lpf) => lpf.set_cutoff_hz(hz),
                    None => {
                        self.master_lowpass =
                            Some(OnePoleLowPass::new(hz, self.device_sample_rate_hz as f32));
                    }
                }
            }
            None => {
                self.master_lowpass = None;
            }
        }
    }

    /// 返回当前主总线低通滤波器的生效截止频率（旁路时返回 `None`）。
    #[must_use]
    pub fn master_lowpass_cutoff_hz(&self) -> Option<f32> {
        self.master_lowpass.map(|lpf| lpf.cutoff_hz())
    }

    /// 将平滑后的总线快照低通截止频率应用到主混音低通滤波器。
    pub fn apply_bus_snapshot_state(&mut self, state: AudioBusBlendedState) {
        if state.lowpass_cutoff_hz < DEFAULT_UNOCCLUDED_LPF_CUTOFF_HZ - 1.0 {
            self.set_master_lowpass_cutoff_hz(Some(state.lowpass_cutoff_hz));
        } else {
            self.set_master_lowpass_cutoff_hz(None);
        }
    }

    /// Returns the cumulative count of malformed input parameters or buffers sanitized.
    #[must_use]
    pub const fn sanitized_input_count(&self) -> u64 {
        self.sanitized_inputs
    }

    /// Returns the cumulative count of non-finite PCM samples replaced with `0.0`.
    #[must_use]
    pub const fn sanitized_sample_count(&self) -> u64 {
        self.sanitized_samples
    }

    /// 将一段单声道 PCM 波形推入活跃播放队列；超出上限时按优先级平滑淡出抢占最旧的低优先级声部。
    pub fn push_pcm(&mut self, samples: Vec<f32>, source_sample_rate_hz: u32, priority: u8) {
        self.push_pcm_with_fade(samples, source_sample_rate_hz, priority, STEAL_FADE_OUT_MS);
    }

    /// 按语义总线优先级、默认总线音量与淡出时长推入单声道 PCM 波形（供 4 总线叠加防爆音验证）。
    pub fn push_pcm_on_bus(
        &mut self,
        bus: AudioBus,
        mut samples: Vec<f32>,
        source_sample_rate_hz: u32,
        gain: f32,
    ) {
        if !gain.is_finite() || gain <= 0.0 {
            self.sanitized_inputs = self.sanitized_inputs.saturating_add(1);
            return;
        }
        if samples.is_empty() {
            return;
        }
        let policy = bus.default_policy();
        let scale = (policy.volume * gain.clamp(0.0, 1.0)).clamp(0.0, 1.0);
        if scale <= 0.0 {
            return;
        }
        if (scale - 1.0).abs() > 1e-6 {
            for sample in &mut samples {
                *sample *= scale;
            }
        }
        self.push_pcm_with_fade(
            samples,
            source_sample_rate_hz,
            bus.priority(),
            policy.fade_out_ms as f32,
        );
    }

    fn push_pcm_with_fade(
        &mut self,
        mut samples: Vec<f32>,
        source_sample_rate_hz: u32,
        priority: u8,
        fade_out_ms: f32,
    ) {
        if samples.is_empty() {
            return;
        }
        let mut non_finite_count = 0_u64;
        for sample in &mut samples {
            if !sample.is_finite() {
                *sample = 0.0;
                non_finite_count = non_finite_count.saturating_add(1);
            }
        }
        if non_finite_count > 0 {
            self.sanitized_samples = self.sanitized_samples.saturating_add(non_finite_count);
            self.sanitized_inputs = self.sanitized_inputs.saturating_add(1);
        }
        let safe_fade_out_ms = if fade_out_ms.is_finite() {
            fade_out_ms.clamp(10.0, 20.0)
        } else {
            self.sanitized_inputs = self.sanitized_inputs.saturating_add(1);
            STEAL_FADE_OUT_MS
        };

        let step =
            f64::from(source_sample_rate_hz.max(8_000)) / f64::from(self.device_sample_rate_hz);
        let sequence_id = self.next_sequence_id;
        self.next_sequence_id = self.next_sequence_id.saturating_add(1);
        let mut new_voice = ActiveVoice {
            sequence_id,
            samples,
            cursor: 0.0,
            step,
            priority,
            fade_in_elapsed_frames: 0,
            fade_in_total_frames: 0,
            fade_out_remaining_frames: None,
            fade_out_total_frames: 0,
        };

        if self.active_voices.len() < self.max_concurrent_voices {
            self.active_voices.push(new_voice);
            return;
        }

        // 查找优先级最低且严格最早入队（sequence_id 最小）的声部；仅当新声部优先级不低于它时触发无咔哒交叉淡变抢占。
        if let Some((victim_idx, victim)) = self
            .active_voices
            .iter()
            .enumerate()
            .min_by_key(|(_, voice)| (voice.priority, voice.sequence_id))
            && priority >= victim.priority
        {
            let fade_out_frames = ((self.device_sample_rate_hz as f32) * (safe_fade_out_ms * 0.001))
                .round()
                .max(1.0) as usize;
            let fade_in_frames = ((self.device_sample_rate_hz as f32) * (STEAL_FADE_IN_MS * 0.001))
                .round()
                .max(1.0) as usize;
            new_voice.begin_fade_in(fade_in_frames);

            let mut stolen = self.active_voices.remove(victim_idx);
            self.active_voices.push(new_voice);
            if !stolen.is_fading_out() {
                stolen.begin_fade_out(fade_out_frames);
            }
            let max_fading = self
                .max_concurrent_voices
                .saturating_mul(2)
                .max(MAX_FADING_VOICES);
            if self.fading_voices.len() >= max_fading {
                let oldest_fading = self
                    .fading_voices
                    .iter()
                    .enumerate()
                    .min_by_key(|(_, voice)| {
                        (
                            voice.fade_out_remaining_frames.unwrap_or(0),
                            voice.priority,
                            voice.sequence_id,
                        )
                    })
                    .map(|(idx, _)| idx);
                if let Some(evict_idx) = oldest_fading {
                    self.fading_voices.remove(evict_idx);
                }
            }
            self.fading_voices.push(stolen);
            self.stolen_voices = self.stolen_voices.saturating_add(1);
        }
    }

    /// 立即清空所有活跃与淡出声部并重置主总线动态状态与峰值统计。
    pub fn stop_all(&mut self) {
        self.active_voices.clear();
        self.fading_voices.clear();
        self.next_sequence_id = 0;
        self.dynamics.reset();
        if let Some(lpf) = &mut self.master_lowpass {
            lpf.reset();
        }
        self.peak_abs_sample = 0.0;
    }

    /// 将所有活跃与淡出尾音声部混合并写入交错多声道浮点输出缓冲，经过压缩器与 `-1.0 dBFS` 硬限幅保护。
    pub fn fill_interleaved(&mut self, output: &mut [f32], channels: usize) {
        let ch = channels.max(1);
        if self.active_voices.is_empty() && self.fading_voices.is_empty() {
            output.fill(0.0);
            return;
        }

        let mut chunks = output.chunks_exact_mut(ch);
        for frame in &mut chunks {
            let mut sum = 0.0_f32;
            for voice in &mut self.active_voices {
                if let Some(s) = voice.next_sample()
                    && s.is_finite()
                {
                    sum += s;
                }
            }
            for voice in &mut self.fading_voices {
                if let Some(s) = voice.next_sample()
                    && s.is_finite()
                {
                    sum += s;
                }
            }
            if let Some(lpf) = &mut self.master_lowpass {
                sum = lpf.process_sample(sum);
            }
            let compressed = self.dynamics.process_sample(sum);
            let sample = self.soft_limiter.process_sample(compressed);
            let abs_sample = sample.abs();
            if abs_sample > self.peak_abs_sample {
                self.peak_abs_sample = abs_sample;
            }
            for slot in frame {
                *slot = sample;
            }
        }
        chunks.into_remainder().fill(0.0);

        self.active_voices.retain(|voice| !voice.is_finished());
        self.fading_voices.retain(|voice| !voice.is_finished());
    }
}

/// 兼容旧版门面导出的音频输出句柄；新代码请优先使用 [`crate::AudioService`]。
pub struct AudioOutputHandle {
    active: bool,
    device_sample_rate_hz: Option<u32>,
}

impl fmt::Debug for AudioOutputHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AudioOutputHandle")
            .field("active", &self.active)
            .field("device_sample_rate_hz", &self.device_sample_rate_hz)
            .finish()
    }
}

impl AudioOutputHandle {
    /// 创建空句柄（不打开任何系统音频设备）。
    #[must_use]
    pub const fn none() -> Self {
        Self {
            active: false,
            device_sample_rate_hz: None,
        }
    }

    /// 兼容入口：新架构由 [`crate::AudioService`] 统一接管 `kira 0.12.x` 设备生命周期，此处安全返回无硬件空句柄。
    #[must_use]
    pub const fn try_open_default() -> Self {
        Self::none()
    }

    /// 返回当前是否已挂载独立底层输出流。
    #[must_use]
    pub const fn is_active(&self) -> bool {
        self.active
    }

    /// 返回已打开设备的实际输出采样率（Hz）；未打开设备时返回 `None`。
    #[must_use]
    pub const fn device_sample_rate_hz(&self) -> Option<u32> {
        self.device_sample_rate_hz
    }

    /// 兼容推送接口（无硬件句柄下静默忽略）。
    pub fn push_pcm(&self, samples: Vec<f32>, source_sample_rate_hz: u32, priority: u8) {
        let _ = (samples, source_sample_rate_hz, priority);
    }
}

#[cfg(test)]
mod tests {
    use super::{AudioMixEngine, MAX_CONCURRENT_VOICES};
    use crate::bus::HARD_LIMITER_CEILING_LINEAR;

    #[test]
    fn mix_engine_resamples_fans_out_and_limits_to_ceiling() {
        let mut engine = AudioMixEngine::new(48_000);
        engine.push_pcm(vec![0.9; 128], 44_100, 3);
        engine.push_pcm(vec![0.9; 128], 44_100, 3);
        assert_eq!(engine.active_voice_count(), 2);

        let mut buf = vec![0.0_f32; 64];
        engine.fill_interleaved(&mut buf, 2);
        for frame in buf.as_chunks::<2>().0 {
            assert!((frame[0] - frame[1]).abs() < 1e-6);
            assert!(frame[0].is_finite());
            assert!(frame[0].abs() <= HARD_LIMITER_CEILING_LINEAR);
            assert!(frame[0] > 0.5);
        }

        let mut drain = vec![0.0_f32; 1024];
        engine.fill_interleaved(&mut drain, 2);
        assert_eq!(engine.active_voice_count(), 0);
    }

    #[test]
    fn mix_engine_enforces_voice_cap_with_fade_out_stealing() {
        let mut engine = AudioMixEngine::new(44_100);
        for _ in 0..MAX_CONCURRENT_VOICES {
            engine.push_pcm(vec![0.8; 2048], 44_100, 1);
        }
        assert_eq!(engine.active_voice_count(), MAX_CONCURRENT_VOICES);

        // 低优先级不得抢占，高优先级触发无咔哒淡出抢占。
        engine.push_pcm(vec![0.5; 2048], 44_100, 0);
        assert_eq!(engine.active_voice_count(), MAX_CONCURRENT_VOICES);
        assert_eq!(engine.stolen_voice_count(), 0);

        engine.push_pcm(vec![0.8; 2048], 44_100, 5);
        assert_eq!(engine.active_voice_count(), MAX_CONCURRENT_VOICES);
        assert_eq!(engine.stolen_voice_count(), 1);
        assert_eq!(engine.fading_voice_count(), 1);

        let mut buf = vec![0.0_f32; 512];
        engine.fill_interleaved(&mut buf, 1);
        assert!(
            buf.iter()
                .all(|&s| s.is_finite() && s.abs() <= HARD_LIMITER_CEILING_LINEAR)
        );
        for pair in buf.windows(2) {
            assert!((pair[1] - pair[0]).abs() < 0.5);
        }
    }
}
