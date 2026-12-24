//! 纯 CPU 多声部软件混音引擎（含淡出抢占与 `-1.0 dBFS` 主总线防削波）与兼容音频输出句柄。

use std::fmt;

use crate::bus::{MasterDynamicsConfig, MasterDynamicsProcessor};

/// 同时叠加播放的最大声部上限，防止高频战斗事件引发过载或爆音。
pub const MAX_CONCURRENT_VOICES: usize = 16;

/// 默认淡出抢占时长（毫秒，消除硬截断咔哒声）。
const STEAL_FADE_OUT_MS: f32 = 15.0;

/// 单个正在播放的音频声部。
#[derive(Debug, Clone)]
struct ActiveVoice {
    samples: Vec<f32>,
    cursor: f64,
    step: f64,
    priority: u8,
    fade_out_remaining_frames: Option<usize>,
    fade_out_total_frames: usize,
}

impl ActiveVoice {
    fn is_fading_out(&self) -> bool {
        self.fade_out_remaining_frames.is_some()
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
        let mut sample = s0 + (s1 - s0) * frac;
        self.cursor += self.step;

        if let Some(remaining) = self.fade_out_remaining_frames {
            if remaining == 0 {
                return None;
            }
            let gain = remaining as f32 / self.fade_out_total_frames.max(1) as f32;
            sample *= gain;
            self.fade_out_remaining_frames = Some(remaining - 1);
        }

        Some(sample)
    }

    fn is_finished(&self) -> bool {
        (self.cursor as usize) >= self.samples.len()
            || matches!(self.fade_out_remaining_frames, Some(0))
    }
}

/// 纯软件多声部重采样混音器，负责声部并发控制、无咔哒淡出抢占、线性重采样与 `-1.0 dBFS` 动态防削波。
#[derive(Debug)]
pub struct AudioMixEngine {
    device_sample_rate_hz: u32,
    active_voices: Vec<ActiveVoice>,
    fading_voices: Vec<ActiveVoice>,
    dynamics: MasterDynamicsProcessor,
}

impl AudioMixEngine {
    /// 按目标设备采样率构造混音器。
    #[must_use]
    pub fn new(device_sample_rate_hz: u32) -> Self {
        let sr = device_sample_rate_hz.max(8_000);
        Self {
            device_sample_rate_hz: sr,
            active_voices: Vec::with_capacity(MAX_CONCURRENT_VOICES),
            fading_voices: Vec::with_capacity(MAX_CONCURRENT_VOICES),
            dynamics: MasterDynamicsProcessor::new(sr, MasterDynamicsConfig::default()),
        }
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

    /// 将一段单声道 PCM 波形推入活跃播放队列；超出上限时按优先级淡出抢占最旧的低优先级声部。
    pub fn push_pcm(&mut self, samples: Vec<f32>, source_sample_rate_hz: u32, priority: u8) {
        if samples.is_empty() {
            return;
        }

        let step =
            f64::from(source_sample_rate_hz.max(8_000)) / f64::from(self.device_sample_rate_hz);
        let new_voice = ActiveVoice {
            samples,
            cursor: 0.0,
            step,
            priority,
            fade_out_remaining_frames: None,
            fade_out_total_frames: 0,
        };

        if self.active_voices.len() < MAX_CONCURRENT_VOICES {
            self.active_voices.push(new_voice);
            return;
        }

        // 查找优先级最低且最早入队的声部，仅当新声部优先级不低于它时触发无咔哒淡出抢占。
        if let Some((victim_idx, victim)) = self
            .active_voices
            .iter()
            .enumerate()
            .min_by_key(|(idx, voice)| (voice.priority, *idx))
            && priority >= victim.priority
        {
            let fade_frames = ((self.device_sample_rate_hz as f32) * (STEAL_FADE_OUT_MS * 0.001))
                .round()
                .max(1.0) as usize;
            let mut stolen = std::mem::replace(&mut self.active_voices[victim_idx], new_voice);
            if !stolen.is_fading_out() {
                stolen.begin_fade_out(fade_frames);
            }
            if self.fading_voices.len() < MAX_CONCURRENT_VOICES {
                self.fading_voices.push(stolen);
            }
        }
    }

    /// 立即清空所有活跃与淡出声部并重置主总线动态状态。
    pub fn stop_all(&mut self) {
        self.active_voices.clear();
        self.fading_voices.clear();
        self.dynamics.reset();
    }

    /// 将所有活跃与淡出尾音声部混合并写入交错多声道浮点输出缓冲，经过压缩器与 `-1.0 dBFS` 硬限幅保护。
    pub fn fill_interleaved(&mut self, output: &mut [f32], channels: usize) {
        let ch = channels.max(1);
        if self.active_voices.is_empty() && self.fading_voices.is_empty() {
            output.fill(0.0);
            return;
        }

        for frame in output.chunks_exact_mut(ch) {
            let mut sum = 0.0_f32;
            for voice in &mut self.active_voices {
                if let Some(s) = voice.next_sample() {
                    sum += s;
                }
            }
            for voice in &mut self.fading_voices {
                if let Some(s) = voice.next_sample() {
                    sum += s;
                }
            }
            let sample = self.dynamics.process_sample(sum);
            for slot in frame {
                *slot = sample;
            }
        }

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
            assert!(frame[0].abs() <= HARD_LIMITER_CEILING_LINEAR + 1e-4);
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

        engine.push_pcm(vec![0.8; 2048], 44_100, 5);
        assert_eq!(engine.active_voice_count(), MAX_CONCURRENT_VOICES);

        let mut buf = vec![0.0_f32; 512];
        engine.fill_interleaved(&mut buf, 1);
        assert!(
            buf.iter()
                .all(|&s| s.is_finite() && s.abs() <= HARD_LIMITER_CEILING_LINEAR + 1e-4)
        );
        for pair in buf.windows(2) {
            assert!((pair[1] - pair[0]).abs() < 0.5);
        }
    }
}
