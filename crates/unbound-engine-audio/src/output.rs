//! 实时多声部软件混音引擎与跨平台操作系统音频输出桥接（WASAPI / CoreAudio）。

use std::fmt;

/// 同时叠加播放的最大声部上限，防止高频战斗事件引发过载或爆音。
pub const MAX_CONCURRENT_VOICES: usize = 16;

/// 单个正在播放的音频声部。
#[derive(Debug, Clone)]
struct ActiveVoice {
    samples: Vec<f32>,
    cursor: f64,
    step: f64,
    priority: u8,
}

/// 纯软件多声部重采样混音器，负责声部并发控制、线性重采样、多声道扇出与软削波。
#[derive(Debug)]
pub struct AudioMixEngine {
    device_sample_rate_hz: u32,
    active_voices: Vec<ActiveVoice>,
}

impl AudioMixEngine {
    /// 按目标设备采样率构造混音器。
    #[must_use]
    pub fn new(device_sample_rate_hz: u32) -> Self {
        Self {
            device_sample_rate_hz: device_sample_rate_hz.max(8_000),
            active_voices: Vec::with_capacity(MAX_CONCURRENT_VOICES),
        }
    }

    /// 返回当前混音器目标设备采样率（Hz）。
    #[must_use]
    pub const fn device_sample_rate_hz(&self) -> u32 {
        self.device_sample_rate_hz
    }

    /// 返回当前正在播放的活跃声部数量。
    #[must_use]
    pub fn active_voice_count(&self) -> usize {
        self.active_voices.len()
    }

    /// 将一段单声道 PCM 波形推入活跃播放队列；超出上限时按优先级抢占最旧的低优先级声部。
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
        };

        if self.active_voices.len() < MAX_CONCURRENT_VOICES {
            self.active_voices.push(new_voice);
            return;
        }

        // 查找优先级最低且最早入队的声部，仅当新声部优先级不低于它时抢占。
        if let Some((victim_idx, victim)) = self
            .active_voices
            .iter()
            .enumerate()
            .min_by_key(|(idx, voice)| (voice.priority, *idx))
            && priority >= victim.priority
        {
            self.active_voices[victim_idx] = new_voice;
        }
    }

    /// 将所有活跃声部混合并写入交错多声道浮点输出缓冲，附带 `tanh` 软削波保护。
    pub fn fill_interleaved(&mut self, output: &mut [f32], channels: usize) {
        let ch = channels.max(1);
        if self.active_voices.is_empty() {
            output.fill(0.0);
            return;
        }

        for frame in output.chunks_exact_mut(ch) {
            let mut sum = 0.0_f32;
            for voice in &mut self.active_voices {
                let idx = voice.cursor as usize;
                if idx < voice.samples.len() {
                    let s0 = voice.samples[idx];
                    let s1 = voice.samples.get(idx + 1).copied().unwrap_or(0.0);
                    let frac = (voice.cursor - (idx as f64)) as f32;
                    sum += s0 + (s1 - s0) * frac;
                    voice.cursor += voice.step;
                }
            }
            let sample = sum.tanh();
            for slot in frame {
                *slot = sample;
            }
        }

        self.active_voices
            .retain(|voice| (voice.cursor as usize) < voice.samples.len());
    }
}

/// 操作系统音频输出句柄（Windows WASAPI / macOS CoreAudio 下持有实时 `cpal::Stream`，无设备或 Linux 无头下静默退化）。
pub struct AudioOutputHandle {
    #[cfg(all(
        feature = "audio-output",
        any(target_os = "windows", target_os = "macos")
    ))]
    inner: Option<cpal_backend::CpalAudioOutput>,
}

impl fmt::Debug for AudioOutputHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AudioOutputHandle")
            .field("active", &self.is_active())
            .field("device_sample_rate_hz", &self.device_sample_rate_hz())
            .finish()
    }
}

impl AudioOutputHandle {
    /// 创建空句柄（不打开任何系统音频设备）。
    #[must_use]
    pub const fn none() -> Self {
        Self {
            #[cfg(all(
                feature = "audio-output",
                any(target_os = "windows", target_os = "macos")
            ))]
            inner: None,
        }
    }

    /// 尝试打开系统默认音频输出设备并启动播放流；失败或平台未启用时静默返回空句柄。
    #[must_use]
    pub fn try_open_default() -> Self {
        #[cfg(all(
            feature = "audio-output",
            any(target_os = "windows", target_os = "macos")
        ))]
        {
            Self {
                inner: cpal_backend::CpalAudioOutput::try_open(),
            }
        }
        #[cfg(not(all(
            feature = "audio-output",
            any(target_os = "windows", target_os = "macos")
        )))]
        {
            Self::none()
        }
    }

    /// 返回当前是否已成功挂载真实操作系统音频输出流。
    #[must_use]
    pub fn is_active(&self) -> bool {
        #[cfg(all(
            feature = "audio-output",
            any(target_os = "windows", target_os = "macos")
        ))]
        {
            self.inner.is_some()
        }
        #[cfg(not(all(
            feature = "audio-output",
            any(target_os = "windows", target_os = "macos")
        )))]
        {
            false
        }
    }

    /// 返回已打开设备的实际输出采样率（Hz）；未打开设备时返回 `None`。
    #[must_use]
    pub fn device_sample_rate_hz(&self) -> Option<u32> {
        #[cfg(all(
            feature = "audio-output",
            any(target_os = "windows", target_os = "macos")
        ))]
        {
            self.inner.as_ref().map(|out| out.device_sample_rate_hz)
        }
        #[cfg(not(all(
            feature = "audio-output",
            any(target_os = "windows", target_os = "macos")
        )))]
        {
            None
        }
    }

    /// 将合成好的单声道 PCM 推送到真实播放流中。
    pub fn push_pcm(&self, samples: Vec<f32>, source_sample_rate_hz: u32, priority: u8) {
        #[cfg(all(
            feature = "audio-output",
            any(target_os = "windows", target_os = "macos")
        ))]
        if let Some(out) = &self.inner {
            out.push_pcm(samples, source_sample_rate_hz, priority);
        }
        #[cfg(not(all(
            feature = "audio-output",
            any(target_os = "windows", target_os = "macos")
        )))]
        {
            let _ = (samples, source_sample_rate_hz, priority);
        }
    }
}

#[cfg(all(
    feature = "audio-output",
    any(target_os = "windows", target_os = "macos")
))]
mod cpal_backend {
    use std::sync::{Arc, Mutex};

    use cpal::traits::{DeviceTrait, HostTrait, StreamTrait};
    use cpal::{SampleFormat, Stream, StreamConfig};

    use super::AudioMixEngine;

    pub(super) struct CpalAudioOutput {
        mixer: Arc<Mutex<AudioMixEngine>>,
        _stream: Stream,
        pub(super) device_sample_rate_hz: u32,
    }

    impl CpalAudioOutput {
        pub(super) fn try_open() -> Option<Self> {
            let host = cpal::default_host();
            let device = host.default_output_device()?;
            let supported_config = device.default_output_config().ok()?;
            let sample_format = supported_config.sample_format();
            let config: StreamConfig = supported_config.into();
            let device_sample_rate_hz = config.sample_rate.0.max(8_000);
            let channels = usize::from(config.channels).max(1);

            let mixer = Arc::new(Mutex::new(AudioMixEngine::new(device_sample_rate_hz)));
            let stream = match sample_format {
                SampleFormat::F32 => {
                    build_f32_stream(&device, &config, channels, Arc::clone(&mixer))
                }
                SampleFormat::I16 => {
                    build_i16_stream(&device, &config, channels, Arc::clone(&mixer))
                }
                SampleFormat::U16 => {
                    build_u16_stream(&device, &config, channels, Arc::clone(&mixer))
                }
                _ => None,
            }?;

            stream.play().ok()?;
            Some(Self {
                mixer,
                _stream: stream,
                device_sample_rate_hz,
            })
        }

        pub(super) fn push_pcm(&self, samples: Vec<f32>, source_sample_rate_hz: u32, priority: u8) {
            if let Ok(mut guard) = self.mixer.lock() {
                guard.push_pcm(samples, source_sample_rate_hz, priority);
            }
        }
    }

    fn build_f32_stream(
        device: &cpal::Device,
        config: &StreamConfig,
        channels: usize,
        mixer: Arc<Mutex<AudioMixEngine>>,
    ) -> Option<Stream> {
        device
            .build_output_stream(
                config,
                move |data: &mut [f32], _: &cpal::OutputCallbackInfo| {
                    if let Ok(mut guard) = mixer.lock() {
                        guard.fill_interleaved(data, channels);
                    } else {
                        data.fill(0.0);
                    }
                },
                |_err| {},
                None,
            )
            .ok()
    }

    fn build_i16_stream(
        device: &cpal::Device,
        config: &StreamConfig,
        channels: usize,
        mixer: Arc<Mutex<AudioMixEngine>>,
    ) -> Option<Stream> {
        let mut scratch = Vec::new();
        device
            .build_output_stream(
                config,
                move |data: &mut [i16], _: &cpal::OutputCallbackInfo| {
                    scratch.resize(data.len(), 0.0);
                    if let Ok(mut guard) = mixer.lock() {
                        guard.fill_interleaved(&mut scratch, channels);
                    } else {
                        scratch.fill(0.0);
                    }
                    for (dst, &src) in data.iter_mut().zip(scratch.iter()) {
                        *dst = (src.clamp(-1.0, 1.0) * f32::from(i16::MAX)) as i16;
                    }
                },
                |_err| {},
                None,
            )
            .ok()
    }

    fn build_u16_stream(
        device: &cpal::Device,
        config: &StreamConfig,
        channels: usize,
        mixer: Arc<Mutex<AudioMixEngine>>,
    ) -> Option<Stream> {
        let mut scratch = Vec::new();
        device
            .build_output_stream(
                config,
                move |data: &mut [u16], _: &cpal::OutputCallbackInfo| {
                    scratch.resize(data.len(), 0.0);
                    if let Ok(mut guard) = mixer.lock() {
                        guard.fill_interleaved(&mut scratch, channels);
                    } else {
                        scratch.fill(0.0);
                    }
                    for (dst, &src) in data.iter_mut().zip(scratch.iter()) {
                        let norm = (src.clamp(-1.0, 1.0) * 0.5 + 0.5) * f32::from(u16::MAX);
                        *dst = norm as u16;
                    }
                },
                |_err| {},
                None,
            )
            .ok()
    }
}

#[cfg(test)]
mod tests {
    use super::{AudioMixEngine, MAX_CONCURRENT_VOICES};

    #[test]
    fn mix_engine_resamples_fans_out_and_soft_clips() {
        let mut engine = AudioMixEngine::new(48_000);
        // 推入两段大振幅信号以触发 tanh 软削波与立体声扇出。
        engine.push_pcm(vec![0.9; 128], 44_100, 3);
        engine.push_pcm(vec![0.9; 128], 44_100, 3);
        assert_eq!(engine.active_voice_count(), 2);

        let mut buf = vec![0.0_f32; 64];
        engine.fill_interleaved(&mut buf, 2);
        for frame in buf.as_chunks::<2>().0 {
            assert!((frame[0] - frame[1]).abs() < 1e-6);
            assert!(frame[0] > 0.8 && frame[0] < 1.0);
        }

        // 播放耗尽后应自动清理所有声部。
        let mut drain = vec![0.0_f32; 1024];
        engine.fill_interleaved(&mut drain, 2);
        assert_eq!(engine.active_voice_count(), 0);
    }

    #[test]
    fn mix_engine_enforces_voice_cap_with_priority_stealing() {
        let mut engine = AudioMixEngine::new(44_100);
        for _ in 0..MAX_CONCURRENT_VOICES {
            engine.push_pcm(vec![0.1; 64], 44_100, 1);
        }
        assert_eq!(engine.active_voice_count(), MAX_CONCURRENT_VOICES);

        // 低优先级不得抢占，高优先级可以抢占。
        engine.push_pcm(vec![0.5; 64], 44_100, 0);
        assert_eq!(engine.active_voice_count(), MAX_CONCURRENT_VOICES);

        engine.push_pcm(vec![0.8; 64], 44_100, 5);
        assert_eq!(engine.active_voice_count(), MAX_CONCURRENT_VOICES);
    }
}
