//! 音频混音状态、程序化波形路由与无头 CI 自动静默降级后端。

pub mod output;
pub mod router;
pub mod synth;

use unbound_engine_core::AudioEvent;

pub use output::{AudioMixEngine, AudioOutputHandle, MAX_CONCURRENT_VOICES};
pub use router::{AudioEventRouter, ProceduralAudioBackend, RoutedSfx, SfxChannel, SynthesizedCue};
pub use synth::{
    DEFAULT_SAMPLE_RATE_HZ, Envelope, ProceduralSynth, SfxPatch, SfxVoiceSpec, Waveform,
};

/// 全局混音音量与静音状态。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct AudioMixerState {
    /// 主音量（`0.0..=1.0`）。
    pub master_volume: f32,
    /// 音效音量（`0.0..=1.0`）。
    pub sfx_volume: f32,
    /// 全局静音开关。
    pub muted: bool,
}

impl Default for AudioMixerState {
    fn default() -> Self {
        Self {
            master_volume: 0.8,
            sfx_volume: 1.0,
            muted: false,
        }
    }
}

impl AudioMixerState {
    /// 返回计算后的有效音效增益（静音时为 `0.0`）。
    #[must_use]
    pub fn effective_sfx_gain(&self) -> f32 {
        if self.muted {
            return 0.0;
        }
        self.master_volume.clamp(0.0, 1.0) * self.sfx_volume.clamp(0.0, 1.0)
    }

    /// 安全设置主音量并钳制至 `0.0..=1.0`。
    pub fn set_master_volume(&mut self, volume: f32) {
        if volume.is_finite() {
            self.master_volume = volume.clamp(0.0, 1.0);
        }
    }

    /// 安全设置音效音量并钳制至 `0.0..=1.0`。
    pub fn set_sfx_volume(&mut self, volume: f32) {
        if volume.is_finite() {
            self.sfx_volume = volume.clamp(0.0, 1.0);
        }
    }

    /// 切换静音状态并返回切换后的值。
    pub fn toggle_mute(&mut self) -> bool {
        self.muted = !self.muted;
        self.muted
    }
}

/// 音频输出后端抽象 trait。
pub trait AudioBackend {
    /// 消费本帧仿真产出的音频事件切片。
    fn play_events(&mut self, events: &[AudioEvent], mixer: &AudioMixerState);
}

/// 无头 CI 与无声卡环境使用的静默降级后端，可记录已消费事件供单元测试断言。
#[derive(Debug, Default)]
pub struct NullAudioBackend {
    recorded_events: Vec<AudioEvent>,
    last_gain: f32,
}

impl NullAudioBackend {
    /// 创建静默后端实例。
    #[must_use]
    pub const fn new() -> Self {
        Self {
            recorded_events: Vec::new(),
            last_gain: 0.0,
        }
    }

    /// 返回累计记录到的音频事件切片。
    #[must_use]
    pub fn recorded_events(&self) -> &[AudioEvent] {
        &self.recorded_events
    }

    /// 返回最近一次提交事件时的有效音效增益。
    #[must_use]
    pub const fn last_gain(&self) -> f32 {
        self.last_gain
    }

    /// 清空事件记录。
    pub fn clear_recorded(&mut self) {
        self.recorded_events.clear();
    }
}

impl AudioBackend for NullAudioBackend {
    fn play_events(&mut self, events: &[AudioEvent], mixer: &AudioMixerState) {
        self.last_gain = mixer.effective_sfx_gain();
        self.recorded_events.extend_from_slice(events);
    }
}

/// 检测当前运行环境是否处于无头 CI（自动静默降级依据）。
#[must_use]
pub fn is_headless_ci_environment() -> bool {
    let ci_flag = std::env::var_os("CI").is_some()
        || std::env::var_os("GITHUB_ACTIONS").is_some()
        || std::env::var_os("UNBOUND_AUDIO_HEADLESS").is_some();
    if ci_flag {
        return true;
    }

    #[cfg(target_os = "linux")]
    {
        std::env::var_os("DISPLAY").is_none() && std::env::var_os("WAYLAND_DISPLAY").is_none()
    }

    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

/// 音频引擎包装器，聚合混音状态与具体后端实现。
#[derive(Debug)]
pub struct AudioEngine<B = NullAudioBackend> {
    mixer: AudioMixerState,
    backend: B,
}

impl Default for AudioEngine<NullAudioBackend> {
    fn default() -> Self {
        Self::new(NullAudioBackend::new())
    }
}

impl AudioEngine<ProceduralAudioBackend> {
    /// 按运行环境自动构造程序化音频引擎：无头 CI 自动静默降级，桌面环境启用波形合成并挂载系统音频输出。
    #[must_use]
    pub fn auto_detect_procedural() -> Self {
        if is_headless_ci_environment() {
            Self::new(ProceduralAudioBackend::new_headless_silent())
        } else {
            Self::new(ProceduralAudioBackend::new_live_output(
                DEFAULT_SAMPLE_RATE_HZ,
            ))
        }
    }

    /// 显式构造无头静默降级程序化音频引擎。
    #[must_use]
    pub fn headless_procedural() -> Self {
        Self::new(ProceduralAudioBackend::new_headless_silent())
    }
}

impl<B> AudioEngine<B>
where
    B: AudioBackend,
{
    /// 以指定后端创建音频引擎。
    #[must_use]
    pub fn new(backend: B) -> Self {
        Self {
            mixer: AudioMixerState::default(),
            backend,
        }
    }

    /// 返回只读混音状态。
    #[must_use]
    pub const fn mixer(&self) -> &AudioMixerState {
        &self.mixer
    }

    /// 返回可变混音状态。
    pub fn mixer_mut(&mut self) -> &mut AudioMixerState {
        &mut self.mixer
    }

    /// 返回底层后端只读引用。
    #[must_use]
    pub const fn backend(&self) -> &B {
        &self.backend
    }

    /// 返回底层后端可变引用。
    pub fn backend_mut(&mut self) -> &mut B {
        &mut self.backend
    }

    /// 提交一帧音频事件到后端。
    pub fn submit_events(&mut self, events: &[AudioEvent]) {
        if !events.is_empty() {
            self.backend.play_events(events, &self.mixer);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        AudioEngine, AudioEventRouter, AudioMixerState, DEFAULT_SAMPLE_RATE_HZ,
        ProceduralAudioBackend, ProceduralSynth, SfxChannel,
    };
    use unbound_engine_core::{AudioEvent, EnemyKind, GamePhase, WeaponKind};

    #[test]
    fn mixer_clamps_volume_and_respects_mute() {
        let mut mixer = AudioMixerState::default();
        mixer.set_master_volume(2.5);
        mixer.set_sfx_volume(0.5);
        assert!((mixer.effective_sfx_gain() - 0.5).abs() < 1e-6);

        mixer.set_master_volume(f32::NAN);
        assert!((mixer.effective_sfx_gain() - 0.5).abs() < 1e-6);

        assert!(mixer.toggle_mute());
        assert_eq!(mixer.effective_sfx_gain(), 0.0);
    }

    #[test]
    fn null_audio_engine_records_events_in_headless_mode() {
        let mut engine = AudioEngine::default();
        let events = [
            AudioEvent::WeaponFired {
                weapon: WeaponKind::ArcBolt,
            },
            AudioEvent::XpCollected,
        ];
        engine.submit_events(&events);
        assert_eq!(engine.backend().recorded_events(), &events);
        assert!(engine.backend().last_gain() > 0.0);
    }

    #[test]
    fn headless_procedural_backend_silently_degrades_without_pcm_allocation() {
        let mut engine = AudioEngine::headless_procedural();
        assert!(engine.backend().is_silent_degraded());

        let events = [
            AudioEvent::WeaponFired {
                weapon: WeaponKind::PulseNova,
            },
            AudioEvent::EnemyDefeated {
                kind: EnemyKind::Boss,
            },
            AudioEvent::PhaseChanged {
                phase: GamePhase::Victory,
            },
        ];
        engine.submit_events(&events);

        let cues = engine.backend_mut().drain_cues();
        assert_eq!(cues.len(), 3);
        assert_eq!(cues[0].channel, SfxChannel::Weapon);
        assert_eq!(cues[1].channel, SfxChannel::Fanfare);
        assert_eq!(cues[2].patch_name, "phase_victory");
        assert!(cues.iter().all(|cue| cue.pcm_samples.is_empty()));
    }

    #[test]
    fn procedural_synth_renders_bounded_pcm_for_every_audio_event() {
        let mut engine = AudioEngine::new(ProceduralAudioBackend::new_synthesizing(
            DEFAULT_SAMPLE_RATE_HZ,
        ));
        let events = [
            AudioEvent::WeaponFired {
                weapon: WeaponKind::ArcBolt,
            },
            AudioEvent::WeaponFired {
                weapon: WeaponKind::OrbitBlade,
            },
            AudioEvent::WeaponFired {
                weapon: WeaponKind::PiercingLance,
            },
            AudioEvent::WeaponFired {
                weapon: WeaponKind::MeteorOrb,
            },
            AudioEvent::EnemyHit { critical: false },
            AudioEvent::EnemyHit { critical: true },
            AudioEvent::EnemyDefeated {
                kind: EnemyKind::Swarmer,
            },
            AudioEvent::PlayerDamaged { amount: 25.0 },
            AudioEvent::XpCollected,
            AudioEvent::LevelUp,
            AudioEvent::UiConfirm,
            AudioEvent::PhaseChanged {
                phase: GamePhase::Defeat,
            },
        ];

        engine.submit_events(&events);
        let cues = engine.backend().rendered_cues();
        assert_eq!(cues.len(), events.len());
        for cue in cues {
            assert!(!cue.pcm_samples.is_empty());
            assert!(
                cue.pcm_samples
                    .iter()
                    .all(|&sample| sample.is_finite() && (-1.0..=1.0).contains(&sample))
            );
        }

        // 静音后应跳过 PCM 合成。
        engine.backend_mut().drain_cues();
        engine.mixer_mut().toggle_mute();
        engine.submit_events(&[AudioEvent::UiConfirm]);
        assert!(engine.backend().rendered_cues()[0].pcm_samples.is_empty());

        // 校验采样率下限钳制与零增益输出。
        let low_sr = ProceduralSynth::new(1_000);
        assert_eq!(low_sr.sample_rate_hz(), 8_000);
        let routed = AudioEventRouter::route(AudioEvent::LevelUp);
        assert!(low_sr.render_patch(&routed.patch, 0.0).is_empty());
    }
}
