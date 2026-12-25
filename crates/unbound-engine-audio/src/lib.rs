//! `unbound-engine-audio`：统一 `AudioService` 门面、`kira 0.12.x` 防爆音混音护栏、`NullAudioBackend` 无头遥测与 `synth.rs` 占位波形合成器。

pub mod backend;
pub mod bus;
pub mod command;
pub mod dsp;
pub mod occlusion;
pub mod output;
pub mod priority_group;
pub mod reverb;
pub mod reverb_zones;
pub mod service;
pub mod snapshot;
pub mod spatial;
pub mod synth;
pub mod telemetry;

use std::marker::PhantomData;

pub use backend::{AudioBackendKind, AudioError};
pub use bus::{
    AudioBus, AudioBusPolicy, DEFAULT_MAX_COOLDOWN_MS, DEFAULT_MAX_FADE_OUT_MS,
    DEFAULT_MIN_COOLDOWN_MS, DEFAULT_MIN_FADE_OUT_MS, HARD_LIMITER_CEILING_DBFS,
    HARD_LIMITER_CEILING_LINEAR, MasterDynamicsConfig, MasterDynamicsProcessor, linear_gain_to_db,
};
pub use command::{
    AttenuationCurve, AudioCommand, AudioCommandEvent, AudioFormat, AudioListenerState,
    AudioOcclusionParams, AudioPlayRequest, AudioRouting, AudioSource,
    DEFAULT_OCCLUDED_LPF_CUTOFF_HZ, DEFAULT_UNOCCLUDED_LPF_CUTOFF_HZ, LoopConfig,
    MAX_LPF_CUTOFF_HZ, MIN_LPF_CUTOFF_HZ, MultiListenerEvaluation, STATIC_SFX_MAX_SECS,
    STREAMING_BGM_MIN_SECS, SpatialAudioParams, SpatialGainEvaluation,
    evaluate_multi_listener_spatial_gain, evaluate_spatial_gain,
};
pub use dsp::{
    DEFAULT_DSP_SAMPLE_RATE_HZ, DEFAULT_SOFT_LIMITER_CEILING, DEFAULT_SOFT_LIMITER_THRESHOLD,
    MAX_DSP_SAMPLE_RATE_HZ, MIN_DSP_SAMPLE_RATE_HZ, OnePoleLowPass, SoftLimiter,
};
pub use occlusion::{
    DEFAULT_GRAZING_OCCLUSION_SCALE, DEFAULT_OCCLUSION_EDGE_EPSILON,
    DEFAULT_OCCLUSION_MIN_TRANSMISSION_GAIN, DEFAULT_OCCLUSION_SOLVER_ATTACK_SECS,
    DEFAULT_OCCLUSION_SOLVER_RELEASE_SECS, OcclusionEvaluation, OcclusionObstacle,
    OcclusionObstacleShape, OcclusionRayHit, OcclusionRaySolver, OcclusionSolverConfig,
    evaluate_occlusion_ray, trace_occlusion_ray,
};
pub use output::{AudioMixEngine, AudioOutputHandle, MAX_CONCURRENT_VOICES};
pub use priority_group::{
    ActiveGroupVoice, DEFAULT_PRIORITY_GROUP_FADE_OUT_MS, PriorityGroupAllocation,
    PriorityGroupDecision, PriorityGroupPolicy, VoicePriorityGroupController,
};
pub use reverb::{
    AudioObstacleSample, DEFAULT_OCCLUSION_ATTACK_SECS, DEFAULT_OCCLUSION_RELEASE_SECS,
    DEFAULT_REVERB_SMOOTHING_SECS, MultiObstacleEvaluation, OcclusionSmoother, ReverbBlendResult,
    ReverbPresetParams, ReverbZone, ReverbZoneShape, ReverbZoneSmoother, aggregate_obstacles,
    evaluate_reverb_zones,
};
pub use reverb_zones::{
    DEFAULT_REVERB_ZONE_SMOOTHING_SECS, MAX_REVERB_ZONE_SMOOTHING_SECS, ReverbZoneBounds,
    ReverbZoneEntry, ReverbZoneMixSample, ReverbZoneMixer,
};
pub use service::{
    AudioConsumeSystem, AudioDriver, AudioOcclusionState, AudioPieSnapshot, AudioPlayOutcome,
    AudioPlaybackHandle, AudioPlugin, AudioService, AudioServiceConfig, DEFAULT_AUDIO_RNG_SEED,
};
pub use snapshot::{
    AudioBusBlendedState, AudioBusSnapshot, AudioBusSnapshotState, AudioSnapshotBlender,
    MAX_SNAPSHOT_TRANSITION_SECS,
};
pub use spatial::{
    DEFAULT_ATTENUATION_ROLLOFF, DEFAULT_DOPPLER_FACTOR, DEFAULT_MAX_DOPPLER_PITCH,
    DEFAULT_MIN_DOPPLER_PITCH, DEFAULT_SPEED_OF_SOUND_MPS, DopplerConfig, DopplerEvaluation,
    MAX_ALLOWED_DOPPLER_PITCH, MAX_ATTENUATION_ROLLOFF, MAX_DOPPLER_FACTOR, MAX_SPEED_OF_SOUND_MPS,
    MIN_ALLOWED_DOPPLER_PITCH, MIN_ATTENUATION_ROLLOFF, MIN_SPEED_OF_SOUND_MPS,
    compute_doppler_pitch, sanitize_attenuation_rolloff,
};
pub use synth::{
    DEFAULT_SAMPLE_RATE_HZ, Envelope, ProceduralSynth, SfxPatch, SfxVoiceSpec, Waveform,
};
pub use telemetry::{AudioRejectionReason, AudioTelemetry, PlayedAudioRecord};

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
        let master = if self.master_volume.is_finite() {
            self.master_volume.clamp(0.0, 1.0)
        } else {
            0.0
        };
        let sfx = if self.sfx_volume.is_finite() {
            self.sfx_volume.clamp(0.0, 1.0)
        } else {
            0.0
        };
        let gain = master * sfx;
        if gain.is_finite() {
            gain.clamp(0.0, 1.0)
        } else {
            0.0
        }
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

/// 通用音频输出后端抽象 trait（按应用侧自定义音频事件类型 `E` 参数化）。
pub trait AudioBackend<E> {
    /// 消费本帧应用或仿真产出的音频事件切片。
    fn play_events(&mut self, events: &[E], mixer: &AudioMixerState);
}

/// 无头 CI 与无声卡环境使用的静默降级后端，可记录已消费事件供单元测试断言。
#[derive(Debug)]
pub struct NullAudioBackend<E = ()> {
    recorded_events: Vec<E>,
    last_gain: f32,
}

impl<E> Default for NullAudioBackend<E> {
    fn default() -> Self {
        Self::new()
    }
}

impl<E> NullAudioBackend<E> {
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
    pub fn recorded_events(&self) -> &[E] {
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

impl<E: Clone> AudioBackend<E> for NullAudioBackend<E> {
    fn play_events(&mut self, events: &[E], mixer: &AudioMixerState) {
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

/// 通用音频引擎包装器，聚合混音状态与具体后端实现。
#[derive(Debug)]
pub struct AudioEngine<E, B = NullAudioBackend<E>> {
    mixer: AudioMixerState,
    backend: B,
    _event: PhantomData<fn(&[E])>,
}

impl<E> Default for AudioEngine<E, NullAudioBackend<E>>
where
    E: Clone,
{
    fn default() -> Self {
        Self::new(NullAudioBackend::new())
    }
}

impl<E, B> AudioEngine<E, B>
where
    B: AudioBackend<E>,
{
    /// 以指定后端创建音频引擎。
    #[must_use]
    pub fn new(backend: B) -> Self {
        Self {
            mixer: AudioMixerState::default(),
            backend,
            _event: PhantomData,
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
    pub fn submit_events(&mut self, events: &[E]) {
        if !events.is_empty() {
            self.backend.play_events(events, &self.mixer);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        AudioEngine, AudioMixerState, DEFAULT_SAMPLE_RATE_HZ, Envelope, ProceduralSynth, SfxPatch,
        SfxVoiceSpec, Waveform,
    };

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum DummyAudioEvent {
        Ping,
        Confirm,
    }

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
        let mut engine = AudioEngine::<DummyAudioEvent>::default();
        let events = [DummyAudioEvent::Ping, DummyAudioEvent::Confirm];
        engine.submit_events(&events);
        assert_eq!(engine.backend().recorded_events(), &events);
        assert!(engine.backend().last_gain() > 0.0);
    }

    #[test]
    fn procedural_synth_renders_bounded_pcm_and_clamps_sample_rate() {
        let synth = ProceduralSynth::new(DEFAULT_SAMPLE_RATE_HZ);
        let patch = SfxPatch {
            name: "test_ping",
            voices: vec![SfxVoiceSpec {
                waveform: Waveform::Sine,
                start_freq_hz: 440.0,
                end_freq_hz: 660.0,
                duration_secs: 0.08,
                delay_secs: 0.0,
                gain: 0.5,
                envelope: Envelope::percussive(0.005, 0.05),
            }],
        };
        let samples = synth.render_patch(&patch, 0.8);
        assert!(!samples.is_empty());
        assert!(
            samples
                .iter()
                .all(|&sample| sample.is_finite() && (-1.0..=1.0).contains(&sample))
        );

        let low_sr = ProceduralSynth::new(1_000);
        assert_eq!(low_sr.sample_rate_hz(), 8_000);
        assert!(low_sr.render_patch(&patch, 0.0).is_empty());
    }
}
