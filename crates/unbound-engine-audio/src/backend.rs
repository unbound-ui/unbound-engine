//! 音频服务后端抽象、`NullServiceBackend` 零硬件降级后端与 `kira 0.12.x` 混音后端封装（对外零 `kira` 类型泄漏）。

use std::collections::BTreeMap;
use std::fmt;
use std::path::PathBuf;

use crate::bus::{AudioBus, MasterDynamicsConfig};
use crate::command::{AudioRouting, LoopConfig};

/// 音频后端初始化与播放错误（手写 `Display` + `Error`，与 `unbound-engine-core` 风格一致）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AudioError {
    /// 文件格式不支持无缝循环（仅限 OGG / WAV）。
    UnsupportedLoopFormat {
        /// 触发拒绝的格式标识。
        format: &'static str,
    },
    /// 底层后端初始化失败。
    BackendInitFailed {
        /// 英文错误原因摘要。
        reason: String,
    },
    /// 播放或加载音频源失败。
    PlaybackFailed {
        /// 英文错误原因摘要。
        reason: String,
    },
    /// 音频源数据无效（如空路径或空采样）。
    InvalidSource {
        /// 英文错误原因摘要。
        reason: String,
    },
}

impl fmt::Display for AudioError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedLoopFormat { format } => {
                write!(
                    f,
                    "seamless looping requires ogg or wav format, got {format}"
                )
            }
            Self::BackendInitFailed { reason } => {
                write!(f, "audio backend initialization failed: {reason}")
            }
            Self::PlaybackFailed { reason } => {
                write!(f, "audio playback failed: {reason}")
            }
            Self::InvalidSource { reason } => {
                write!(f, "invalid audio source: {reason}")
            }
        }
    }
}

impl std::error::Error for AudioError {}

/// 当前活跃后端类型标识（隐藏底层实现细节）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AudioBackendKind {
    /// 纯 CPU 零硬件静默后端（无头 CI 与 `--audio-driver=null`）。
    Null,
    /// `kira 0.12.x` 真实操作系统音频设备后端（WASAPI / CoreAudio）。
    KiraHardware,
    /// `kira 0.12.x` 纯 CPU `MockBackend`（无声卡环境下验证真实混音图）。
    KiraMock,
}

/// 传递给底层后端的单次播放参数包。
#[derive(Debug, Clone)]
#[cfg_attr(not(feature = "audio-output"), allow(dead_code))]
pub(crate) struct BackendPlayParams {
    pub(crate) voice_id: u64,
    pub(crate) bus: AudioBus,
    pub(crate) routing: AudioRouting,
    pub(crate) gain: f32,
    pub(crate) pitch: f32,
    pub(crate) loop_config: LoopConfig,
    pub(crate) pcm: Option<(Vec<f32>, u32)>,
    pub(crate) file_path: Option<PathBuf>,
    pub(crate) occlusion_factor: f32,
    pub(crate) suggested_lpf_cutoff_hz: f32,
}

/// 内部音频服务后端抽象 trait（由 `AudioService` 持有，不泄漏底层 `kira` 类型）。
pub(crate) trait AudioServiceBackend: Send {
    fn kind(&self) -> AudioBackendKind;
    fn play(&mut self, params: BackendPlayParams) -> Result<(), AudioError>;
    fn stop_voice(&mut self, voice_id: u64, fade_out_ms: u32);
    fn stop_bus(&mut self, bus: AudioBus, fade_out_ms: u32);
    fn stop_all(&mut self, fade_out_ms: u32);
    fn set_master_volume(&mut self, linear_gain: f32);
    fn set_bus_volume(&mut self, bus: AudioBus, linear_gain: f32);
    fn set_voice_occlusion(
        &mut self,
        _voice_id: u64,
        _occlusion_factor: f32,
        _suggested_lpf_cutoff_hz: f32,
    ) {
    }
}

#[derive(Debug, Clone, Copy)]
struct NullVoiceRecord {
    bus: AudioBus,
    #[allow(dead_code)]
    occlusion_factor: f32,
    #[allow(dead_code)]
    suggested_lpf_cutoff_hz: f32,
}

/// 纯 CPU 无头 `NullServiceBackend`（记录活跃声部状态，零系统音频硬件依赖）。
#[derive(Debug, Default)]
pub(crate) struct NullServiceBackend {
    active_voices: BTreeMap<u64, NullVoiceRecord>,
}

impl NullServiceBackend {
    pub(crate) const fn new() -> Self {
        Self {
            active_voices: BTreeMap::new(),
        }
    }
}

impl AudioServiceBackend for NullServiceBackend {
    fn kind(&self) -> AudioBackendKind {
        AudioBackendKind::Null
    }

    fn play(&mut self, params: BackendPlayParams) -> Result<(), AudioError> {
        self.active_voices.insert(
            params.voice_id,
            NullVoiceRecord {
                bus: params.bus,
                occlusion_factor: params.occlusion_factor,
                suggested_lpf_cutoff_hz: params.suggested_lpf_cutoff_hz,
            },
        );
        Ok(())
    }

    fn stop_voice(&mut self, voice_id: u64, _fade_out_ms: u32) {
        self.active_voices.remove(&voice_id);
    }

    fn stop_bus(&mut self, bus: AudioBus, _fade_out_ms: u32) {
        self.active_voices.retain(|_, record| record.bus != bus);
    }

    fn stop_all(&mut self, _fade_out_ms: u32) {
        self.active_voices.clear();
    }

    fn set_master_volume(&mut self, _linear_gain: f32) {}

    fn set_bus_volume(&mut self, _bus: AudioBus, _linear_gain: f32) {}

    fn set_voice_occlusion(
        &mut self,
        voice_id: u64,
        occlusion_factor: f32,
        suggested_lpf_cutoff_hz: f32,
    ) {
        if let Some(record) = self.active_voices.get_mut(&voice_id) {
            record.occlusion_factor = occlusion_factor;
            record.suggested_lpf_cutoff_hz = suggested_lpf_cutoff_hz;
        }
    }
}

/// 根据编译特性与运行时驱动策略构造 `kira 0.12.x` 硬件后端（不可用时返回错误以便上层降级）。
#[cfg(all(
    feature = "audio-output",
    any(target_os = "windows", target_os = "macos")
))]
pub(crate) fn try_create_kira_hardware_backend(
    dynamics: &MasterDynamicsConfig,
) -> Result<Box<dyn AudioServiceBackend>, AudioError> {
    kira_backend::KiraBackend::<kira::backend::cpal::CpalBackend>::try_new(
        dynamics,
        AudioBackendKind::KiraHardware,
    )
    .map(|b| Box::new(b) as Box<dyn AudioServiceBackend>)
}

/// 在非 Windows/macOS 平台（如 Linux CI）尝试构造硬件后端时返回不可用错误，触发无头降级。
#[cfg(not(all(
    feature = "audio-output",
    any(target_os = "windows", target_os = "macos")
)))]
pub(crate) fn try_create_kira_hardware_backend(
    _dynamics: &MasterDynamicsConfig,
) -> Result<Box<dyn AudioServiceBackend>, AudioError> {
    Err(AudioError::BackendInitFailed {
        reason: String::from("hardware audio output is disabled on this platform or feature set"),
    })
}

/// 构造基于 `kira 0.12.x` `MockBackend` 的纯 CPU 真实混音图后端（用于无头验证 `kira` 管线）。
#[cfg(feature = "audio-output")]
pub(crate) fn try_create_kira_mock_backend(
    dynamics: &MasterDynamicsConfig,
) -> Result<Box<dyn AudioServiceBackend>, AudioError> {
    kira_backend::KiraBackend::<kira::backend::mock::MockBackend>::try_new(
        dynamics,
        AudioBackendKind::KiraMock,
    )
    .map(|b| Box::new(b) as Box<dyn AudioServiceBackend>)
}

/// 当关闭 `audio-output` Feature 时，`kira` 后端不可用。
#[cfg(not(feature = "audio-output"))]
pub(crate) fn try_create_kira_mock_backend(
    _dynamics: &MasterDynamicsConfig,
) -> Result<Box<dyn AudioServiceBackend>, AudioError> {
    Err(AudioError::BackendInitFailed {
        reason: String::from("audio-output feature is disabled"),
    })
}

#[cfg(feature = "audio-output")]
mod kira_backend {
    use std::collections::BTreeMap;
    use std::sync::Arc;
    use std::time::Duration;

    use kira::backend::Backend;
    use kira::effect::compressor::CompressorBuilder;
    use kira::effect::{Effect, EffectBuilder};
    use kira::info::Info;
    use kira::sound::FromFileError;
    use kira::sound::static_sound::{StaticSoundData, StaticSoundHandle, StaticSoundSettings};
    use kira::sound::streaming::{StreamingSoundData, StreamingSoundHandle};
    use kira::track::{MainTrackBuilder, TrackBuilder, TrackHandle};
    use kira::{
        AudioManager, AudioManagerSettings, Decibels, Easing, Frame, PlaybackRate, StartTime, Tween,
    };

    use super::{AudioBackendKind, AudioError, AudioServiceBackend, BackendPlayParams};
    use crate::bus::{AudioBus, MasterDynamicsConfig, linear_gain_to_db};
    use crate::command::{AudioRouting, LoopConfig};

    /// 自定义 `-1.0 dBFS` 硬限幅器构建器，挂载于 `kira` 主总线末级以杜绝削波。
    struct HardLimiterBuilder {
        ceiling: f32,
    }

    impl EffectBuilder for HardLimiterBuilder {
        type Handle = ();

        fn build(self) -> (Box<dyn Effect>, Self::Handle) {
            (
                Box::new(HardLimiterEffect {
                    ceiling: self.ceiling.clamp(0.001, 1.0),
                }),
                (),
            )
        }
    }

    /// 零分配实时硬限幅器效果器。
    struct HardLimiterEffect {
        ceiling: f32,
    }

    impl Effect for HardLimiterEffect {
        fn process(&mut self, input: &mut [Frame], _dt: f64, _info: &Info) {
            let limit = self.ceiling;
            for frame in input {
                frame.left = if frame.left.is_finite() {
                    frame.left.clamp(-limit, limit)
                } else {
                    0.0
                };
                frame.right = if frame.right.is_finite() {
                    frame.right.clamp(-limit, limit)
                } else {
                    0.0
                };
            }
        }
    }

    enum ActiveKiraVoice {
        Static {
            bus: AudioBus,
            handle: StaticSoundHandle,
        },
        Streaming {
            bus: AudioBus,
            handle: StreamingSoundHandle<FromFileError>,
        },
    }

    impl ActiveKiraVoice {
        fn bus(&self) -> AudioBus {
            match self {
                Self::Static { bus, .. } | Self::Streaming { bus, .. } => *bus,
            }
        }

        fn stop(&mut self, tween: Tween) {
            match self {
                Self::Static { handle, .. } => handle.stop(tween),
                Self::Streaming { handle, .. } => handle.stop(tween),
            }
        }
    }

    pub(super) struct KiraBackend<B: Backend> {
        kind: AudioBackendKind,
        manager: AudioManager<B>,
        bus_tracks: BTreeMap<AudioBus, TrackHandle>,
        active_voices: BTreeMap<u64, ActiveKiraVoice>,
    }

    impl<B: Backend> KiraBackend<B>
    where
        B::Settings: Default,
        B::Error: std::fmt::Debug,
    {
        pub(super) fn try_new(
            dynamics: &MasterDynamicsConfig,
            kind: AudioBackendKind,
        ) -> Result<Self, AudioError> {
            let mut main_track = MainTrackBuilder::new();
            let compressor = CompressorBuilder::new()
                .threshold(f64::from(dynamics.compressor_threshold_db))
                .ratio(f64::from(dynamics.compressor_ratio.max(1.0)))
                .attack_duration(Duration::from_secs_f32(
                    dynamics.compressor_attack_ms.max(0.1) * 0.001,
                ))
                .release_duration(Duration::from_secs_f32(
                    dynamics.compressor_release_ms.max(1.0) * 0.001,
                ))
                .makeup_gain(Decibels(dynamics.compressor_makeup_gain_db));
            main_track.add_effect(compressor);
            main_track.add_effect(HardLimiterBuilder {
                ceiling: dynamics.ceiling_linear(),
            });

            let settings = AudioManagerSettings::<B> {
                main_track_builder: main_track,
                ..AudioManagerSettings::default()
            };
            let mut manager =
                AudioManager::<B>::new(settings).map_err(|err| AudioError::BackendInitFailed {
                    reason: format!("{err:?}"),
                })?;

            let mut bus_tracks = BTreeMap::new();
            for bus in AudioBus::ALL {
                let track = manager
                    .add_sub_track(TrackBuilder::new().volume(Decibels::IDENTITY))
                    .map_err(|err| AudioError::BackendInitFailed {
                        reason: err.to_string(),
                    })?;
                bus_tracks.insert(bus, track);
            }

            Ok(Self {
                kind,
                manager,
                bus_tracks,
                active_voices: BTreeMap::new(),
            })
        }
    }

    fn make_fade_tween(fade_out_ms: u32) -> Tween {
        Tween {
            start_time: StartTime::Immediate,
            duration: Duration::from_millis(u64::from(fade_out_ms)),
            easing: Easing::Linear,
        }
    }

    fn apply_static_loop(data: StaticSoundData, loop_config: LoopConfig) -> StaticSoundData {
        if !loop_config.enabled {
            return data;
        }
        let start = loop_config.start_secs.max(0.0);
        match loop_config.end_secs {
            Some(end) if end > start => data.loop_region(start..end),
            _ => data.loop_region(start..),
        }
    }

    fn apply_streaming_loop<E: Send + 'static>(
        data: StreamingSoundData<E>,
        loop_config: LoopConfig,
    ) -> StreamingSoundData<E> {
        if !loop_config.enabled {
            return data;
        }
        let start = loop_config.start_secs.max(0.0);
        match loop_config.end_secs {
            Some(end) if end > start => data.loop_region(start..end),
            _ => data.loop_region(start..),
        }
    }

    impl<B: Backend + Send> AudioServiceBackend for KiraBackend<B> {
        fn kind(&self) -> AudioBackendKind {
            self.kind
        }

        fn play(&mut self, params: BackendPlayParams) -> Result<(), AudioError> {
            let db = Decibels(linear_gain_to_db(params.gain));
            let rate = PlaybackRate(f64::from(params.pitch.clamp(0.25, 4.0)));

            let track =
                self.bus_tracks
                    .get_mut(&params.bus)
                    .ok_or_else(|| AudioError::PlaybackFailed {
                        reason: String::from("target audio bus track missing"),
                    })?;

            if let Some((samples, sample_rate_hz)) = params.pcm {
                if samples.is_empty() {
                    return Err(AudioError::InvalidSource {
                        reason: String::from("pcm sample buffer is empty"),
                    });
                }
                let frames: Arc<[Frame]> = samples.into_iter().map(Frame::from_mono).collect();
                let mut data = StaticSoundData {
                    sample_rate: sample_rate_hz.max(8_000),
                    frames,
                    settings: StaticSoundSettings::default(),
                    slice: None,
                }
                .volume(db)
                .playback_rate(rate);
                data = apply_static_loop(data, params.loop_config);
                let handle = track.play(data).map_err(|err| AudioError::PlaybackFailed {
                    reason: err.to_string(),
                })?;
                self.active_voices.insert(
                    params.voice_id,
                    ActiveKiraVoice::Static {
                        bus: params.bus,
                        handle,
                    },
                );
                return Ok(());
            }

            let Some(path) = params.file_path else {
                return Err(AudioError::InvalidSource {
                    reason: String::from("neither pcm buffer nor file path provided"),
                });
            };

            match params.routing {
                AudioRouting::StaticSound => {
                    let mut data = StaticSoundData::from_file(&path).map_err(|err| {
                        AudioError::PlaybackFailed {
                            reason: err.to_string(),
                        }
                    })?;
                    data = data.volume(db).playback_rate(rate);
                    data = apply_static_loop(data, params.loop_config);
                    let handle = track.play(data).map_err(|err| AudioError::PlaybackFailed {
                        reason: err.to_string(),
                    })?;
                    self.active_voices.insert(
                        params.voice_id,
                        ActiveKiraVoice::Static {
                            bus: params.bus,
                            handle,
                        },
                    );
                }
                AudioRouting::StreamingSound => {
                    let mut data = StreamingSoundData::from_file(&path).map_err(|err| {
                        AudioError::PlaybackFailed {
                            reason: err.to_string(),
                        }
                    })?;
                    data = data.volume(db).playback_rate(rate);
                    data = apply_streaming_loop(data, params.loop_config);
                    let handle = track.play(data).map_err(|err| AudioError::PlaybackFailed {
                        reason: err.to_string(),
                    })?;
                    self.active_voices.insert(
                        params.voice_id,
                        ActiveKiraVoice::Streaming {
                            bus: params.bus,
                            handle,
                        },
                    );
                }
            }

            Ok(())
        }

        fn stop_voice(&mut self, voice_id: u64, fade_out_ms: u32) {
            if let Some(mut voice) = self.active_voices.remove(&voice_id) {
                voice.stop(make_fade_tween(fade_out_ms));
            }
        }

        fn stop_bus(&mut self, bus: AudioBus, fade_out_ms: u32) {
            let tween = make_fade_tween(fade_out_ms);
            let matching: Vec<u64> = self
                .active_voices
                .iter()
                .filter_map(|(&id, voice)| if voice.bus() == bus { Some(id) } else { None })
                .collect();
            for id in matching {
                if let Some(mut voice) = self.active_voices.remove(&id) {
                    voice.stop(tween);
                }
            }
        }

        fn stop_all(&mut self, fade_out_ms: u32) {
            let tween = make_fade_tween(fade_out_ms);
            let ids: Vec<u64> = self.active_voices.keys().copied().collect();
            for id in ids {
                if let Some(mut voice) = self.active_voices.remove(&id) {
                    voice.stop(tween);
                }
            }
        }

        fn set_master_volume(&mut self, linear_gain: f32) {
            let db = Decibels(linear_gain_to_db(linear_gain));
            self.manager
                .main_track()
                .set_volume(db, make_fade_tween(10));
        }

        fn set_bus_volume(&mut self, bus: AudioBus, linear_gain: f32) {
            if let Some(track) = self.bus_tracks.get_mut(&bus) {
                let db = Decibels(linear_gain_to_db(linear_gain));
                track.set_volume(db, make_fade_tween(10));
            }
        }
    }
}
