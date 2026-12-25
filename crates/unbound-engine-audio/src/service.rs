//! 统一 `AudioService` 门面、4 条工程防爆音与确定性护栏，以及 `EngineApp` 集成插件。

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Mutex;

use unbound_engine_core::{DeterministicRng, EngineApp, Plugin, Stage, System, SystemContext};

use crate::AudioMixerState;
use crate::backend::{
    AudioBackendKind, AudioError, AudioServiceBackend, BackendPlayParams, NullServiceBackend,
    try_create_kira_hardware_backend, try_create_kira_mock_backend,
};
use crate::bus::{AudioBus, AudioBusPolicy, MasterDynamicsConfig};
use crate::command::{
    AudioCommand, AudioCommandEvent, AudioListenerState, AudioOcclusionParams, AudioPlayRequest,
    AudioRouting, AudioSource, DEFAULT_UNOCCLUDED_LPF_CUTOFF_HZ, evaluate_spatial_gain,
};
use crate::is_headless_ci_environment;
use crate::synth::{DEFAULT_SAMPLE_RATE_HZ, ProceduralSynth, SfxPatch};
use crate::telemetry::{AudioRejectionReason, AudioTelemetry, PlayedAudioRecord};

/// 默认确定性音频微抖动 RNG 种子。
pub const DEFAULT_AUDIO_RNG_SEED: u64 = 0xA0D1_0001_5EED_0060;

/// 幂等 `sim_tick` 去重缓存保留的最大条目数（防止长会话无限增长）。
const MAX_PROCESSED_EVENT_KEYS: usize = 4_096;

/// 冷却表保留的最大条目数（防止长会话动态 `cue_id` 无限增长）。
const MAX_COOLDOWN_ENTRIES: usize = 4_096;

/// 运行时音频驱动选择策略（支持 `--audio-driver=null` 无头切换）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AudioDriver {
    /// 自动探测：无头 CI 或缺少硬件时降级至 `NullAudioBackend`，桌面环境使用 `kira`。
    #[default]
    Auto,
    /// 强制使用 `kira 0.12.x` 后端（桌面优先硬件，无硬件时尝试 `KiraMock` 或降级 `Null`）。
    Kira,
    /// 强制使用 `kira 0.12.x` 纯 CPU `MockBackend`（无声卡环境下验证真实混音管线）。
    KiraMock,
    /// 强制使用零硬件 `NullAudioBackend`（对应 `--audio-driver=null`）。
    Null,
}

impl AudioDriver {
    /// 解析命令行参数中的 `--audio-driver=<null|kira|kira-mock|auto>` 选项。
    #[must_use]
    pub fn from_cli_args<I, S>(args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut iter = args.into_iter();
        let mut selected = Self::Auto;
        while let Some(arg) = iter.next() {
            let text = arg.as_ref();
            if let Some(value) = text.strip_prefix("--audio-driver=") {
                selected = Self::parse_value(value);
            } else if text == "--audio-driver"
                && let Some(next_arg) = iter.next()
            {
                selected = Self::parse_value(next_arg.as_ref());
            }
        }
        selected
    }

    /// 结合环境变量 `UNBOUND_AUDIO_DRIVER` 与命令行参数解析驱动（命令行优先）。
    #[must_use]
    pub fn from_env_and_args<I, S>(args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let from_args = Self::from_cli_args(args);
        if from_args != Self::Auto {
            return from_args;
        }
        if let Ok(env_val) = std::env::var("UNBOUND_AUDIO_DRIVER") {
            return Self::parse_value(&env_val);
        }
        Self::Auto
    }

    fn parse_value(value: &str) -> Self {
        match value.trim().to_ascii_lowercase().as_str() {
            "null" | "none" | "headless" => Self::Null,
            "kira" => Self::Kira,
            "kira-mock" | "mock" => Self::KiraMock,
            _ => Self::Auto,
        }
    }
}

/// `AudioService` 初始化配置。
#[derive(Debug, Clone, PartialEq)]
pub struct AudioServiceConfig {
    /// 运行时驱动选择（`Auto` / `Kira` / `KiraMock` / `Null`）。
    pub driver: AudioDriver,
    /// 受控 RNG 种子（用于确定性音高微抖动）。
    pub rng_seed: u64,
    /// 程序化合成器采样率（Hz）。
    pub sample_rate_hz: u32,
    /// 固定仿真步长（秒，默认 `1.0 / 60.0`，用于 `sim_tick -> ms` 确定性换算）。
    pub fixed_dt_secs: f32,
    /// 各语义总线的并发、冷却、淡出与音高抖动策略。
    pub bus_policies: BTreeMap<AudioBus, AudioBusPolicy>,
    /// 主总线压缩器与 `-1.0 dBFS` 硬限幅配置。
    pub dynamics: MasterDynamicsConfig,
    /// 调用 `stop_all()` 时统一应用的淡出时长（毫秒，默认 `15`）。
    pub stop_all_fade_out_ms: u32,
}

impl Default for AudioServiceConfig {
    fn default() -> Self {
        let mut bus_policies = BTreeMap::new();
        for bus in AudioBus::ALL {
            bus_policies.insert(bus, bus.default_policy());
        }
        Self {
            driver: AudioDriver::Auto,
            rng_seed: DEFAULT_AUDIO_RNG_SEED,
            sample_rate_hz: DEFAULT_SAMPLE_RATE_HZ,
            fixed_dt_secs: 1.0 / 60.0,
            bus_policies,
            dynamics: MasterDynamicsConfig::default(),
            stop_all_fade_out_ms: 15,
        }
    }
}

impl AudioServiceConfig {
    /// 创建强制使用 `NullAudioBackend` 的无头配置。
    #[must_use]
    pub fn headless() -> Self {
        Self {
            driver: AudioDriver::Null,
            ..Self::default()
        }
    }

    /// 设置驱动策略。
    #[must_use]
    pub const fn with_driver(mut self, driver: AudioDriver) -> Self {
        self.driver = driver;
        self
    }

    /// 根据命令行参数解析 `--audio-driver=...` 并写入配置。
    #[must_use]
    pub fn with_cli_args<I, S>(mut self, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        self.driver = AudioDriver::from_cli_args(args);
        self
    }

    /// 设置受控 RNG 种子。
    #[must_use]
    pub const fn with_rng_seed(mut self, seed: u64) -> Self {
        self.rng_seed = seed;
        self
    }

    /// 覆盖指定语义总线的策略。
    #[must_use]
    pub fn with_bus_policy(mut self, bus: AudioBus, policy: AudioBusPolicy) -> Self {
        self.bus_policies.insert(bus, policy.sanitized());
        self
    }
}

/// PIE 进入前捕获的音频服务可恢复状态快照（供 Wave-2c 装配 9 类 PIE 零泄漏验证）。
#[derive(Debug, Clone, PartialEq)]
pub struct AudioPieSnapshot {
    /// 编辑态全局混音状态。
    pub mixer: AudioMixerState,
    /// 编辑态 3D 听众状态。
    pub listener: AudioListenerState,
    /// 编辑态受控 RNG 内部状态。
    pub rng_state: u64,
    /// 编辑态各语义总线策略。
    pub bus_policies: BTreeMap<AudioBus, AudioBusPolicy>,
}

/// Active per-voice occlusion state tracked for headless telemetry and PIE cleanup.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct AudioOcclusionState {
    /// Sanitized occlusion factor in `[0.0, 1.0]`.
    pub occlusion_factor: f32,
    /// Applied occlusion gain multiplier in `[0.0, 1.0]`.
    pub occlusion_gain: f32,
    /// Suggested low-pass cutoff frequency (Hz).
    pub suggested_lpf_cutoff_hz: f32,
}

/// 单次成功播放返回的逻辑句柄（零 `kira` 类型泄漏）。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct AudioPlaybackHandle {
    /// 确定性声部编号。
    pub voice_id: u64,
    /// 所属语义总线。
    pub bus: AudioBus,
    /// 实际使用的静态/流式解码路由。
    pub routing: AudioRouting,
    /// 最终有效增益。
    pub effective_gain: f32,
    /// 最终有效音高倍率。
    pub effective_pitch: f32,
    /// Sanitized occlusion factor applied to this playback in `[0.0, 1.0]`.
    pub occlusion_factor: f32,
    /// Suggested low-pass cutoff frequency (Hz) derived from occlusion parameters.
    pub suggested_lpf_cutoff_hz: f32,
}

/// 播放请求执行结果。
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum AudioPlayOutcome {
    /// 已送入后端开始播放。
    Played(AudioPlaybackHandle),
    /// 被冷却、静音、距离早剔除或幂等护栏拦截跳过。
    Skipped(AudioRejectionReason),
}

impl AudioPlayOutcome {
    /// 若成功播放则返回句柄。
    #[must_use]
    pub const fn handle(self) -> Option<AudioPlaybackHandle> {
        match self {
            Self::Played(handle) => Some(handle),
            Self::Skipped(_) => None,
        }
    }

    /// 若被跳过则返回原因。
    #[must_use]
    pub const fn rejection(self) -> Option<AudioRejectionReason> {
        match self {
            Self::Played(_) => None,
            Self::Skipped(reason) => Some(reason),
        }
    }
}

#[derive(Debug, Clone)]
struct ActiveVoiceEntry {
    voice_id: u64,
    cue_id: String,
    bus: AudioBus,
    started_at_ms: u64,
    expires_at_ms: Option<u64>,
}

/// 统一音频服务门面（底层封装 `kira 0.12.x` 与 `NullAudioBackend`，对外零底层类型泄漏）。
pub struct AudioService {
    config: AudioServiceConfig,
    mixer: AudioMixerState,
    listener: AudioListenerState,
    synth: ProceduralSynth,
    rng: DeterministicRng,
    backend_kind: AudioBackendKind,
    backend: Mutex<Box<dyn AudioServiceBackend>>,
    next_voice_id: u64,
    active_voices: BTreeMap<u64, ActiveVoiceEntry>,
    active_occlusion_states: BTreeMap<u64, AudioOcclusionState>,
    cooldown_last_played_ms: BTreeMap<(AudioBus, String), u64>,
    processed_event_keys: BTreeSet<(u64, u32)>,
    telemetry: AudioTelemetry,
    played_records: Vec<PlayedAudioRecord>,
}

impl fmt::Debug for AudioService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AudioService")
            .field("backend_kind", &self.backend_kind)
            .field("mixer", &self.mixer)
            .field("active_voices", &self.active_voices.len())
            .field("telemetry", &self.telemetry)
            .finish()
    }
}

impl Default for AudioService {
    fn default() -> Self {
        Self::new(AudioServiceConfig::default())
    }
}

impl AudioService {
    /// 按给定配置创建 `AudioService`；无头 CI、关闭 `audio-output` 或 `--audio-driver=null` 时自动选择 `NullAudioBackend`。
    #[must_use]
    pub fn new(mut config: AudioServiceConfig) -> Self {
        for bus in AudioBus::ALL {
            let policy = config
                .bus_policies
                .get(&bus)
                .copied()
                .unwrap_or_else(|| bus.default_policy())
                .sanitized();
            config.bus_policies.insert(bus, policy);
        }
        if !config.fixed_dt_secs.is_finite() || config.fixed_dt_secs <= 0.0 {
            config.fixed_dt_secs = 1.0 / 60.0;
        }
        config.dynamics = config.dynamics.sanitized();
        config.stop_all_fade_out_ms = config.stop_all_fade_out_ms.clamp(1, 500);

        let backend = select_backend(&config);
        let backend_kind = backend.kind();

        Self {
            synth: ProceduralSynth::new(config.sample_rate_hz),
            rng: DeterministicRng::new(config.rng_seed),
            config,
            mixer: AudioMixerState::default(),
            listener: AudioListenerState::default(),
            backend_kind,
            backend: Mutex::new(backend),
            next_voice_id: 1,
            active_voices: BTreeMap::new(),
            active_occlusion_states: BTreeMap::new(),
            cooldown_last_played_ms: BTreeMap::new(),
            processed_event_keys: BTreeSet::new(),
            telemetry: AudioTelemetry::default(),
            played_records: Vec::new(),
        }
    }

    /// 创建强制走 `NullAudioBackend` 的纯 CPU 无头服务实例。
    #[must_use]
    pub fn headless() -> Self {
        Self::new(AudioServiceConfig::headless())
    }

    /// 根据命令行参数（支持 `--audio-driver=null`）创建 `AudioService`。
    #[must_use]
    pub fn from_cli_args<I, S>(args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        Self::new(AudioServiceConfig::default().with_cli_args(args))
    }

    /// 返回当前实际挂载的底层后端种类。
    #[must_use]
    pub const fn backend_kind(&self) -> AudioBackendKind {
        self.backend_kind
    }

    /// 返回当前是否运行在零硬件 `NullAudioBackend` 上。
    #[must_use]
    pub const fn is_null_backend(&self) -> bool {
        matches!(self.backend_kind, AudioBackendKind::Null)
    }

    /// 返回只读全局混音状态。
    #[must_use]
    pub const fn mixer(&self) -> &AudioMixerState {
        &self.mixer
    }

    /// 设置主音量并同步到底层后端。
    pub fn set_master_volume(&mut self, volume: f32) {
        if !volume.is_finite() {
            self.telemetry.record_sanitized_input();
        }
        self.mixer.set_master_volume(volume);
        let effective = if self.mixer.muted {
            0.0
        } else {
            self.mixer.master_volume
        };
        if let Ok(mut guard) = self.backend.lock() {
            guard.set_master_volume(effective);
        }
    }

    /// 设置音效音量。
    pub fn set_sfx_volume(&mut self, volume: f32) {
        if !volume.is_finite() {
            self.telemetry.record_sanitized_input();
        }
        self.mixer.set_sfx_volume(volume);
    }

    /// 切换静音状态并同步到底层后端。
    pub fn toggle_mute(&mut self) -> bool {
        let muted = self.mixer.toggle_mute();
        let effective = if muted { 0.0 } else { self.mixer.master_volume };
        if let Ok(mut guard) = self.backend.lock() {
            guard.set_master_volume(effective);
        }
        muted
    }

    /// 返回当前 3D 听众状态。
    #[must_use]
    pub const fn listener(&self) -> AudioListenerState {
        self.listener
    }

    /// Updates 3D listener state, ignoring and counting non-finite vectors.
    pub fn set_listener(&mut self, listener: AudioListenerState) {
        if listener.position.is_finite() && listener.forward.is_finite() && listener.up.is_finite()
        {
            self.listener = listener;
        } else {
            self.telemetry.record_malformed_spatial();
        }
    }

    /// 查询指定语义总线的当前策略。
    #[must_use]
    pub fn bus_policy(&self, bus: AudioBus) -> AudioBusPolicy {
        self.config
            .bus_policies
            .get(&bus)
            .copied()
            .unwrap_or_else(|| bus.default_policy())
    }

    /// 更新指定语义总线策略并同步音量到底层后端。
    pub fn set_bus_policy(&mut self, bus: AudioBus, policy: AudioBusPolicy) {
        if !policy.volume.is_finite()
            || !policy.pitch_jitter_ratio.is_finite()
            || policy.max_polyphony == 0
        {
            self.telemetry.record_sanitized_input();
        }
        let clean = policy.sanitized();
        self.config.bus_policies.insert(bus, clean);
        if let Ok(mut guard) = self.backend.lock() {
            guard.set_bus_volume(bus, clean.volume);
        }
    }

    /// 返回结构化无头遥测统计。
    #[must_use]
    pub const fn telemetry(&self) -> &AudioTelemetry {
        &self.telemetry
    }

    /// 返回已播放记录切片（供无头断言验证路由、音高抖动与增益）。
    #[must_use]
    pub fn played_records(&self) -> &[PlayedAudioRecord] {
        &self.played_records
    }

    /// 清空已播放记录缓存（不影响活跃声部与遥测计数）。
    pub fn clear_played_records(&mut self) {
        self.played_records.clear();
    }

    /// 返回当前所有语义总线上的活跃声部总数。
    #[must_use]
    pub fn active_voices(&self) -> usize {
        self.active_voices.len()
    }

    /// 返回指定语义总线当前活跃声部数。
    #[must_use]
    pub fn active_voices_on(&self, bus: AudioBus) -> usize {
        self.active_voices
            .values()
            .filter(|entry| entry.bus == bus)
            .count()
    }

    /// 返回当前冷却节流表中的条目数（供 PIE 零残留验证断言）。
    #[must_use]
    pub fn cooldown_entry_count(&self) -> usize {
        self.cooldown_last_played_ms.len()
    }

    /// 返回当前 `sim_tick` 幂等去重表中的条目数（供 PIE 零残留验证断言）。
    #[must_use]
    pub fn processed_event_key_count(&self) -> usize {
        self.processed_event_keys.len()
    }

    /// 独立清零冷却节流表（不影响正在播放的声部）。
    pub fn clear_cooldowns(&mut self) {
        self.cooldown_last_played_ms.clear();
    }

    /// 独立清零 `sim_tick` 幂等事件去重表。
    pub fn clear_processed_event_keys(&mut self) {
        self.processed_event_keys.clear();
    }

    /// Returns the number of active per-voice occlusion entries currently tracked.
    #[must_use]
    pub fn active_occlusion_count(&self) -> usize {
        self.active_occlusion_states.len()
    }

    /// Queries the active occlusion state for a playing voice, if tracked.
    #[must_use]
    pub fn voice_occlusion(&self, voice_id: u64) -> Option<AudioOcclusionState> {
        self.active_occlusion_states.get(&voice_id).copied()
    }

    /// Updates data-driven occlusion state for an active voice and mirrors it to telemetry/backend.
    pub fn set_voice_occlusion(
        &mut self,
        voice_id: u64,
        occlusion: AudioOcclusionParams,
    ) -> Option<AudioOcclusionState> {
        if !self.active_voices.contains_key(&voice_id) {
            return None;
        }
        if occlusion.has_malformed_params() {
            self.telemetry.record_sanitized_input();
        }
        let clean = occlusion.sanitized();
        let state = AudioOcclusionState {
            occlusion_factor: clean.occlusion,
            occlusion_gain: clean.evaluate_gain_scale(),
            suggested_lpf_cutoff_hz: clean.evaluate_lpf_cutoff_hz(),
        };
        self.active_occlusion_states.insert(voice_id, state);
        self.telemetry
            .record_occlusion(state.occlusion_factor, state.suggested_lpf_cutoff_hz);
        if let Ok(mut guard) = self.backend.lock() {
            guard.set_voice_occlusion(
                voice_id,
                state.occlusion_factor,
                state.suggested_lpf_cutoff_hz,
            );
        }
        Some(state)
    }

    /// Returns whether runtime state is PIE-clean (zero voices, occlusion, cooldowns, dedup keys).
    #[must_use]
    pub fn is_pie_clean(&self) -> bool {
        self.active_voices.is_empty()
            && self.active_occlusion_states.is_empty()
            && self.cooldown_last_played_ms.is_empty()
            && self.processed_event_keys.is_empty()
    }

    /// 捕获进入 PIE 前的可恢复音频服务快照（供 Wave-2c 装配 PIE 零泄漏回滚）。
    #[must_use]
    pub fn capture_pie_snapshot(&self) -> AudioPieSnapshot {
        AudioPieSnapshot {
            mixer: self.mixer,
            listener: self.listener,
            rng_state: self.rng.state(),
            bus_policies: self.config.bus_policies.clone(),
        }
    }

    /// 执行 PIE 退出零残留清场：`stop_all`（清声部/冷却表/去重表并递增 `stop_all_count`）+ 清空播放记录缓冲。
    pub fn reset_pie_runtime(&mut self) {
        self.stop_all();
        self.clear_played_records();
    }

    /// 退出 PIE 并无损还原编辑态音频快照（含混音音量、听众位姿、受控 RNG 与总线策略）。
    pub fn restore_pie_snapshot(&mut self, snapshot: &AudioPieSnapshot) {
        self.reset_pie_runtime();
        self.mixer = snapshot.mixer;
        self.listener = snapshot.listener;
        self.rng = DeterministicRng::new(snapshot.rng_state);
        self.config.bus_policies = snapshot.bus_policies.clone();

        let effective_master = if self.mixer.muted {
            0.0
        } else {
            self.mixer.master_volume.clamp(0.0, 1.0)
        };
        if let Ok(mut guard) = self.backend.lock() {
            guard.set_master_volume(effective_master);
            for (&bus, policy) in &self.config.bus_policies {
                guard.set_bus_volume(bus, policy.volume);
            }
        }
    }

    /// 返回内部 `synth.rs` 占位合成器只读引用。
    #[must_use]
    pub const fn synth(&self) -> &ProceduralSynth {
        &self.synth
    }

    /// 按确定性 `sim_tick` 回收已播放完毕的非循环声部。
    pub fn advance_sim_tick(&mut self, sim_tick: u64) {
        let now_ms = self.sim_tick_to_ms(sim_tick);
        self.reap_expired_voices(now_ms);
    }

    /// 通过统一门面播放一段 `synth.rs` 占位合成器配方。
    pub fn play_synth_patch(
        &mut self,
        cue_id: impl Into<String>,
        bus: AudioBus,
        patch: SfxPatch,
        sim_tick: u64,
    ) -> Result<AudioPlayOutcome, AudioError> {
        self.play(AudioPlayRequest::procedural(cue_id, bus, patch), sim_tick)
    }

    /// 执行一条音频播放请求，按序通过循环格式检查、增益/静音检查、3D 早剔除、冷却去重、同组淡出抢占与受控 RNG 音高抖动护栏。
    pub fn play(
        &mut self,
        request: AudioPlayRequest,
        sim_tick: u64,
    ) -> Result<AudioPlayOutcome, AudioError> {
        let now_ms = self.sim_tick_to_ms(sim_tick);
        self.reap_expired_voices(now_ms);

        // 1. 无缝循环格式硬护栏（仅允许 OGG / WAV / 程序化波形）。
        let format = request.source.format();
        if request.loop_config.enabled && !format.supports_seamless_loop() {
            self.telemetry.unsupported_loop_format_count = self
                .telemetry
                .unsupported_loop_format_count
                .saturating_add(1);
            return Err(AudioError::UnsupportedLoopFormat {
                format: format.as_str(),
            });
        }

        // 2. Reject non-finite or non-positive gain/pitch with structured counting.
        if !request.volume.is_finite()
            || request.volume <= 0.0
            || !request.pitch.is_finite()
            || request.pitch <= 0.0
        {
            self.telemetry.invalid_gain_count = self.telemetry.invalid_gain_count.saturating_add(1);
            if !request.volume.is_finite() || !request.pitch.is_finite() {
                self.telemetry.record_sanitized_input();
            }
            return Ok(AudioPlayOutcome::Skipped(AudioRejectionReason::InvalidGain));
        }

        let policy = self.bus_policy(request.bus);
        let base_gain = self.compute_bus_effective_gain(request.bus, policy, request.volume);
        if base_gain <= 0.0 {
            return Ok(AudioPlayOutcome::Skipped(AudioRejectionReason::Muted));
        }

        // 3. 3D spatial distance and data-driven occlusion attenuation with early culling.
        if request
            .occlusion
            .is_some_and(|occ| occ.has_malformed_params())
        {
            self.telemetry.record_sanitized_input();
        }
        let (spatial_gain, occlusion_state) = match request.spatial {
            Some(spatial) => {
                if spatial.has_malformed_params() || !self.listener.position.is_finite() {
                    self.telemetry.record_malformed_spatial();
                }
                let Some(clean_spatial) = spatial.sanitized() else {
                    self.telemetry.culled_by_distance =
                        self.telemetry.culled_by_distance.saturating_add(1);
                    return Ok(AudioPlayOutcome::Skipped(
                        AudioRejectionReason::CulledByDistance,
                    ));
                };
                let Some(eval) = evaluate_spatial_gain(
                    &clean_spatial,
                    self.listener.position,
                    request.occlusion,
                ) else {
                    self.telemetry.culled_by_distance =
                        self.telemetry.culled_by_distance.saturating_add(1);
                    return Ok(AudioPlayOutcome::Skipped(
                        AudioRejectionReason::CulledByDistance,
                    ));
                };
                let state = request.occlusion.map(|_| AudioOcclusionState {
                    occlusion_factor: eval.occlusion_factor,
                    occlusion_gain: eval.occlusion_gain,
                    suggested_lpf_cutoff_hz: eval.suggested_lpf_cutoff_hz,
                });
                (eval.combined_gain, state)
            }
            None => match request.occlusion {
                Some(occ) => {
                    let clean = occ.sanitized();
                    let occ_gain = clean.evaluate_gain_scale();
                    let lpf_hz = clean.evaluate_lpf_cutoff_hz();
                    (
                        occ_gain,
                        Some(AudioOcclusionState {
                            occlusion_factor: clean.occlusion,
                            occlusion_gain: occ_gain,
                            suggested_lpf_cutoff_hz: lpf_hz,
                        }),
                    )
                }
                None => (1.0, None),
            },
        };
        let occlusion_factor = occlusion_state.map_or(0.0, |state| state.occlusion_factor);
        let suggested_lpf_cutoff_hz = match occlusion_state {
            Some(state) => state.suggested_lpf_cutoff_hz,
            None => DEFAULT_UNOCCLUDED_LPF_CUTOFF_HZ,
        };
        let effective_gain = (base_gain * spatial_gain).clamp(0.0, 1.0);
        if effective_gain <= 0.0 {
            self.telemetry.culled_by_distance = self.telemetry.culled_by_distance.saturating_add(1);
            return Ok(AudioPlayOutcome::Skipped(
                AudioRejectionReason::CulledByDistance,
            ));
        }

        // 4. 30-60ms 同类音效确定性冷却去重。
        if policy.cooldown_ms > 0
            && let Some(&last_ms) = self
                .cooldown_last_played_ms
                .get(&(request.bus, request.cue_id.clone()))
            && now_ms.saturating_sub(last_ms) < u64::from(policy.cooldown_ms)
        {
            self.telemetry.dropped_by_cooldown =
                self.telemetry.dropped_by_cooldown.saturating_add(1);
            return Ok(AudioPlayOutcome::Skipped(AudioRejectionReason::Cooldown));
        }

        // 5. 同 Cue 并发上限与同总线 max_polyphony 淡出抢占（严禁低优先级抢占高优先级总线）。
        self.enforce_polyphony_guardrails(request.bus, &request.cue_id, policy);

        // 6. 受控 DeterministicRng 音高微抖动。
        let jitter = if request.apply_pitch_jitter && policy.pitch_jitter_ratio > 0.0 {
            self.rng
                .range_f32(-policy.pitch_jitter_ratio, policy.pitch_jitter_ratio)
        } else {
            0.0
        };
        let effective_pitch = (request.pitch * (1.0 + jitter)).clamp(0.25, 4.0);

        // 7. 静态 (<5s) / 流式 (>10s) 路由与 synth.rs 占位合成器统一渲染。
        let routing = request.source.resolve_routing(request.bus);
        if request
            .duration_override_secs
            .is_some_and(|d| !d.is_finite() || d <= 0.0)
        {
            self.telemetry.record_sanitized_input();
        }
        let duration_secs = request
            .duration_override_secs
            .filter(|d| d.is_finite() && *d > 0.0)
            .or_else(|| request.source.estimated_duration_secs());
        let (pcm, file_path, from_synth, rendered_samples) = match request.source {
            AudioSource::Procedural(ref patch) => {
                let rendered = self.synth.render_patch(patch, 1.0);
                if rendered.is_empty() {
                    self.telemetry.invalid_gain_count =
                        self.telemetry.invalid_gain_count.saturating_add(1);
                    return Ok(AudioPlayOutcome::Skipped(AudioRejectionReason::InvalidGain));
                }
                let len = rendered.len();
                (
                    Some((rendered, self.synth.sample_rate_hz())),
                    None,
                    true,
                    len,
                )
            }
            AudioSource::PcmBuffer {
                mut samples,
                sample_rate_hz,
            } => {
                if samples.is_empty() {
                    self.telemetry.invalid_gain_count =
                        self.telemetry.invalid_gain_count.saturating_add(1);
                    return Ok(AudioPlayOutcome::Skipped(AudioRejectionReason::InvalidGain));
                }
                let mut non_finite_count = 0_u64;
                for sample in &mut samples {
                    if !sample.is_finite() {
                        *sample = 0.0;
                        non_finite_count = non_finite_count.saturating_add(1);
                    } else {
                        *sample = sample.clamp(-1.0, 1.0);
                    }
                }
                self.telemetry
                    .record_sanitized_pcm_samples(non_finite_count);
                let len = samples.len();
                (Some((samples, sample_rate_hz)), None, false, len)
            }
            AudioSource::File { path, .. } => (None, Some(path), false, 0),
        };

        let voice_id = self.next_voice_id;
        self.next_voice_id = self.next_voice_id.saturating_add(1);

        let backend_params = BackendPlayParams {
            voice_id,
            bus: request.bus,
            routing,
            gain: effective_gain,
            pitch: effective_pitch,
            loop_config: request.loop_config,
            pcm,
            file_path,
            occlusion_factor,
            suggested_lpf_cutoff_hz,
        };

        if let Ok(mut guard) = self.backend.lock() {
            guard.play(backend_params)?;
        }

        let expires_at_ms = if request.loop_config.enabled {
            None
        } else {
            let secs = duration_secs.unwrap_or(0.5);
            let dur_ms = ((f64::from(secs) / f64::from(effective_pitch)) * 1000.0)
                .ceil()
                .max(1.0) as u64;
            Some(now_ms.saturating_add(dur_ms))
        };

        self.active_voices.insert(
            voice_id,
            ActiveVoiceEntry {
                voice_id,
                cue_id: request.cue_id.clone(),
                bus: request.bus,
                started_at_ms: now_ms,
                expires_at_ms,
            },
        );
        if let Some(state) = occlusion_state {
            self.active_occlusion_states.insert(voice_id, state);
            self.telemetry
                .record_occlusion(state.occlusion_factor, state.suggested_lpf_cutoff_hz);
        }
        self.cooldown_last_played_ms
            .insert((request.bus, request.cue_id.clone()), now_ms);
        while self.cooldown_last_played_ms.len() > MAX_COOLDOWN_ENTRIES {
            if let Some(oldest_key) = self.cooldown_last_played_ms.keys().next().cloned() {
                self.cooldown_last_played_ms.remove(&oldest_key);
            } else {
                break;
            }
        }

        let active_on_bus = self.active_voices_on(request.bus);
        self.telemetry
            .record_play(request.bus, routing, from_synth, active_on_bus);
        self.played_records.push(PlayedAudioRecord {
            voice_id,
            cue_id: request.cue_id,
            bus: request.bus,
            routing,
            effective_gain,
            effective_pitch,
            looping: request.loop_config.enabled,
            sim_tick,
            from_synth,
            rendered_samples,
            occlusion_factor,
            suggested_lpf_cutoff_hz,
        });

        Ok(AudioPlayOutcome::Played(AudioPlaybackHandle {
            voice_id,
            bus: request.bus,
            routing,
            effective_gain,
            effective_pitch,
            occlusion_factor,
            suggested_lpf_cutoff_hz,
        }))
    }

    /// 消费单条来自 `FixedUpdate` 的带 `sim_tick` 幂等音频事件（重复 `(sim_tick, event_seq)` 自动去重）。
    pub fn consume_command_event(
        &mut self,
        event: AudioCommandEvent,
    ) -> Result<Option<AudioPlayOutcome>, AudioError> {
        let key = (event.sim_tick, event.event_seq);
        if self.processed_event_keys.contains(&key) {
            self.telemetry.dropped_by_sim_tick_dedup =
                self.telemetry.dropped_by_sim_tick_dedup.saturating_add(1);
            return Ok(Some(AudioPlayOutcome::Skipped(
                AudioRejectionReason::DuplicateSimTick,
            )));
        }
        self.record_processed_event_key(key);

        match event.command {
            AudioCommand::Play(request) => self.play(request, event.sim_tick).map(Some),
            AudioCommand::StopVoice(voice_id) => {
                self.stop_voice(voice_id);
                Ok(None)
            }
            AudioCommand::StopBus(bus) => {
                self.stop_bus(bus);
                Ok(None)
            }
            AudioCommand::StopAll => {
                self.stop_all();
                Ok(None)
            }
            AudioCommand::SetListener(listener) => {
                self.set_listener(listener);
                Ok(None)
            }
            AudioCommand::SetVoiceOcclusion {
                voice_id,
                occlusion,
            } => {
                let _ = self.set_voice_occlusion(voice_id, occlusion);
                Ok(None)
            }
        }
    }

    /// 批量按确定性顺序消费 `FixedUpdate` 发射的音频事件切片（供 `Update` 阶段调用）。
    pub fn consume_event_slice(
        &mut self,
        events: &[AudioCommandEvent],
    ) -> Vec<Result<Option<AudioPlayOutcome>, AudioError>> {
        let mut results = Vec::with_capacity(events.len());
        for event in events {
            results.push(self.consume_command_event(event.clone()));
        }
        results
    }

    /// 淡出并停止单个活跃声部。
    pub fn stop_voice(&mut self, voice_id: u64) {
        self.active_occlusion_states.remove(&voice_id);
        if let Some(entry) = self.active_voices.remove(&voice_id) {
            let fade_ms = self.bus_policy(entry.bus).fade_out_ms;
            self.telemetry.last_fade_out_ms = Some(fade_ms);
            if let Ok(mut guard) = self.backend.lock() {
                guard.stop_voice(voice_id, fade_ms);
            }
        }
    }

    /// 淡出并停止指定语义总线上的全部活跃声部。
    pub fn stop_bus(&mut self, bus: AudioBus) {
        let fade_ms = self.bus_policy(bus).fade_out_ms;
        self.active_voices.retain(|_, entry| entry.bus != bus);
        self.active_occlusion_states
            .retain(|voice_id, _| self.active_voices.contains_key(voice_id));
        self.telemetry.last_fade_out_ms = Some(fade_ms);
        if let Ok(mut guard) = self.backend.lock() {
            guard.stop_bus(bus, fade_ms);
        }
    }

    /// Stops all voices and clears occlusion states, cooldowns, and dedup keys (for PIE exit).
    pub fn stop_all(&mut self) {
        let fade_ms = self.config.stop_all_fade_out_ms;
        self.active_voices.clear();
        self.active_occlusion_states.clear();
        self.cooldown_last_played_ms.clear();
        self.processed_event_keys.clear();
        self.telemetry.stop_all_count = self.telemetry.stop_all_count.saturating_add(1);
        self.telemetry.last_fade_out_ms = Some(fade_ms);
        self.telemetry.clear_occlusion_probe();
        if let Ok(mut guard) = self.backend.lock() {
            guard.stop_all(fade_ms);
        }
    }

    fn sim_tick_to_ms(&self, sim_tick: u64) -> u64 {
        let ms_per_tick = f64::from(self.config.fixed_dt_secs) * 1000.0;
        ((sim_tick as f64) * ms_per_tick).round().max(0.0) as u64
    }

    fn compute_bus_effective_gain(
        &self,
        bus: AudioBus,
        policy: AudioBusPolicy,
        request_volume: f32,
    ) -> f32 {
        if self.mixer.muted {
            return 0.0;
        }
        let sfx_scale = match bus {
            AudioBus::BgmAmbience => 1.0,
            AudioBus::WorldSfx | AudioBus::PlayerCritical | AudioBus::Ui => {
                self.mixer.sfx_volume.clamp(0.0, 1.0)
            }
        };
        (self.mixer.master_volume.clamp(0.0, 1.0)
            * sfx_scale
            * policy.volume.clamp(0.0, 1.0)
            * request_volume.clamp(0.0, 1.0))
        .clamp(0.0, 1.0)
    }

    fn reap_expired_voices(&mut self, now_ms: u64) {
        self.active_voices
            .retain(|_, entry| match entry.expires_at_ms {
                Some(end_ms) => now_ms < end_ms,
                None => true,
            });
        self.active_occlusion_states
            .retain(|voice_id, _| self.active_voices.contains_key(voice_id));
    }

    fn enforce_polyphony_guardrails(
        &mut self,
        bus: AudioBus,
        cue_id: &str,
        policy: AudioBusPolicy,
    ) {
        // 先检查同 Cue 并发上限，超限时淡出抢占最旧的同 Cue 声部。
        while self.active_same_cue_count(bus, cue_id) >= policy.max_same_cue {
            let Some(victim_id) = self.oldest_voice_id_matching(bus, Some(cue_id)) else {
                break;
            };
            self.steal_voice(victim_id, policy.fade_out_ms);
        }

        // 再检查同语义总线 max_polyphony 上限，超限时淡出抢占同总线最旧声部（绝不跨总线抢占高优总线）。
        while self.active_voices_on(bus) >= policy.max_polyphony {
            let Some(victim_id) = self.oldest_voice_id_matching(bus, None) else {
                break;
            };
            self.steal_voice(victim_id, policy.fade_out_ms);
        }
    }

    fn active_same_cue_count(&self, bus: AudioBus, cue_id: &str) -> usize {
        self.active_voices
            .values()
            .filter(|entry| entry.bus == bus && entry.cue_id == cue_id)
            .count()
    }

    fn oldest_voice_id_matching(&self, bus: AudioBus, cue_filter: Option<&str>) -> Option<u64> {
        self.active_voices
            .values()
            .filter(|entry| {
                entry.bus == bus && cue_filter.is_none_or(|target| entry.cue_id == target)
            })
            .min_by_key(|entry| (entry.started_at_ms, entry.voice_id))
            .map(|entry| entry.voice_id)
    }

    fn steal_voice(&mut self, victim_id: u64, fade_out_ms: u32) {
        self.active_occlusion_states.remove(&victim_id);
        if let Some(entry) = self.active_voices.remove(&victim_id) {
            self.telemetry.record_steal(entry.bus, fade_out_ms);
            if let Ok(mut guard) = self.backend.lock() {
                guard.stop_voice(victim_id, fade_out_ms);
            }
        }
    }

    fn record_processed_event_key(&mut self, key: (u64, u32)) {
        self.processed_event_keys.insert(key);
        while self.processed_event_keys.len() > MAX_PROCESSED_EVENT_KEYS {
            if let Some(oldest) = self.processed_event_keys.first().copied() {
                self.processed_event_keys.remove(&oldest);
            } else {
                break;
            }
        }
    }
}

fn select_backend(config: &AudioServiceConfig) -> Box<dyn AudioServiceBackend> {
    match config.driver {
        AudioDriver::Null => Box::new(NullServiceBackend::new()),
        AudioDriver::KiraMock => try_create_kira_mock_backend(&config.dynamics)
            .unwrap_or_else(|_| Box::new(NullServiceBackend::new())),
        AudioDriver::Kira => try_create_kira_hardware_backend(&config.dynamics)
            .or_else(|_| try_create_kira_mock_backend(&config.dynamics))
            .unwrap_or_else(|_| Box::new(NullServiceBackend::new())),
        AudioDriver::Auto => {
            if is_headless_ci_environment() {
                Box::new(NullServiceBackend::new())
            } else {
                try_create_kira_hardware_backend(&config.dynamics)
                    .unwrap_or_else(|_| Box::new(NullServiceBackend::new()))
            }
        }
    }
}

/// 在 `Stage::Update` 统一消费 `FixedUpdate` 阶段写入 `EventBus<AudioCommandEvent>` 的系统。
#[derive(Debug, Default)]
pub struct AudioConsumeSystem;

impl System for AudioConsumeSystem {
    fn name(&self) -> &'static str {
        "unbound_engine_audio::consume_events"
    }

    fn run(&mut self, ctx: &mut SystemContext<'_>) {
        let events: Vec<AudioCommandEvent> = ctx
            .events
            .read::<AudioCommandEvent>()
            .into_iter()
            .cloned()
            .collect();
        let current_tick = ctx.time.tick;

        if let Some(service) = ctx.resources.get_mut::<AudioService>() {
            service.advance_sim_tick(current_tick);
            if !events.is_empty() {
                let _ = service.consume_event_slice(&events);
            }
        }
    }
}

/// 面向 `unbound_engine_core::EngineApp` 的音频子系统插件。
#[derive(Debug, Clone)]
pub struct AudioPlugin {
    config: AudioServiceConfig,
}

impl Default for AudioPlugin {
    fn default() -> Self {
        Self::new(AudioServiceConfig::default())
    }
}

impl AudioPlugin {
    /// 以指定配置构造音频插件。
    #[must_use]
    pub const fn new(config: AudioServiceConfig) -> Self {
        Self { config }
    }

    /// 构造强制使用 `NullAudioBackend` 的无头测试插件。
    #[must_use]
    pub fn headless() -> Self {
        Self::new(AudioServiceConfig::headless())
    }
}

impl Plugin for AudioPlugin {
    fn name(&self) -> &'static str {
        "unbound_engine_audio::AudioPlugin"
    }

    fn build(&self, app: &mut EngineApp) {
        app.register_event::<AudioCommandEvent>();
        app.insert_resource(AudioService::new(self.config.clone()));
        app.add_boxed_system(Stage::Update, 0, Box::new(AudioConsumeSystem));
    }
}
