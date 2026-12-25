//! 统一 `AudioService` 门面、4 条工程防爆音与确定性护栏，以及 `EngineApp` 集成插件。

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Mutex;

use unbound_engine_core::{
    Blake3Hasher, DeterministicRng, EngineApp, PieParticipant, Plugin, Stage, System,
    SystemContext, Vec3,
};

use crate::AudioMixerState;
use crate::backend::{
    AudioBackendKind, AudioError, AudioServiceBackend, BackendPlayParams, NullServiceBackend,
    try_create_kira_hardware_backend, try_create_kira_mock_backend,
};
use crate::bus::{AudioBus, AudioBusPolicy, MasterDynamicsConfig};
use crate::command::{
    AudioCommand, AudioCommandEvent, AudioListenerState, AudioOcclusionParams, AudioPlayRequest,
    AudioRouting, AudioSource, DEFAULT_UNOCCLUDED_LPF_CUTOFF_HZ,
    evaluate_multi_listener_spatial_gain,
};
use crate::is_headless_ci_environment;
use crate::priority_group::{
    PriorityGroupDecision, PriorityGroupPolicy, VoicePriorityGroupController,
};
use crate::reverb::{
    AudioObstacleSample, DEFAULT_OCCLUSION_ATTACK_SECS, DEFAULT_OCCLUSION_RELEASE_SECS,
    DEFAULT_REVERB_SMOOTHING_SECS, OcclusionSmoother, ReverbBlendResult, ReverbPresetParams,
    ReverbZone, ReverbZoneShape, ReverbZoneSmoother, aggregate_obstacles, evaluate_reverb_zones,
};
use crate::snapshot::{
    AudioBusBlendedState, AudioBusSnapshot, AudioBusSnapshotState, AudioSnapshotBlender,
};
use crate::spatial::{DopplerConfig, compute_doppler_pitch};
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

/// PIE 进入前捕获的音频服务可恢复状态快照（供 PIE 零泄漏清场与哈希精确还原）。
#[derive(Debug, Clone, PartialEq)]
pub struct AudioPieSnapshot {
    /// 编辑态全局混音状态。
    pub mixer: AudioMixerState,
    /// 编辑态主 3D 听众状态。
    pub listener: AudioListenerState,
    /// 编辑态次级 3D 听众表。
    pub secondary_listeners: BTreeMap<u32, AudioListenerState>,
    /// 编辑态受控 RNG 内部状态。
    pub rng_state: u64,
    /// 编辑态各语义总线策略。
    pub bus_policies: BTreeMap<AudioBus, AudioBusPolicy>,
    /// 编辑态单独静音的语义总线集合。
    pub muted_buses: BTreeSet<AudioBus>,
    /// 编辑态空间混响区注册表。
    pub reverb_zones: BTreeMap<u64, ReverbZone>,
    /// 编辑态默认回退混响参数。
    pub reverb_fallback: ReverbPresetParams,
    /// 编辑态当前平滑混响状态。
    pub reverb_state: ReverbPresetParams,
    /// 编辑态当前主导混响区标识。
    pub dominant_reverb_zone_id: Option<u64>,
    /// 编辑态混响平滑时间常数（秒）。
    pub reverb_smoothing_time_secs: f32,
    /// 编辑态下一个确定性声部编号。
    pub next_voice_id: u64,
    /// 编辑态最近一次推进的仿真刻。
    pub last_sim_tick: Option<u64>,
    /// 编辑态主听众瞬时速度向量。
    pub listener_velocity: Vec3,
    /// 编辑态多总线动态快照与平滑过渡器状态。
    pub snapshot_blender: AudioSnapshotBlender,
    /// 编辑态多普勒频移配置。
    pub doppler_config: DopplerConfig,
    /// 编辑态优先级语音组控制器（含已注册组策略）。
    pub priority_groups: VoicePriorityGroupController,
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
    secondary_listeners: BTreeMap<u32, AudioListenerState>,
    last_listener_position: Vec3,
    listener_velocity: Vec3,
    last_sim_tick: Option<u64>,
    muted_buses: BTreeSet<AudioBus>,
    reverb_zones: BTreeMap<u64, ReverbZone>,
    reverb_fallback: ReverbPresetParams,
    reverb_smoother: ReverbZoneSmoother,
    snapshot_blender: AudioSnapshotBlender,
    doppler_config: DopplerConfig,
    priority_groups: VoicePriorityGroupController,
    pie_snapshot: Option<AudioPieSnapshot>,
    synth: ProceduralSynth,
    rng: DeterministicRng,
    backend_kind: AudioBackendKind,
    backend: Mutex<Box<dyn AudioServiceBackend>>,
    next_voice_id: u64,
    active_voices: BTreeMap<u64, ActiveVoiceEntry>,
    active_occlusion_states: BTreeMap<u64, AudioOcclusionState>,
    active_occlusion_smoothers: BTreeMap<u64, (OcclusionSmoother, AudioOcclusionParams)>,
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
        let mut snapshot_blender = AudioSnapshotBlender::new();
        for bus in AudioBus::ALL {
            if let Some(policy) = config.bus_policies.get(&bus) {
                snapshot_blender.set_baseline_bus_state(
                    bus,
                    AudioBusSnapshotState::new(
                        policy.volume,
                        false,
                        DEFAULT_UNOCCLUDED_LPF_CUTOFF_HZ,
                    ),
                );
            }
        }

        Self {
            synth: ProceduralSynth::new(config.sample_rate_hz),
            rng: DeterministicRng::new(config.rng_seed),
            config,
            mixer: AudioMixerState::default(),
            listener: AudioListenerState::default(),
            secondary_listeners: BTreeMap::new(),
            last_listener_position: Vec3::ZERO,
            listener_velocity: Vec3::ZERO,
            last_sim_tick: None,
            muted_buses: BTreeSet::new(),
            reverb_zones: BTreeMap::new(),
            reverb_fallback: ReverbPresetParams::dry(),
            reverb_smoother: ReverbZoneSmoother::new(
                ReverbPresetParams::dry(),
                DEFAULT_REVERB_SMOOTHING_SECS,
            ),
            snapshot_blender,
            doppler_config: DopplerConfig::default(),
            priority_groups: VoicePriorityGroupController::new(),
            pie_snapshot: None,
            backend_kind,
            backend: Mutex::new(backend),
            next_voice_id: 1,
            active_voices: BTreeMap::new(),
            active_occlusion_states: BTreeMap::new(),
            active_occlusion_smoothers: BTreeMap::new(),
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

    /// 更新主 3D 听众状态；过滤非有限向量并正交修复退化朝向，统计畸形输入。
    pub fn set_listener(&mut self, listener: AudioListenerState) {
        if !listener.position.is_finite()
            || !listener.forward.is_finite()
            || !listener.up.is_finite()
        {
            self.telemetry.record_malformed_spatial();
            return;
        }
        if listener.is_valid() {
            self.listener = listener;
        } else if let Some(clean) = listener.sanitized() {
            self.telemetry.record_malformed_spatial();
            self.listener = clean;
        } else {
            self.telemetry.record_malformed_spatial();
        }
    }

    /// 返回主听众最近一次固定步长推进计算出的确定性移动速度（米/秒，零 NaN/±Inf）。
    #[must_use]
    pub const fn listener_velocity(&self) -> Vec3 {
        self.listener_velocity
    }

    /// 新增或更新次级 3D 听众（`listener_id == 0` 自动路由至主听众）。
    pub fn set_secondary_listener(&mut self, listener_id: u32, listener: AudioListenerState) {
        if listener_id == 0 {
            self.set_listener(listener);
            return;
        }
        if !listener.position.is_finite()
            || !listener.forward.is_finite()
            || !listener.up.is_finite()
        {
            self.telemetry.record_malformed_spatial();
            return;
        }
        if listener.is_valid() {
            self.secondary_listeners.insert(listener_id, listener);
        } else if let Some(clean) = listener.sanitized() {
            self.telemetry.record_malformed_spatial();
            self.secondary_listeners.insert(listener_id, clean);
        } else {
            self.telemetry.record_malformed_spatial();
        }
    }

    /// 移除指定次级 3D 听众。
    pub fn remove_secondary_listener(&mut self, listener_id: u32) -> bool {
        self.secondary_listeners.remove(&listener_id).is_some()
    }

    /// 清空全部次级 3D 听众（保留主听众）。
    pub fn clear_secondary_listeners(&mut self) {
        self.secondary_listeners.clear();
    }

    /// 返回当前注册的听众总数（含主听众，至少为 `1`）。
    #[must_use]
    pub fn listener_count(&self) -> usize {
        1 + self.secondary_listeners.len()
    }

    /// 返回次级听众只读映射。
    #[must_use]
    pub const fn secondary_listeners(&self) -> &BTreeMap<u32, AudioListenerState> {
        &self.secondary_listeners
    }

    /// 单独静音或取消静音指定语义总线并同步到底层后端。
    pub fn set_bus_muted(&mut self, bus: AudioBus, muted: bool) {
        if muted {
            self.muted_buses.insert(bus);
        } else {
            self.muted_buses.remove(&bus);
        }
        let target_gain = if muted {
            0.0
        } else {
            self.bus_policy(bus).volume
        };
        if let Ok(mut guard) = self.backend.lock() {
            guard.set_bus_volume(bus, target_gain);
        }
    }

    /// 查询指定语义总线是否被单独静音。
    #[must_use]
    pub fn is_bus_muted(&self, bus: AudioBus) -> bool {
        self.muted_buses.contains(&bus)
    }

    /// 新增或更新空间混响区；若参数畸形则记录遥测并在几何体有效时清洗注册。
    pub fn upsert_reverb_zone(&mut self, mut zone: ReverbZone) -> bool {
        if zone.has_malformed_params() {
            self.telemetry.record_sanitized_input();
        }
        if zone.shape.has_malformed_params() {
            return false;
        }
        zone.params = zone.params.sanitized();
        self.reverb_zones.insert(zone.zone_id, zone);
        true
    }

    /// 移除指定空间混响区。
    pub fn remove_reverb_zone(&mut self, zone_id: u64) -> bool {
        self.reverb_zones.remove(&zone_id).is_some()
    }

    /// 清空所有空间混响区。
    pub fn clear_reverb_zones(&mut self) {
        self.reverb_zones.clear();
    }

    /// 返回已注册空间混响区数量。
    #[must_use]
    pub fn reverb_zone_count(&self) -> usize {
        self.reverb_zones.len()
    }

    /// 返回当前平滑后的空间混响声学参数。
    #[must_use]
    pub const fn reverb_state(&self) -> ReverbPresetParams {
        self.reverb_smoother.current()
    }

    /// 返回当前主导空间混响区标识。
    #[must_use]
    pub const fn dominant_reverb_zone_id(&self) -> Option<u64> {
        self.reverb_smoother.dominant_zone_id()
    }

    /// 设置混响区时间平滑过渡常数（秒）。
    pub fn set_reverb_smoothing_time_secs(&mut self, secs: f32) {
        if !secs.is_finite() || secs < 0.0 {
            self.telemetry.record_sanitized_input();
        }
        self.reverb_smoother.set_smoothing_time_secs(secs);
    }

    /// 在指定世界坐标处瞬时评估多混响区优先级混合结果（不推进平滑器）。
    #[must_use]
    pub fn evaluate_reverb_at(&self, position: Vec3) -> ReverbBlendResult {
        evaluate_reverb_zones(self.reverb_zones.values(), position, self.reverb_fallback)
    }

    /// 注册或覆盖命名多总线动态快照（畸形参数零 panic 清洗并计入遥测）。
    pub fn register_bus_snapshot(&mut self, snapshot: AudioBusSnapshot) -> bool {
        if snapshot.has_malformed_params() {
            self.telemetry.record_sanitized_input();
        }
        let ok = self.snapshot_blender.register_snapshot(snapshot);
        if ok && !self.snapshot_blender.is_transitioning() {
            self.sync_snapshot_bus_volumes_to_backend();
        }
        ok
    }

    /// 注销命名多总线动态快照。
    pub fn remove_bus_snapshot(&mut self, name: &str) -> bool {
        let removed = self.snapshot_blender.remove_snapshot(name);
        if removed {
            self.sync_snapshot_bus_volumes_to_backend();
        }
        removed
    }

    /// 激活命名多总线动态快照并启动固定步长平滑过渡（高优先级自动覆盖低优先级）。
    pub fn activate_bus_snapshot(&mut self, name: &str, transition_secs: f32) -> bool {
        if !transition_secs.is_finite() || transition_secs < 0.0 {
            self.telemetry.record_sanitized_input();
        }
        let activated = self
            .snapshot_blender
            .activate_snapshot(name, transition_secs);
        if activated && !self.snapshot_blender.is_transitioning() {
            self.sync_snapshot_bus_volumes_to_backend();
        }
        activated
    }

    /// 停用命名多总线动态快照并向次高优先级快照或默认基线平滑过渡。
    pub fn deactivate_bus_snapshot(&mut self, name: &str, transition_secs: f32) -> bool {
        if !transition_secs.is_finite() || transition_secs < 0.0 {
            self.telemetry.record_sanitized_input();
        }
        let deactivated = self
            .snapshot_blender
            .deactivate_snapshot(name, transition_secs);
        if deactivated && !self.snapshot_blender.is_transitioning() {
            self.sync_snapshot_bus_volumes_to_backend();
        }
        deactivated
    }

    /// 停用所有激活快照并平滑淡回默认基线状态。
    pub fn clear_bus_snapshots(&mut self, transition_secs: f32) {
        if !transition_secs.is_finite() || transition_secs < 0.0 {
            self.telemetry.record_sanitized_input();
        }
        self.snapshot_blender
            .clear_active_snapshots(transition_secs);
        if !self.snapshot_blender.is_transitioning() {
            self.sync_snapshot_bus_volumes_to_backend();
        }
    }

    /// 返回当前占主导地位的多总线快照名称。
    #[must_use]
    pub fn active_bus_snapshot_name(&self) -> Option<&str> {
        self.snapshot_blender.active_snapshot_name()
    }

    /// 返回当前多总线快照是否处于平滑过渡中。
    #[must_use]
    pub const fn is_bus_snapshot_transitioning(&self) -> bool {
        self.snapshot_blender.is_transitioning()
    }

    /// 查询指定语义总线经快照平滑插值后的当前生效状态。
    #[must_use]
    pub fn bus_snapshot_state(&self, bus: AudioBus) -> AudioBusBlendedState {
        self.snapshot_blender.current_bus_state(bus)
    }

    /// 返回多总线快照过渡器只读引用。
    #[must_use]
    pub const fn snapshot_blender(&self) -> &AudioSnapshotBlender {
        &self.snapshot_blender
    }

    /// 返回多总线快照与平滑过渡状态的 64 位 FNV-1a 确定性哈希。
    #[must_use]
    pub fn snapshot_state_hash(&self) -> u64 {
        self.snapshot_blender.state_hash()
    }

    /// 返回当前多普勒频移配置。
    #[must_use]
    pub const fn doppler_config(&self) -> DopplerConfig {
        self.doppler_config
    }

    /// 更新多普勒频移配置（畸形参数自动零 panic 清洗并计入遥测）。
    pub fn set_doppler_config(&mut self, config: DopplerConfig) {
        if config.has_malformed_params() {
            self.telemetry.record_sanitized_input();
        }
        self.doppler_config = config.sanitized();
    }

    /// 注册或覆盖优先级语音组策略（空组名返回 `false`，畸形参数自动清洗并计入遥测）。
    pub fn register_priority_group(&mut self, policy: PriorityGroupPolicy) -> bool {
        if policy.has_malformed_params() {
            self.telemetry.record_sanitized_input();
        }
        self.priority_groups.register_group(policy)
    }

    /// 移除已注册的优先级语音组。
    pub fn remove_priority_group(&mut self, name: &str) -> bool {
        self.priority_groups.remove_group(name)
    }

    /// 查询指定优先级语音组策略。
    #[must_use]
    pub fn priority_group_policy(&self, name: &str) -> Option<&PriorityGroupPolicy> {
        self.priority_groups.policy(name)
    }

    /// 返回指定优先级语音组当前的活跃声部数。
    #[must_use]
    pub fn active_voices_in_group(&self, name: &str) -> usize {
        self.priority_groups.active_voices_in_group(name)
    }

    /// 返回优先级语音组控制器只读引用。
    #[must_use]
    pub const fn priority_group_controller(&self) -> &VoicePriorityGroupController {
        &self.priority_groups
    }

    /// 返回优先级语音组状态的 64 位 FNV-1a 确定性哈希。
    #[must_use]
    pub fn priority_group_state_hash(&self) -> u64 {
        self.priority_groups.state_hash_u64()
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
        self.snapshot_blender.set_baseline_bus_state(
            bus,
            AudioBusSnapshotState::new(
                clean.volume,
                self.muted_buses.contains(&bus),
                DEFAULT_UNOCCLUDED_LPF_CUTOFF_HZ,
            ),
        );
        let backend_gain = if self.muted_buses.contains(&bus) {
            0.0
        } else {
            clean.volume
        };
        if let Ok(mut guard) = self.backend.lock() {
            guard.set_bus_volume(bus, backend_gain);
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
        self.priority_groups.clear_cooldowns();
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
        if let Some((smoother, params)) = self.active_occlusion_smoothers.get_mut(&voice_id) {
            smoother.snap(clean.occlusion, 0.0);
            *params = clean;
        }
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

    /// 基于多障碍物遮挡/阻挡采样更新活跃声部的平滑滤波目标（在后续 `advance_sim_tick` 期间平滑收敛）。
    pub fn set_voice_obstacles(
        &mut self,
        voice_id: u64,
        obstacles: &[AudioObstacleSample],
        base_params: Option<AudioOcclusionParams>,
    ) -> Option<AudioOcclusionState> {
        if !self.active_voices.contains_key(&voice_id) {
            return None;
        }
        if obstacles
            .iter()
            .any(AudioObstacleSample::has_malformed_params)
        {
            self.telemetry.record_sanitized_input();
        }
        if base_params.is_some_and(|p| p.has_malformed_params()) {
            self.telemetry.record_sanitized_input();
        }
        let aggregated = aggregate_obstacles(obstacles);
        let initial_occ = self
            .active_occlusion_states
            .get(&voice_id)
            .map_or(0.0, |s| s.occlusion_factor);
        let base = base_params.unwrap_or_default().sanitized();
        let (smoother, stored_params) = self
            .active_occlusion_smoothers
            .entry(voice_id)
            .or_insert_with(|| {
                (
                    OcclusionSmoother::new(
                        initial_occ,
                        0.0,
                        DEFAULT_OCCLUSION_ATTACK_SECS,
                        DEFAULT_OCCLUSION_RELEASE_SECS,
                    ),
                    base,
                )
            });
        *stored_params = base;
        smoother.set_targets(aggregated.occlusion, aggregated.obstruction);
        let direct = smoother.combined_direct_factor();
        let eval_params = AudioOcclusionParams {
            occlusion: direct,
            ..*stored_params
        }
        .sanitized();
        let state = AudioOcclusionState {
            occlusion_factor: eval_params.occlusion,
            occlusion_gain: eval_params.evaluate_gain_scale(),
            suggested_lpf_cutoff_hz: eval_params.evaluate_lpf_cutoff_hz(),
        };
        self.active_occlusion_states.insert(voice_id, state);
        Some(state)
    }

    /// 返回指定声部当前的混响发送保留倍率（纯阻挡保留绕射混响，遮挡衰减混响发送）。
    #[must_use]
    pub fn voice_reverb_send_scale(&self, voice_id: u64) -> f32 {
        if let Some((smoother, _)) = self.active_occlusion_smoothers.get(&voice_id) {
            return smoother.reverb_send_scale();
        }
        if let Some(state) = self.active_occlusion_states.get(&voice_id) {
            return (1.0 - state.occlusion_factor).clamp(0.0, 1.0);
        }
        1.0
    }

    /// 返回当前运行时状态是否已达 PIE 零残留洁净态（零活跃声部、遮挡/平滑态、冷却表与去重键）。
    #[must_use]
    pub fn is_pie_clean(&self) -> bool {
        self.active_voices.is_empty()
            && self.active_occlusion_states.is_empty()
            && self.active_occlusion_smoothers.is_empty()
            && self.cooldown_last_played_ms.is_empty()
            && self.processed_event_keys.is_empty()
            && !self.snapshot_blender.is_transitioning()
            && self.priority_groups.is_pie_clean()
    }

    /// 计算 `AudioService` 全部确定性状态（混音、听众、总线、混响、声部、遮挡、冷却与去重表）的 64 位 FNV-1a 哈希。
    #[must_use]
    pub fn state_hash(&self) -> u64 {
        let mut h = 0xcbf2_9ce4_8422_2325_u64;
        hash_f32(&mut h, self.mixer.master_volume);
        hash_f32(&mut h, self.mixer.sfx_volume);
        hash_u8(&mut h, u8::from(self.mixer.muted));

        hash_listener(&mut h, self.listener);
        hash_u64(&mut h, self.secondary_listeners.len() as u64);
        for (&id, &state) in &self.secondary_listeners {
            hash_u32(&mut h, id);
            hash_listener(&mut h, state);
        }
        hash_vec3(&mut h, self.listener_velocity);
        hash_option_u64(&mut h, self.last_sim_tick);

        hash_u64(&mut h, self.rng.state());
        hash_u64(&mut h, self.next_voice_id);

        for bus in AudioBus::ALL {
            let p = self.bus_policy(bus);
            hash_u8(&mut h, bus.priority());
            hash_u64(&mut h, p.max_polyphony as u64);
            hash_u32(&mut h, p.cooldown_ms);
            hash_u64(&mut h, p.max_same_cue as u64);
            hash_u32(&mut h, p.fade_out_ms);
            hash_f32(&mut h, p.pitch_jitter_ratio);
            hash_f32(&mut h, p.volume);
            hash_u8(&mut h, u8::from(self.muted_buses.contains(&bus)));
        }

        hash_reverb_params(&mut h, self.reverb_fallback);
        hash_reverb_params(&mut h, self.reverb_smoother.current());
        hash_option_u64(&mut h, self.reverb_smoother.dominant_zone_id());
        hash_f32(&mut h, self.reverb_smoother.smoothing_time_secs());
        hash_u64(&mut h, self.reverb_zones.len() as u64);
        for (&zone_id, zone) in &self.reverb_zones {
            hash_u64(&mut h, zone_id);
            hash_i32(&mut h, zone.priority);
            hash_u8(&mut h, u8::from(zone.enabled));
            hash_reverb_shape(&mut h, zone.shape);
            hash_reverb_params(&mut h, zone.params);
        }

        hash_u64(&mut h, self.active_voices.len() as u64);
        for (&vid, entry) in &self.active_voices {
            hash_u64(&mut h, vid);
            hash_bytes(&mut h, entry.cue_id.as_bytes());
            hash_u8(&mut h, entry.bus.priority());
            hash_u64(&mut h, entry.started_at_ms);
            hash_option_u64(&mut h, entry.expires_at_ms);
        }

        hash_u64(&mut h, self.active_occlusion_states.len() as u64);
        for (&vid, state) in &self.active_occlusion_states {
            hash_u64(&mut h, vid);
            hash_f32(&mut h, state.occlusion_factor);
            hash_f32(&mut h, state.occlusion_gain);
            hash_f32(&mut h, state.suggested_lpf_cutoff_hz);
        }

        hash_u64(&mut h, self.cooldown_last_played_ms.len() as u64);
        for ((bus, cue), &ts) in &self.cooldown_last_played_ms {
            hash_u8(&mut h, bus.priority());
            hash_bytes(&mut h, cue.as_bytes());
            hash_u64(&mut h, ts);
        }

        hash_u64(&mut h, self.processed_event_keys.len() as u64);
        for &(tick, seq) in &self.processed_event_keys {
            hash_u64(&mut h, tick);
            hash_u32(&mut h, seq);
        }

        hash_u64(&mut h, self.snapshot_blender.state_hash());
        hash_u8(&mut h, u8::from(self.doppler_config.enabled));
        hash_f32(&mut h, self.doppler_config.speed_of_sound_mps);
        hash_f32(&mut h, self.doppler_config.doppler_factor);
        hash_f32(&mut h, self.doppler_config.min_pitch);
        hash_f32(&mut h, self.doppler_config.max_pitch);
        hash_u64(&mut h, self.priority_groups.state_hash_u64());

        h
    }

    /// 捕获进入 PIE 前的可恢复音频服务快照（供 PIE 零泄漏回滚与状态哈希精确还原）。
    #[must_use]
    pub fn capture_pie_snapshot(&self) -> AudioPieSnapshot {
        AudioPieSnapshot {
            mixer: self.mixer,
            listener: self.listener,
            secondary_listeners: self.secondary_listeners.clone(),
            rng_state: self.rng.state(),
            bus_policies: self.config.bus_policies.clone(),
            muted_buses: self.muted_buses.clone(),
            reverb_zones: self.reverb_zones.clone(),
            reverb_fallback: self.reverb_fallback,
            reverb_state: self.reverb_smoother.current(),
            dominant_reverb_zone_id: self.reverb_smoother.dominant_zone_id(),
            reverb_smoothing_time_secs: self.reverb_smoother.smoothing_time_secs(),
            next_voice_id: self.next_voice_id,
            last_sim_tick: self.last_sim_tick,
            listener_velocity: self.listener_velocity,
            snapshot_blender: self.snapshot_blender.clone(),
            doppler_config: self.doppler_config,
            priority_groups: self.priority_groups.clone(),
        }
    }

    /// 执行 PIE 退出零残留清场：`stop_all`（清声部/冷却表/去重表并递增 `stop_all_count`）+ 清空播放记录缓冲。
    pub fn reset_pie_runtime(&mut self) {
        self.stop_all();
        self.clear_played_records();
    }

    /// 退出 PIE 并无损还原编辑态音频快照（含混音音量、静音总线、多听众位姿、混响区、受控 RNG 与总线策略）。
    pub fn restore_pie_snapshot(&mut self, snapshot: &AudioPieSnapshot) {
        self.reset_pie_runtime();

        let mut restored_mixer = AudioMixerState::default();
        restored_mixer.set_master_volume(snapshot.mixer.master_volume);
        restored_mixer.set_sfx_volume(snapshot.mixer.sfx_volume);
        restored_mixer.muted = snapshot.mixer.muted;
        self.mixer = restored_mixer;

        self.listener = if snapshot.listener.is_valid() {
            snapshot.listener
        } else {
            snapshot.listener.sanitized().unwrap_or_default()
        };
        self.last_listener_position = self.listener.position;
        self.listener_velocity = if snapshot.listener_velocity.is_finite() {
            snapshot.listener_velocity
        } else {
            Vec3::ZERO
        };

        self.secondary_listeners.clear();
        for (&id, &state) in &snapshot.secondary_listeners {
            if id == 0 {
                continue;
            }
            if state.is_valid() {
                self.secondary_listeners.insert(id, state);
            } else if let Some(clean) = state.sanitized() {
                self.secondary_listeners.insert(id, clean);
            }
        }

        self.rng = DeterministicRng::new(snapshot.rng_state);
        self.next_voice_id = snapshot.next_voice_id.max(1);
        self.last_sim_tick = snapshot.last_sim_tick;

        self.config.bus_policies.clear();
        for bus in AudioBus::ALL {
            let policy = snapshot
                .bus_policies
                .get(&bus)
                .copied()
                .unwrap_or_else(|| bus.default_policy())
                .sanitized();
            self.config.bus_policies.insert(bus, policy);
        }
        self.muted_buses = snapshot.muted_buses.clone();

        self.reverb_zones.clear();
        for (&zone_id, zone) in &snapshot.reverb_zones {
            if !zone.shape.has_malformed_params() {
                let mut clean_zone = *zone;
                clean_zone.params = clean_zone.params.sanitized();
                self.reverb_zones.insert(zone_id, clean_zone);
            }
        }
        self.reverb_fallback = snapshot.reverb_fallback.sanitized();
        self.reverb_smoother =
            ReverbZoneSmoother::new(snapshot.reverb_state, snapshot.reverb_smoothing_time_secs);
        self.reverb_smoother
            .reset(snapshot.reverb_state, snapshot.dominant_reverb_zone_id);
        self.snapshot_blender = snapshot.snapshot_blender.clone();
        self.doppler_config = snapshot.doppler_config.sanitized();
        self.priority_groups = snapshot.priority_groups.clone();
        self.priority_groups.clear_runtime();

        let effective_master = if self.mixer.muted {
            0.0
        } else {
            self.mixer.master_volume.clamp(0.0, 1.0)
        };
        if let Ok(mut guard) = self.backend.lock() {
            guard.set_master_volume(effective_master);
            for (&bus, policy) in &self.config.bus_policies {
                let effective_bus = if self.muted_buses.contains(&bus) {
                    0.0
                } else {
                    policy.volume
                };
                guard.set_bus_volume(bus, effective_bus);
            }
        }
        self.sync_snapshot_bus_volumes_to_backend();
    }

    /// 返回内部 `synth.rs` 占位合成器只读引用。
    #[must_use]
    pub const fn synth(&self) -> &ProceduralSynth {
        &self.synth
    }

    /// 按确定性 `sim_tick` 回收已播放完毕的非循环声部，并推进混响区与多障碍物遮挡平滑滤波。
    pub fn advance_sim_tick(&mut self, sim_tick: u64) {
        let now_ms = self.sim_tick_to_ms(sim_tick);
        self.reap_expired_voices(now_ms);
        let _ = self.priority_groups.reap_expired(sim_tick);

        let delta_ticks = match self.last_sim_tick {
            Some(prev) => sim_tick.saturating_sub(prev),
            None => u64::from(sim_tick > 0),
        };
        let dt_secs = (delta_ticks as f32 * self.config.fixed_dt_secs).clamp(0.0, 1.0);
        if dt_secs > 1e-6 {
            let delta_pos = self.listener.position - self.last_listener_position;
            let vel = delta_pos / dt_secs;
            self.listener_velocity = if vel.is_finite() { vel } else { Vec3::ZERO };
        } else {
            self.listener_velocity = Vec3::ZERO;
        }
        self.last_listener_position = self.listener.position;
        self.last_sim_tick = Some(sim_tick);

        if dt_secs > 0.0 {
            if self.snapshot_blender.is_transitioning() {
                let _ = self.snapshot_blender.step(dt_secs);
                self.sync_snapshot_bus_volumes_to_backend();
            }

            if !self.reverb_zones.is_empty()
                || self.reverb_smoother.current() != self.reverb_fallback
                || self.reverb_smoother.dominant_zone_id().is_some()
            {
                let blended = evaluate_reverb_zones(
                    self.reverb_zones.values(),
                    self.listener.position,
                    self.reverb_fallback,
                );
                let smoothed = self.reverb_smoother.step(blended, dt_secs);
                self.telemetry
                    .record_reverb(self.reverb_smoother.dominant_zone_id(), smoothed.wet_mix);
            }

            let mut updated_occlusions: Vec<(u64, AudioOcclusionState)> = Vec::new();
            for (&voice_id, (smoother, base_params)) in &mut self.active_occlusion_smoothers {
                let _ = smoother.step(dt_secs);
                let direct = smoother.combined_direct_factor();
                let eval_params = AudioOcclusionParams {
                    occlusion: direct,
                    ..*base_params
                }
                .sanitized();
                let state = AudioOcclusionState {
                    occlusion_factor: eval_params.occlusion,
                    occlusion_gain: eval_params.evaluate_gain_scale(),
                    suggested_lpf_cutoff_hz: eval_params.evaluate_lpf_cutoff_hz(),
                };
                updated_occlusions.push((voice_id, state));
            }
            for (voice_id, state) in updated_occlusions {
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
            }
        }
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
        let _ = self.priority_groups.reap_expired(sim_tick);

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
        let (spatial_gain, occlusion_state, doppler_pitch_scale) = match request.spatial {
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
                let mut listeners = Vec::with_capacity(1 + self.secondary_listeners.len());
                listeners.push((0_u32, self.listener));
                for (&id, &state) in &self.secondary_listeners {
                    listeners.push((id, state));
                }
                let Some(multi_eval) = evaluate_multi_listener_spatial_gain(
                    &clean_spatial,
                    &listeners,
                    request.occlusion,
                ) else {
                    self.telemetry.culled_by_distance =
                        self.telemetry.culled_by_distance.saturating_add(1);
                    return Ok(AudioPlayOutcome::Skipped(
                        AudioRejectionReason::CulledByDistance,
                    ));
                };
                let listener_pos = if multi_eval.listener_id == 0 {
                    self.listener.position
                } else {
                    self.secondary_listeners
                        .get(&multi_eval.listener_id)
                        .map_or(self.listener.position, |s| s.position)
                };
                let listener_vel = if multi_eval.listener_id == 0 {
                    self.listener_velocity
                } else {
                    Vec3::ZERO
                };
                let doppler_scale =
                    if request.source_velocity.is_some() || listener_vel != Vec3::ZERO {
                        let doppler = compute_doppler_pitch(
                            clean_spatial.position,
                            request.source_velocity.unwrap_or(Vec3::ZERO),
                            listener_pos,
                            listener_vel,
                            self.doppler_config,
                        );
                        if doppler.sanitized {
                            self.telemetry.record_sanitized_input();
                        }
                        doppler.pitch_scale
                    } else {
                        1.0
                    };
                let eval = multi_eval.evaluation;
                let state = request.occlusion.map(|_| AudioOcclusionState {
                    occlusion_factor: eval.occlusion_factor,
                    occlusion_gain: eval.occlusion_gain,
                    suggested_lpf_cutoff_hz: eval.suggested_lpf_cutoff_hz,
                });
                (eval.combined_gain, state, doppler_scale)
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
                        1.0,
                    )
                }
                None => (1.0, None, 1.0),
            },
        };
        let occlusion_factor = occlusion_state.map_or(0.0, |state| state.occlusion_factor);
        let base_lpf_cutoff_hz = match occlusion_state {
            Some(state) => state.suggested_lpf_cutoff_hz,
            None => DEFAULT_UNOCCLUDED_LPF_CUTOFF_HZ,
        };
        let suggested_lpf_cutoff_hz = if self.snapshot_blender.is_active_or_transitioning() {
            base_lpf_cutoff_hz.min(
                self.snapshot_blender
                    .current_bus_state(request.bus)
                    .lowpass_cutoff_hz,
            )
        } else {
            base_lpf_cutoff_hz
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

        // 4.5 优先级语音组固定刻冷却与并发准入预检查（拒绝时不污染总线槽位或 RNG）。
        let pending_group_commit = if let Some(ref group_name) = request.priority_group {
            match self
                .priority_groups
                .check_admission(group_name, request.voice_priority, sim_tick)
            {
                Some(PriorityGroupDecision::RejectCooldown { .. }) => {
                    self.telemetry.dropped_by_group_cooldown =
                        self.telemetry.dropped_by_group_cooldown.saturating_add(1);
                    return Ok(AudioPlayOutcome::Skipped(
                        AudioRejectionReason::PriorityGroupCooldown,
                    ));
                }
                Some(PriorityGroupDecision::RejectPriority { .. }) => {
                    self.telemetry.dropped_by_group_priority =
                        self.telemetry.dropped_by_group_priority.saturating_add(1);
                    return Ok(AudioPlayOutcome::Skipped(
                        AudioRejectionReason::PriorityGroupFull,
                    ));
                }
                Some(PriorityGroupDecision::Allow {
                    victim_voice_id,
                    fade_out_ms,
                    resolved_priority,
                }) => Some((
                    group_name.clone(),
                    resolved_priority,
                    victim_voice_id,
                    fade_out_ms,
                )),
                None => None,
            }
        } else {
            None
        };

        // 5. 静态 (<5s) / 流式 (>10s) 路由与输入源预校验/渲染（前置校验避免空采样误抢占活跃声部或推进 RNG）。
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

        // 6. 优先级语音组抢占 + 同 Cue 并发上限与同总线 max_polyphony 淡出抢占（严禁低优先级抢占高优先级总线）。
        if let Some((_, _, Some(victim_id), group_fade_ms)) = pending_group_commit {
            self.steal_voice(victim_id, group_fade_ms);
            self.telemetry.group_stolen_voices =
                self.telemetry.group_stolen_voices.saturating_add(1);
        }
        self.enforce_polyphony_guardrails(request.bus, &request.cue_id, policy);

        // 7. 受控 DeterministicRng 音高微抖动与多普勒频移合成。
        let jitter = if request.apply_pitch_jitter && policy.pitch_jitter_ratio > 0.0 {
            self.rng
                .range_f32(-policy.pitch_jitter_ratio, policy.pitch_jitter_ratio)
        } else {
            0.0
        };
        let min_pitch_clamp = 0.25_f32.min(self.doppler_config.min_pitch);
        let max_pitch_clamp = 4.0_f32.max(self.doppler_config.max_pitch);
        let effective_pitch = (request.pitch * doppler_pitch_scale * (1.0 + jitter))
            .clamp(min_pitch_clamp, max_pitch_clamp);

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
        if let Some((group_name, resolved_priority, victim_voice_id, _)) = pending_group_commit {
            let expires_at_tick = if request.loop_config.enabled {
                None
            } else {
                let secs = duration_secs.unwrap_or(0.5);
                let ticks = ((f64::from(secs) / f64::from(effective_pitch))
                    / f64::from(self.config.fixed_dt_secs))
                .ceil()
                .max(1.0) as u64;
                Some(sim_tick.saturating_add(ticks))
            };
            self.priority_groups.commit_voice(
                voice_id,
                &group_name,
                resolved_priority,
                sim_tick,
                expires_at_tick,
                victim_voice_id,
            );
        }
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
            AudioCommand::SetSecondaryListener {
                listener_id,
                listener,
            } => {
                self.set_secondary_listener(listener_id, listener);
                Ok(None)
            }
            AudioCommand::RemoveSecondaryListener(listener_id) => {
                let _ = self.remove_secondary_listener(listener_id);
                Ok(None)
            }
            AudioCommand::SetBusMuted { bus, muted } => {
                self.set_bus_muted(bus, muted);
                Ok(None)
            }
            AudioCommand::UpsertReverbZone(zone) => {
                let _ = self.upsert_reverb_zone(zone);
                Ok(None)
            }
            AudioCommand::RemoveReverbZone(zone_id) => {
                let _ = self.remove_reverb_zone(zone_id);
                Ok(None)
            }
            AudioCommand::ActivateBusSnapshot {
                name,
                transition_secs,
            } => {
                let _ = self.activate_bus_snapshot(&name, transition_secs);
                Ok(None)
            }
            AudioCommand::DeactivateBusSnapshot {
                name,
                transition_secs,
            } => {
                let _ = self.deactivate_bus_snapshot(&name, transition_secs);
                Ok(None)
            }
            AudioCommand::RegisterPriorityGroup(policy) => {
                let _ = self.register_priority_group(policy);
                Ok(None)
            }
            AudioCommand::RemovePriorityGroup(name) => {
                let _ = self.remove_priority_group(&name);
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
        self.active_occlusion_smoothers.remove(&voice_id);
        self.priority_groups.remove_voice(voice_id);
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
        self.active_occlusion_smoothers
            .retain(|voice_id, _| self.active_voices.contains_key(voice_id));
        self.priority_groups
            .retain_voices(|voice_id| self.active_voices.contains_key(&voice_id));
        self.telemetry.last_fade_out_ms = Some(fade_ms);
        if let Ok(mut guard) = self.backend.lock() {
            guard.stop_bus(bus, fade_ms);
        }
    }

    /// 一键停止全部活跃声部并清零遮挡状态、平滑器、冷却表与幂等去重键（供 PIE 退出调用）。
    pub fn stop_all(&mut self) {
        let fade_ms = self.config.stop_all_fade_out_ms;
        self.active_voices.clear();
        self.active_occlusion_states.clear();
        self.active_occlusion_smoothers.clear();
        self.cooldown_last_played_ms.clear();
        self.processed_event_keys.clear();
        self.listener_velocity = Vec3::ZERO;
        self.reverb_smoother.reset(self.reverb_fallback, None);
        self.snapshot_blender.clear_active_and_transitions();
        self.priority_groups.clear_runtime();
        self.telemetry.stop_all_count = self.telemetry.stop_all_count.saturating_add(1);
        self.telemetry.last_fade_out_ms = Some(fade_ms);
        self.telemetry.clear_occlusion_probe();
        self.telemetry.clear_reverb_probe();
        if let Ok(mut guard) = self.backend.lock() {
            guard.stop_all(fade_ms);
        }
    }

    fn sync_snapshot_bus_volumes_to_backend(&mut self) {
        if let Ok(mut guard) = self.backend.lock() {
            for bus in AudioBus::ALL {
                let target_gain = if self.muted_buses.contains(&bus) {
                    0.0
                } else if self.snapshot_blender.is_active_or_transitioning() {
                    let state = self.snapshot_blender.current_bus_state(bus);
                    if state.muted { 0.0 } else { state.gain }
                } else {
                    self.bus_policy(bus).volume
                };
                guard.set_bus_volume(bus, target_gain);
            }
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
        if self.mixer.muted || self.muted_buses.contains(&bus) {
            return 0.0;
        }
        let master = if self.mixer.master_volume.is_finite() {
            self.mixer.master_volume.clamp(0.0, 1.0)
        } else {
            0.0
        };
        let sfx_scale = match bus {
            AudioBus::BgmAmbience => 1.0,
            AudioBus::WorldSfx | AudioBus::PlayerCritical | AudioBus::Ui => {
                if self.mixer.sfx_volume.is_finite() {
                    self.mixer.sfx_volume.clamp(0.0, 1.0)
                } else {
                    0.0
                }
            }
        };
        let policy_vol = if self.snapshot_blender.is_active_or_transitioning() {
            let snap_state = self.snapshot_blender.current_bus_state(bus);
            if snap_state.muted || !snap_state.gain.is_finite() {
                0.0
            } else {
                snap_state.gain.clamp(0.0, 1.0)
            }
        } else if policy.volume.is_finite() {
            policy.volume.clamp(0.0, 1.0)
        } else {
            0.0
        };
        let req_vol = if request_volume.is_finite() {
            request_volume.clamp(0.0, 1.0)
        } else {
            0.0
        };
        let gain = master * sfx_scale * policy_vol * req_vol;
        if gain.is_finite() {
            gain.clamp(0.0, 1.0)
        } else {
            0.0
        }
    }

    fn reap_expired_voices(&mut self, now_ms: u64) {
        self.active_voices
            .retain(|_, entry| match entry.expires_at_ms {
                Some(end_ms) => now_ms < end_ms,
                None => true,
            });
        self.active_occlusion_states
            .retain(|voice_id, _| self.active_voices.contains_key(voice_id));
        self.active_occlusion_smoothers
            .retain(|voice_id, _| self.active_voices.contains_key(voice_id));
        self.priority_groups
            .retain_voices(|voice_id| self.active_voices.contains_key(&voice_id));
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
        self.active_occlusion_smoothers.remove(&victim_id);
        self.priority_groups.remove_voice(victim_id);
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

impl PieParticipant for AudioService {
    fn participant_name(&self) -> &'static str {
        "audio_service"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(Self::capture_pie_snapshot(self));
    }

    fn reset_pie_state(&mut self) {
        self.reset_pie_runtime();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(saved) = self.pie_snapshot.take() {
            Self::restore_pie_snapshot(self, &saved);
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_u64(Self::state_hash(self));
        hasher.write_bytes(&self.priority_groups.state_hash());
        hasher.finalize()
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

fn hash_bytes(state: &mut u64, bytes: &[u8]) {
    for &byte in bytes {
        *state ^= u64::from(byte);
        *state = state.wrapping_mul(0x0000_0100_0000_01b3);
    }
}

fn hash_u8(state: &mut u64, value: u8) {
    hash_bytes(state, &[value]);
}

fn hash_u32(state: &mut u64, value: u32) {
    hash_bytes(state, &value.to_le_bytes());
}

fn hash_i32(state: &mut u64, value: i32) {
    hash_bytes(state, &value.to_le_bytes());
}

fn hash_u64(state: &mut u64, value: u64) {
    hash_bytes(state, &value.to_le_bytes());
}

fn hash_option_u64(state: &mut u64, value: Option<u64>) {
    match value {
        Some(v) => {
            hash_u8(state, 1);
            hash_u64(state, v);
        }
        None => hash_u8(state, 0),
    }
}

fn hash_f32(state: &mut u64, value: f32) {
    let bits = if !value.is_finite() {
        0x7fc0_0000_u32
    } else if value == 0.0 {
        0_u32
    } else {
        value.to_bits()
    };
    hash_u32(state, bits);
}

fn hash_vec3(state: &mut u64, v: Vec3) {
    hash_f32(state, v.x);
    hash_f32(state, v.y);
    hash_f32(state, v.z);
}

fn hash_listener(state: &mut u64, listener: AudioListenerState) {
    hash_vec3(state, listener.position);
    hash_vec3(state, listener.forward);
    hash_vec3(state, listener.up);
}

fn hash_reverb_params(state: &mut u64, params: ReverbPresetParams) {
    hash_f32(state, params.wet_mix);
    hash_f32(state, params.decay_secs);
    hash_f32(state, params.damping);
    hash_f32(state, params.pre_delay_ms);
    hash_f32(state, params.early_reflections_gain);
    hash_f32(state, params.room_size);
}

fn hash_reverb_shape(state: &mut u64, shape: ReverbZoneShape) {
    match shape {
        ReverbZoneShape::Sphere {
            center,
            inner_radius,
            outer_radius,
        } => {
            hash_u8(state, 1);
            hash_vec3(state, center);
            hash_f32(state, inner_radius);
            hash_f32(state, outer_radius);
        }
        ReverbZoneShape::Box {
            center,
            half_extents,
            fade_distance,
        } => {
            hash_u8(state, 2);
            hash_vec3(state, center);
            hash_vec3(state, half_extents);
            hash_f32(state, fade_distance);
        }
    }
}
