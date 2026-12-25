//! `AudioService` 与 `NullAudioBackend` 的结构化无头遥测探针数据。

use std::collections::BTreeMap;

use crate::bus::AudioBus;
use crate::command::AudioRouting;

/// 播放请求被防爆音或校验护栏拦截的原因。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AudioRejectionReason {
    /// 全局静音或总线音量为零。
    Muted,
    /// 请求音量、音高或合成结果无效（非有限或 `<= 0.0`）。
    InvalidGain,
    /// 命中 `30–60ms` 同类音效确定性冷却去重。
    Cooldown,
    /// 超过 3D 空间 `max_distance` 触发早剔除。
    CulledByDistance,
    /// 命中同 `sim_tick` 幂等事件去重。
    DuplicateSimTick,
    /// 资产格式不支持无缝循环（非 OGG / WAV）。
    UnsupportedLoopFormat,
    /// 命中优先级语音组固定刻冷却窗口。
    PriorityGroupCooldown,
    /// 优先级语音组并发已满且新请求优先级低于组内全部活跃声部。
    PriorityGroupFull,
}

/// 单次实际送往后端的播放记录（用于无头断言与回放诊断）。
#[derive(Debug, Clone, PartialEq)]
pub struct PlayedAudioRecord {
    /// 分配的唯一确定性声部编号。
    pub voice_id: u64,
    /// 逻辑音效标识。
    pub cue_id: String,
    /// 目标语义总线。
    pub bus: AudioBus,
    /// 静态或流式解码路由。
    pub routing: AudioRouting,
    /// 最终有效线性增益（含总线、主音量与 3D 衰减）。
    pub effective_gain: f32,
    /// 最终有效音高倍率（含受控 RNG 微抖动）。
    pub effective_pitch: f32,
    /// 是否处于循环模式。
    pub looping: bool,
    /// 播放时的仿真刻编号。
    pub sim_tick: u64,
    /// 是否来源于 `synth.rs` 占位合成器。
    pub from_synth: bool,
    /// 若经程序化合成，渲染生成的采样点数。
    pub rendered_samples: usize,
    /// Sanitized occlusion factor applied to this play in `[0.0, 1.0]`.
    pub occlusion_factor: f32,
    /// Suggested low-pass cutoff frequency (Hz) derived from occlusion parameters.
    pub suggested_lpf_cutoff_hz: f32,
}

/// 结构化音频运行遥测统计（全量使用 `BTreeMap` 保证序列化与遍历确定性）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AudioTelemetry {
    /// 各语义总线累计播放次数。
    pub played_by_bus: BTreeMap<AudioBus, u64>,
    /// 各语义总线观测到的历史峰值并发声部数。
    pub peak_voices_by_bus: BTreeMap<AudioBus, usize>,
    /// 命中冷却去重被丢弃的次数。
    pub dropped_by_cooldown: u64,
    /// 命中 `sim_tick` 幂等去重被丢弃的次数。
    pub dropped_by_sim_tick_dedup: u64,
    /// 超过 `max_distance` 早剔除的次数。
    pub culled_by_distance: u64,
    /// 触发淡出抢占的次数。
    pub stolen_voices: u64,
    /// Cumulative fade-out steals grouped by semantic bus.
    pub stolen_by_bus: BTreeMap<AudioBus, u64>,
    /// Cumulative count of played voices with active occlusion parameters.
    pub occluded_play_count: u64,
    /// Last applied occlusion factor scaled to `[0, 1000]` (cleared on `stop_all`).
    pub last_occlusion_milli: Option<u16>,
    /// Last suggested low-pass cutoff frequency in Hz (cleared on `stop_all`).
    pub last_lpf_cutoff_hz: Option<u32>,
    /// 调用 `stop_all()` 清场的累计次数。
    pub stop_all_count: u64,
    /// 非法增益或静音参数被拦截的次数。
    pub invalid_gain_count: u64,
    /// Cumulative count of malformed or non-finite inputs sanitized or safely rejected.
    pub sanitized_input_count: u64,
    /// Cumulative count of spatial requests or listener updates with non-finite coordinates
    /// or invalid `min_distance >= max_distance` / `max_distance <= 0.0` bounds.
    pub malformed_spatial_count: u64,
    /// Cumulative count of non-finite PCM samples replaced with `0.0` before playback.
    pub sanitized_pcm_sample_count: u64,
    /// 非 OGG/WAV 无缝循环被拒绝的次数。
    pub unsupported_loop_format_count: u64,
    /// 走 `StaticSound` 路由的累计次数。
    pub static_routed_count: u64,
    /// 走 `StreamingSound` 路由的累计次数。
    pub streaming_routed_count: u64,
    /// 通过 `synth.rs` 占位合成器播放的累计次数。
    pub synth_routed_count: u64,
    /// 最近一次触发抢占或清场时传递给后端的淡出时长（毫秒）。
    pub last_fade_out_ms: Option<u32>,
    /// 当前主导空间混响区标识（`stop_all` 时清零）。
    pub active_reverb_zone_id: Option<u64>,
    /// 当前平滑混响湿声比例（千分比 `0..=1000`，`stop_all` 时清零）。
    pub reverb_wet_milli: u16,
    /// 累计执行的混响平滑步进次数。
    pub reverb_transition_steps: u64,
    /// 命中优先级语音组冷却防抖被拒绝的次数。
    pub dropped_by_group_cooldown: u64,
    /// 优先级语音组满载且优先级不足被拒绝的次数。
    pub dropped_by_group_priority: u64,
    /// 优先级语音组内触发高优先级抢占淘汰的次数。
    pub group_stolen_voices: u64,
}

impl Default for AudioTelemetry {
    fn default() -> Self {
        let mut played_by_bus = BTreeMap::new();
        let mut peak_voices_by_bus = BTreeMap::new();
        let mut stolen_by_bus = BTreeMap::new();
        for bus in AudioBus::ALL {
            played_by_bus.insert(bus, 0);
            peak_voices_by_bus.insert(bus, 0);
            stolen_by_bus.insert(bus, 0);
        }
        Self {
            played_by_bus,
            peak_voices_by_bus,
            dropped_by_cooldown: 0,
            dropped_by_sim_tick_dedup: 0,
            culled_by_distance: 0,
            stolen_voices: 0,
            stolen_by_bus,
            occluded_play_count: 0,
            last_occlusion_milli: None,
            last_lpf_cutoff_hz: None,
            stop_all_count: 0,
            invalid_gain_count: 0,
            sanitized_input_count: 0,
            malformed_spatial_count: 0,
            sanitized_pcm_sample_count: 0,
            unsupported_loop_format_count: 0,
            static_routed_count: 0,
            streaming_routed_count: 0,
            synth_routed_count: 0,
            last_fade_out_ms: None,
            active_reverb_zone_id: None,
            reverb_wet_milli: 0,
            reverb_transition_steps: 0,
            dropped_by_group_cooldown: 0,
            dropped_by_group_priority: 0,
            group_stolen_voices: 0,
        }
    }
}

impl AudioTelemetry {
    /// 返回指定总线累计播放次数。
    #[must_use]
    pub fn played_on(&self, bus: AudioBus) -> u64 {
        self.played_by_bus.get(&bus).copied().unwrap_or(0)
    }

    /// 返回指定总线观测到的历史峰值并发声部数。
    #[must_use]
    pub fn peak_voices_on(&self, bus: AudioBus) -> usize {
        self.peak_voices_by_bus.get(&bus).copied().unwrap_or(0)
    }

    /// 返回所有总线累计播放总次数。
    #[must_use]
    pub fn total_played(&self) -> u64 {
        self.played_by_bus.values().copied().sum()
    }

    /// Returns cumulative fade-out steals recorded on the given semantic bus.
    #[must_use]
    pub fn stolen_on(&self, bus: AudioBus) -> u64 {
        self.stolen_by_bus.get(&bus).copied().unwrap_or(0)
    }

    /// Records a sanitized or safely rejected malformed input event.
    pub(crate) fn record_sanitized_input(&mut self) {
        self.sanitized_input_count = self.sanitized_input_count.saturating_add(1);
    }

    /// Records a malformed spatial parameter or listener update event.
    pub(crate) fn record_malformed_spatial(&mut self) {
        self.malformed_spatial_count = self.malformed_spatial_count.saturating_add(1);
        self.record_sanitized_input();
    }

    /// Records non-finite PCM samples sanitized to `0.0` before playback.
    pub(crate) fn record_sanitized_pcm_samples(&mut self, count: u64) {
        if count > 0 {
            self.sanitized_pcm_sample_count = self.sanitized_pcm_sample_count.saturating_add(count);
            self.record_sanitized_input();
        }
    }

    /// Records a fade-out steal on the specified bus.
    pub(crate) fn record_steal(&mut self, bus: AudioBus, fade_out_ms: u32) {
        self.stolen_voices = self.stolen_voices.saturating_add(1);
        let entry = self.stolen_by_bus.entry(bus).or_insert(0);
        *entry = entry.saturating_add(1);
        self.last_fade_out_ms = Some(fade_out_ms);
    }

    /// Records deterministic occlusion telemetry for a played or updated voice.
    pub(crate) fn record_occlusion(&mut self, occlusion_factor: f32, suggested_lpf_cutoff_hz: f32) {
        let clamped_factor = if occlusion_factor.is_finite() {
            occlusion_factor.clamp(0.0, 1.0)
        } else {
            0.0
        };
        let clamped_lpf = if suggested_lpf_cutoff_hz.is_finite() {
            suggested_lpf_cutoff_hz.clamp(0.0, 100_000.0)
        } else {
            0.0
        };
        if clamped_factor > 0.0 {
            self.occluded_play_count = self.occluded_play_count.saturating_add(1);
        }
        self.last_occlusion_milli = Some((clamped_factor * 1000.0).round() as u16);
        self.last_lpf_cutoff_hz = Some(clamped_lpf.round() as u32);
    }

    /// 在 `stop_all` / PIE 退出时清零瞬态遮挡探针字段。
    pub(crate) fn clear_occlusion_probe(&mut self) {
        self.last_occlusion_milli = None;
        self.last_lpf_cutoff_hz = None;
    }

    /// 记录一次确定性混响平滑步进遥测。
    pub(crate) fn record_reverb(&mut self, dominant_zone_id: Option<u64>, wet_mix: f32) {
        let clamped_wet = if wet_mix.is_finite() {
            wet_mix.clamp(0.0, 1.0)
        } else {
            0.0
        };
        self.active_reverb_zone_id = dominant_zone_id;
        self.reverb_wet_milli = (clamped_wet * 1000.0).round() as u16;
        self.reverb_transition_steps = self.reverb_transition_steps.saturating_add(1);
    }

    /// 在 `stop_all` / PIE 退出时清零瞬态混响探针字段。
    pub(crate) fn clear_reverb_probe(&mut self) {
        self.active_reverb_zone_id = None;
        self.reverb_wet_milli = 0;
    }

    /// 记录一次成功播放并刷新对应总线峰值并发数。
    pub(crate) fn record_play(
        &mut self,
        bus: AudioBus,
        routing: AudioRouting,
        from_synth: bool,
        active_on_bus: usize,
    ) {
        let count = self.played_by_bus.entry(bus).or_insert(0);
        *count = count.saturating_add(1);
        let peak = self.peak_voices_by_bus.entry(bus).or_insert(0);
        if active_on_bus > *peak {
            *peak = active_on_bus;
        }
        match routing {
            AudioRouting::StaticSound => {
                self.static_routed_count = self.static_routed_count.saturating_add(1);
            }
            AudioRouting::StreamingSound => {
                self.streaming_routed_count = self.streaming_routed_count.saturating_add(1);
            }
        }
        if from_synth {
            self.synth_routed_count = self.synth_routed_count.saturating_add(1);
        }
    }

    /// 清零所有遥测统计项。
    pub fn reset(&mut self) {
        *self = Self::default();
    }
}
