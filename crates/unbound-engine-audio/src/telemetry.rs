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
    /// 调用 `stop_all()` 清场的累计次数。
    pub stop_all_count: u64,
    /// 非法增益或静音参数被拦截的次数。
    pub invalid_gain_count: u64,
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
}

impl Default for AudioTelemetry {
    fn default() -> Self {
        let mut played_by_bus = BTreeMap::new();
        let mut peak_voices_by_bus = BTreeMap::new();
        for bus in AudioBus::ALL {
            played_by_bus.insert(bus, 0);
            peak_voices_by_bus.insert(bus, 0);
        }
        Self {
            played_by_bus,
            peak_voices_by_bus,
            dropped_by_cooldown: 0,
            dropped_by_sim_tick_dedup: 0,
            culled_by_distance: 0,
            stolen_voices: 0,
            stop_all_count: 0,
            invalid_gain_count: 0,
            unsupported_loop_format_count: 0,
            static_routed_count: 0,
            streaming_routed_count: 0,
            synth_routed_count: 0,
            last_fade_out_ms: None,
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
