//! 确定性多总线动态快照（`AudioBusSnapshot`）与固定步长平滑交叉过渡器（`AudioSnapshotBlender`）。
//!
//! 全量采用 `BTreeMap`/`BTreeSet` 保证遍历与哈希确定性，支持命名快照优先级覆盖、
//! 固定步长平滑淡入淡出、非有限/负过渡时间零 panic 清洗与 PIE 零残留状态还原。

use std::collections::{BTreeMap, BTreeSet};

use crate::bus::AudioBus;
use crate::command::{DEFAULT_UNOCCLUDED_LPF_CUTOFF_HZ, MAX_LPF_CUTOFF_HZ, MIN_LPF_CUTOFF_HZ};

/// 允许的最大快照平滑过渡时长（秒）。
pub const MAX_SNAPSHOT_TRANSITION_SECS: f32 = 60.0;

/// 单个语义总线在音频快照中的目标混音状态。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct AudioBusSnapshotState {
    /// 总线目标线性增益（`0.0..=1.0`）。
    pub gain: f32,
    /// 总线目标静音开关（静音时有效增益平滑收敛至 `0.0`）。
    pub muted: bool,
    /// 总线目标低通滤波截止频率（Hz，`MIN_LPF_CUTOFF_HZ..=MAX_LPF_CUTOFF_HZ`）。
    pub lowpass_cutoff_hz: f32,
}

impl Default for AudioBusSnapshotState {
    fn default() -> Self {
        Self {
            gain: 1.0,
            muted: false,
            lowpass_cutoff_hz: DEFAULT_UNOCCLUDED_LPF_CUTOFF_HZ,
        }
    }
}

impl AudioBusSnapshotState {
    /// 按指定语义总线的默认策略构造快照总线状态。
    #[must_use]
    pub const fn for_bus_default(bus: AudioBus) -> Self {
        Self {
            gain: bus.default_policy().volume,
            muted: false,
            lowpass_cutoff_hz: DEFAULT_UNOCCLUDED_LPF_CUTOFF_HZ,
        }
    }

    /// 构造指定增益、静音态与低通截止频率的总线快照状态。
    #[must_use]
    pub const fn new(gain: f32, muted: bool, lowpass_cutoff_hz: f32) -> Self {
        Self {
            gain,
            muted,
            lowpass_cutoff_hz,
        }
    }

    /// 检查是否包含非有限或越界的增益/截止频率参数。
    #[must_use]
    pub fn has_malformed_params(&self) -> bool {
        !self.gain.is_finite()
            || !(0.0..=1.0).contains(&self.gain)
            || !self.lowpass_cutoff_hz.is_finite()
            || !(MIN_LPF_CUTOFF_HZ..=MAX_LPF_CUTOFF_HZ).contains(&self.lowpass_cutoff_hz)
    }

    /// 清洗非有限与越界字段，返回安全有效的总线状态。
    #[must_use]
    pub fn sanitized(self) -> Self {
        let gain = if self.gain.is_nan() || self.gain == f32::INFINITY {
            1.0
        } else if self.gain == f32::NEG_INFINITY {
            0.0
        } else {
            self.gain.clamp(0.0, 1.0)
        };
        let lowpass_cutoff_hz = if self.lowpass_cutoff_hz.is_finite() {
            self.lowpass_cutoff_hz
                .clamp(MIN_LPF_CUTOFF_HZ, MAX_LPF_CUTOFF_HZ)
        } else {
            DEFAULT_UNOCCLUDED_LPF_CUTOFF_HZ
        };
        Self {
            gain,
            muted: self.muted,
            lowpass_cutoff_hz,
        }
    }

    /// 返回纳入静音态后的目标有效线性增益（`0.0..=1.0`）。
    #[must_use]
    pub fn effective_gain(&self) -> f32 {
        let clean = self.sanitized();
        if clean.muted { 0.0 } else { clean.gain }
    }

    /// 转换为稳态的平滑总线状态。
    #[must_use]
    pub fn to_blended_state(self) -> AudioBusBlendedState {
        let clean = self.sanitized();
        AudioBusBlendedState {
            gain: if clean.muted { 0.0 } else { clean.gain },
            muted: clean.muted,
            lowpass_cutoff_hz: clean.lowpass_cutoff_hz,
        }
    }
}

/// 经 `AudioSnapshotBlender` 固定步长插值后的单总线当前生效状态。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct AudioBusBlendedState {
    /// 当前平滑后的有效线性增益（已纳入静音淡入淡出，`0.0..=1.0`）。
    pub gain: f32,
    /// 当前是否处于静音态。
    pub muted: bool,
    /// 当前平滑后的低通滤波截止频率（Hz）。
    pub lowpass_cutoff_hz: f32,
}

impl Default for AudioBusBlendedState {
    fn default() -> Self {
        Self {
            gain: 1.0,
            muted: false,
            lowpass_cutoff_hz: DEFAULT_UNOCCLUDED_LPF_CUTOFF_HZ,
        }
    }
}

/// 命名多总线音频快照（支持优先级覆盖与固定步长平滑过渡）。
#[derive(Debug, Clone, PartialEq)]
pub struct AudioBusSnapshot {
    /// 确定性快照名称（作为 `BTreeMap` 唯一索引）。
    pub name: String,
    /// 快照优先级（数值越大优先级越高；同优先级按名称字典序确定性裁决）。
    pub priority: i32,
    /// 各语义总线目标混音状态。
    pub buses: BTreeMap<AudioBus, AudioBusSnapshotState>,
}

impl AudioBusSnapshot {
    /// 创建命名快照（所有语义总线初始化为默认无衰减状态）。
    #[must_use]
    pub fn new(name: impl Into<String>, priority: i32) -> Self {
        let mut buses = BTreeMap::new();
        for bus in AudioBus::ALL {
            buses.insert(bus, AudioBusSnapshotState::for_bus_default(bus));
        }
        Self {
            name: name.into(),
            priority,
            buses,
        }
    }

    /// 创建默认基线混音快照（`name = "default"`, `priority = 0`）。
    #[must_use]
    pub fn default_mix() -> Self {
        Self::new("default", 0)
    }

    /// 设置指定语义总线的目标状态。
    #[must_use]
    pub fn with_bus(mut self, bus: AudioBus, state: AudioBusSnapshotState) -> Self {
        self.buses.insert(bus, state);
        self
    }

    /// 便捷设置指定总线的目标增益、静音态与低通截止频率。
    #[must_use]
    pub fn with_bus_params(
        mut self,
        bus: AudioBus,
        gain: f32,
        muted: bool,
        lowpass_cutoff_hz: f32,
    ) -> Self {
        self.buses.insert(
            bus,
            AudioBusSnapshotState::new(gain, muted, lowpass_cutoff_hz),
        );
        self
    }

    /// 检查快照内任意总线是否存在畸形参数或快照名称为空。
    #[must_use]
    pub fn has_malformed_params(&self) -> bool {
        self.name.trim().is_empty()
            || self
                .buses
                .values()
                .any(AudioBusSnapshotState::has_malformed_params)
    }

    /// 清洗并补全全部语义总线条目，返回完全确定且无畸形值的快照。
    #[must_use]
    pub fn sanitized(self) -> Self {
        let mut clean_buses = BTreeMap::new();
        for bus in AudioBus::ALL {
            let state = self
                .buses
                .get(&bus)
                .copied()
                .unwrap_or_else(|| AudioBusSnapshotState::for_bus_default(bus))
                .sanitized();
            clean_buses.insert(bus, state);
        }
        Self {
            name: self.name,
            priority: self.priority,
            buses: clean_buses,
        }
    }

    /// 查询指定语义总线在当前快照中的目标状态。
    #[must_use]
    pub fn bus_state(&self, bus: AudioBus) -> AudioBusSnapshotState {
        self.buses
            .get(&bus)
            .copied()
            .unwrap_or_else(|| AudioBusSnapshotState::for_bus_default(bus))
            .sanitized()
    }
}

#[derive(Debug, Clone, PartialEq)]
struct SnapshotTransition {
    from: BTreeMap<AudioBus, AudioBusBlendedState>,
    to: BTreeMap<AudioBus, AudioBusSnapshotState>,
    elapsed_secs: f32,
    duration_secs: f32,
    target_name: Option<String>,
}

/// 确定性多总线快照管理器与固定步长平滑交叉过渡器。
///
/// - 支持注册多组命名 [`AudioBusSnapshot`]；
/// - 支持同时激活多个快照并按 `(priority, name)` 确定性裁决高优先级覆盖；
/// - 支持按固定步长 `dt_secs` 在当前平滑状态与目标快照间平滑交叉淡入淡出（增益线性插值、低通截止频率对数感知插值）；
/// - 支持零残留 PIE 复位与 64 位 FNV-1a 状态哈希校验。
#[derive(Debug, Clone, PartialEq)]
pub struct AudioSnapshotBlender {
    baseline: BTreeMap<AudioBus, AudioBusSnapshotState>,
    snapshots: BTreeMap<String, AudioBusSnapshot>,
    active_snapshots: BTreeSet<String>,
    dominant_snapshot: Option<String>,
    current: BTreeMap<AudioBus, AudioBusBlendedState>,
    transition: Option<SnapshotTransition>,
}

impl Default for AudioSnapshotBlender {
    fn default() -> Self {
        Self::new()
    }
}

impl AudioSnapshotBlender {
    /// 创建默认基线状态的多总线快照过渡器。
    #[must_use]
    pub fn new() -> Self {
        let mut baseline = BTreeMap::new();
        let mut current = BTreeMap::new();
        for bus in AudioBus::ALL {
            let state = AudioBusSnapshotState::for_bus_default(bus);
            baseline.insert(bus, state);
            current.insert(bus, state.to_blended_state());
        }
        Self {
            baseline,
            snapshots: BTreeMap::new(),
            active_snapshots: BTreeSet::new(),
            dominant_snapshot: None,
            current,
            transition: None,
        }
    }

    /// 更新指定总线的默认基线状态（无任何激活快照时生效）。
    pub fn set_baseline_bus_state(&mut self, bus: AudioBus, state: AudioBusSnapshotState) {
        let clean = state.sanitized();
        self.baseline.insert(bus, clean);
        if self.active_snapshots.is_empty() && self.transition.is_none() {
            self.current.insert(bus, clean.to_blended_state());
        }
    }

    /// 注册或覆盖一组命名多总线快照（空名称拒绝注册返回 `false`；其余参数自动清洗）。
    pub fn register_snapshot(&mut self, snapshot: AudioBusSnapshot) -> bool {
        if snapshot.name.trim().is_empty() {
            return false;
        }
        let clean = snapshot.sanitized();
        let name = clean.name.clone();
        self.snapshots.insert(name.clone(), clean);
        if self.active_snapshots.contains(&name) {
            self.retune_to_dominant(0.0);
        }
        true
    }

    /// 注销指定命名快照；若该快照处于激活态，将平滑（或瞬时）回退至次高优先级快照或默认基线。
    pub fn remove_snapshot(&mut self, name: &str) -> bool {
        let existed = self.snapshots.remove(name).is_some();
        if self.active_snapshots.remove(name) {
            self.retune_to_dominant(0.0);
        }
        existed
    }

    /// 查询已注册的命名快照。
    #[must_use]
    pub fn snapshot(&self, name: &str) -> Option<&AudioBusSnapshot> {
        self.snapshots.get(name)
    }

    /// 返回已注册快照数量。
    #[must_use]
    pub fn snapshot_count(&self) -> usize {
        self.snapshots.len()
    }

    /// 按确定性字典序返回全部已注册快照名称。
    #[must_use]
    pub fn snapshot_names(&self) -> Vec<&str> {
        self.snapshots.keys().map(String::as_str).collect()
    }

    /// 激活指定命名快照并按给定过渡时长启动平滑交叉淡入淡出。
    ///
    /// - 若该快照未注册，返回 `false`；
    /// - 若已有更高优先级快照处于激活态，则记录本快照为激活候选但不抢占主导地位；
    /// - 负值或非有限 `transition_secs` 会自动清洗为 `0.0`（零 panic 立即生效）。
    pub fn activate_snapshot(&mut self, name: &str, transition_secs: f32) -> bool {
        if !self.snapshots.contains_key(name) {
            return false;
        }
        self.active_snapshots.insert(name.to_owned());
        self.retune_to_dominant(transition_secs);
        true
    }

    /// 停用指定命名快照并向次高优先级激活快照（或默认基线）平滑过渡。
    pub fn deactivate_snapshot(&mut self, name: &str, transition_secs: f32) -> bool {
        if !self.active_snapshots.remove(name) {
            return false;
        }
        self.retune_to_dominant(transition_secs);
        true
    }

    /// 停用全部激活快照并平滑淡回默认基线状态。
    pub fn clear_active_snapshots(&mut self, transition_secs: f32) {
        if self.active_snapshots.is_empty() && self.dominant_snapshot.is_none() {
            return;
        }
        self.active_snapshots.clear();
        self.retune_to_dominant(transition_secs);
    }

    /// 立即清空所有激活快照与进行中的过渡态，并精确复原至默认基线（供 `stop_all` / PIE 退出使用）。
    pub fn clear_active_and_transitions(&mut self) {
        self.active_snapshots.clear();
        self.dominant_snapshot = None;
        self.transition = None;
        for bus in AudioBus::ALL {
            let state = self
                .baseline
                .get(&bus)
                .copied()
                .unwrap_or_else(|| AudioBusSnapshotState::for_bus_default(bus));
            self.current.insert(bus, state.to_blended_state());
        }
    }

    /// 按固定步长 `dt_secs` 推进快照平滑过渡，返回全部总线的当前生效状态映射。
    ///
    /// 非有限或非正 `dt_secs` 自动忽略且零 panic。
    pub fn step(&mut self, dt_secs: f32) -> &BTreeMap<AudioBus, AudioBusBlendedState> {
        if !dt_secs.is_finite() || dt_secs <= 0.0 {
            return &self.current;
        }
        let clean_dt = dt_secs.clamp(0.0, 10.0);
        let Some(mut tr) = self.transition.take() else {
            return &self.current;
        };

        tr.elapsed_secs = (tr.elapsed_secs + clean_dt).min(tr.duration_secs);
        let raw_t = if tr.duration_secs <= 1e-6 {
            1.0
        } else {
            (tr.elapsed_secs / tr.duration_secs).clamp(0.0, 1.0)
        };
        let shaped = (raw_t * raw_t * (3.0 - 2.0 * raw_t)).clamp(0.0, 1.0);

        for bus in AudioBus::ALL {
            let from = tr.from.get(&bus).copied().unwrap_or_default();
            let to = tr
                .to
                .get(&bus)
                .copied()
                .unwrap_or_else(|| AudioBusSnapshotState::for_bus_default(bus))
                .sanitized();
            let blended = if raw_t >= 1.0 {
                to.to_blended_state()
            } else {
                blend_bus_state(from, to, shaped)
            };
            self.current.insert(bus, blended);
        }

        if raw_t < 1.0 {
            self.transition = Some(tr);
        }
        &self.current
    }

    /// 返回当前是否处于快照平滑过渡中。
    #[must_use]
    pub const fn is_transitioning(&self) -> bool {
        self.transition.is_some()
    }

    /// 返回当前是否有激活快照覆盖或正在执行平滑过渡。
    #[must_use]
    pub fn is_active_or_transitioning(&self) -> bool {
        !self.active_snapshots.is_empty() || self.transition.is_some()
    }

    /// 返回当前过渡进度（`0.0..=1.0`，稳态时为 `1.0`）。
    #[must_use]
    pub fn transition_progress(&self) -> f32 {
        let Some(tr) = &self.transition else {
            return 1.0;
        };
        if tr.duration_secs <= 1e-6 {
            1.0
        } else {
            (tr.elapsed_secs / tr.duration_secs).clamp(0.0, 1.0)
        }
    }

    /// 返回当前占主导地位的激活快照名称。
    #[must_use]
    pub fn active_snapshot_name(&self) -> Option<&str> {
        self.dominant_snapshot.as_deref()
    }

    /// 返回所有已激活快照名称的确定性有序集合。
    #[must_use]
    pub const fn active_snapshot_names(&self) -> &BTreeSet<String> {
        &self.active_snapshots
    }

    /// 查询指定语义总线的当前平滑生效状态。
    #[must_use]
    pub fn current_bus_state(&self, bus: AudioBus) -> AudioBusBlendedState {
        self.current
            .get(&bus)
            .copied()
            .unwrap_or_else(|| AudioBusSnapshotState::for_bus_default(bus).to_blended_state())
    }

    /// 返回全部语义总线当前平滑生效状态的只读映射。
    #[must_use]
    pub const fn current_states(&self) -> &BTreeMap<AudioBus, AudioBusBlendedState> {
        &self.current
    }

    /// 计算快照注册表、激活栈、过渡进度与当前平滑状态的 64 位 FNV-1a 确定性哈希。
    #[must_use]
    pub fn state_hash(&self) -> u64 {
        let mut h = 0xcbf2_9ce4_8422_2325_u64;

        for bus in AudioBus::ALL {
            hash_u8(&mut h, bus.priority());
            let base = self
                .baseline
                .get(&bus)
                .copied()
                .unwrap_or_else(|| AudioBusSnapshotState::for_bus_default(bus));
            hash_snapshot_state(&mut h, base);

            let cur = self.current_bus_state(bus);
            hash_blended_state(&mut h, cur);
        }

        hash_u64(&mut h, self.snapshots.len() as u64);
        for (name, snap) in &self.snapshots {
            hash_str(&mut h, name);
            hash_i32(&mut h, snap.priority);
            for bus in AudioBus::ALL {
                hash_u8(&mut h, bus.priority());
                hash_snapshot_state(&mut h, snap.bus_state(bus));
            }
        }

        hash_u64(&mut h, self.active_snapshots.len() as u64);
        for name in &self.active_snapshots {
            hash_str(&mut h, name);
        }

        match &self.dominant_snapshot {
            Some(name) => {
                hash_u8(&mut h, 1);
                hash_str(&mut h, name);
            }
            None => hash_u8(&mut h, 0),
        }

        match &self.transition {
            Some(tr) => {
                hash_u8(&mut h, 1);
                hash_f32(&mut h, tr.elapsed_secs);
                hash_f32(&mut h, tr.duration_secs);
                match &tr.target_name {
                    Some(name) => {
                        hash_u8(&mut h, 1);
                        hash_str(&mut h, name);
                    }
                    None => hash_u8(&mut h, 0),
                }
                for bus in AudioBus::ALL {
                    hash_blended_state(&mut h, tr.from.get(&bus).copied().unwrap_or_default());
                    hash_snapshot_state(
                        &mut h,
                        tr.to
                            .get(&bus)
                            .copied()
                            .unwrap_or_else(|| AudioBusSnapshotState::for_bus_default(bus)),
                    );
                }
            }
            None => hash_u8(&mut h, 0),
        }

        h
    }

    fn resolve_dominant_snapshot(&self) -> Option<&AudioBusSnapshot> {
        self.active_snapshots
            .iter()
            .filter_map(|name| self.snapshots.get(name))
            .max_by(|a, b| {
                a.priority
                    .cmp(&b.priority)
                    .then_with(|| a.name.cmp(&b.name))
            })
    }

    fn retune_to_dominant(&mut self, transition_secs: f32) {
        let duration_secs = sanitize_transition_secs(transition_secs);
        let (target_name, target_buses) = match self.resolve_dominant_snapshot() {
            Some(snap) => (Some(snap.name.clone()), snap.buses.clone()),
            None => (None, self.baseline.clone()),
        };

        let same_target = self.dominant_snapshot == target_name
            && self
                .transition
                .as_ref()
                .is_none_or(|tr| tr.target_name == target_name && tr.to == target_buses);
        if same_target && !self.needs_reblend(&target_buses) {
            return;
        }

        self.dominant_snapshot = target_name.clone();
        if duration_secs <= 1e-6 {
            self.transition = None;
            for bus in AudioBus::ALL {
                let state = target_buses
                    .get(&bus)
                    .copied()
                    .unwrap_or_else(|| AudioBusSnapshotState::for_bus_default(bus));
                self.current.insert(bus, state.to_blended_state());
            }
        } else {
            self.transition = Some(SnapshotTransition {
                from: self.current.clone(),
                to: target_buses,
                elapsed_secs: 0.0,
                duration_secs,
                target_name,
            });
        }
    }

    fn needs_reblend(&self, target_buses: &BTreeMap<AudioBus, AudioBusSnapshotState>) -> bool {
        for bus in AudioBus::ALL {
            let cur = self.current_bus_state(bus);
            let target = target_buses
                .get(&bus)
                .copied()
                .unwrap_or_else(|| AudioBusSnapshotState::for_bus_default(bus))
                .to_blended_state();
            if (cur.gain - target.gain).abs() > 1e-5
                || cur.muted != target.muted
                || (cur.lowpass_cutoff_hz - target.lowpass_cutoff_hz).abs() > 1e-2
            {
                return true;
            }
        }
        false
    }
}

fn sanitize_transition_secs(secs: f32) -> f32 {
    if secs.is_finite() && secs > 0.0 {
        secs.clamp(0.0, MAX_SNAPSHOT_TRANSITION_SECS)
    } else {
        0.0
    }
}

fn blend_bus_state(
    from: AudioBusBlendedState,
    to: AudioBusSnapshotState,
    t: f32,
) -> AudioBusBlendedState {
    let clean_t = t.clamp(0.0, 1.0);
    let from_gain = if from.gain.is_finite() {
        from.gain.clamp(0.0, 1.0)
    } else {
        0.0
    };
    let to_gain = to.effective_gain();
    let gain = (from_gain + (to_gain - from_gain) * clean_t).clamp(0.0, 1.0);

    let from_lpf = if from.lowpass_cutoff_hz.is_finite() {
        from.lowpass_cutoff_hz
            .clamp(MIN_LPF_CUTOFF_HZ, MAX_LPF_CUTOFF_HZ)
    } else {
        DEFAULT_UNOCCLUDED_LPF_CUTOFF_HZ
    };
    let to_lpf = to
        .lowpass_cutoff_hz
        .clamp(MIN_LPF_CUTOFF_HZ, MAX_LPF_CUTOFF_HZ);
    let ratio = (to_lpf / from_lpf).clamp(1e-4, 1e4);
    let lowpass_cutoff_hz =
        (from_lpf * ratio.powf(clean_t)).clamp(from_lpf.min(to_lpf), from_lpf.max(to_lpf));

    AudioBusBlendedState {
        gain,
        muted: gain <= 1e-5,
        lowpass_cutoff_hz,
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

fn hash_i32(state: &mut u64, value: i32) {
    hash_bytes(state, &value.to_le_bytes());
}

fn hash_u32(state: &mut u64, value: u32) {
    hash_bytes(state, &value.to_le_bytes());
}

fn hash_u64(state: &mut u64, value: u64) {
    hash_bytes(state, &value.to_le_bytes());
}

fn hash_str(state: &mut u64, text: &str) {
    hash_u64(state, text.len() as u64);
    hash_bytes(state, text.as_bytes());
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

fn hash_snapshot_state(state: &mut u64, bus_state: AudioBusSnapshotState) {
    hash_f32(state, bus_state.gain);
    hash_u8(state, u8::from(bus_state.muted));
    hash_f32(state, bus_state.lowpass_cutoff_hz);
}

fn hash_blended_state(state: &mut u64, bus_state: AudioBusBlendedState) {
    hash_f32(state, bus_state.gain);
    hash_u8(state, u8::from(bus_state.muted));
    hash_f32(state, bus_state.lowpass_cutoff_hz);
}
