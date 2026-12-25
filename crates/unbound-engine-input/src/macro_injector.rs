//! 确定性输入宏调度器与回放注入器（`InputScriptPlayer` / `InputMacroStep`）。
//!
//! 特性：
//! - 基于 `BTreeMap<u64, Vec<RawInputEvent>>` 按精确逻辑 Tick 偏移调度按键、鼠标、手柄轴值与窗口失焦事件（零 `HashMap`/`HashSet`）；
//! - 自动执行非有限浮点值（`NaN`/`±Inf`/`-0.0`）零 panic 清洗，兼容 `InputReplayCodec` 紧凑二进制流往返；
//! - 越界 Tick 与加法溢出全程采用 checked/saturating 算术防护，零 panic；
//! - 实现 `PieParticipant` 接口，支持正常退出与 mid-PIE panic 回滚后的逐比特零残留复位。

use std::collections::BTreeMap;

use unbound_engine_core::{Blake3Hasher, DeterministicHasher, PieParticipant, Vec2};

use crate::InputRuntime;
use crate::error::InputError;
use crate::queue::{PendingInputQueue, RawInputEvent};
use crate::replay_codec::{InputReplayCodec, TickInputEvent};
use crate::types::{
    ActionSnapshot, GamepadAxis, GamepadButton, GamepadId, KeyCode, MouseButton, canonical_f32,
};

/// 清洗单个 `RawInputEvent` 中的浮点字段（`-0.0 -> +0.0`、`NaN/±Inf -> 0.0`）。
#[must_use]
pub fn sanitize_raw_input_event(event: RawInputEvent) -> RawInputEvent {
    match event {
        RawInputEvent::MouseDelta { delta } => RawInputEvent::MouseDelta {
            delta: Vec2::new(canonical_f32(delta.x), canonical_f32(delta.y)),
        },
        RawInputEvent::GamepadAxis { id, axis, value } => RawInputEvent::GamepadAxis {
            id,
            axis,
            value: canonical_f32(value),
        },
        other => other,
    }
}

/// 确定性输入宏单步指令（按相对起始 Tick 的精确逻辑偏移触发）。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct InputMacroStep {
    /// 相对宏起始 Tick 的精确逻辑偏移量。
    pub tick_offset: u64,
    /// 在该偏移 Tick 注入的原始输入事件。
    pub event: RawInputEvent,
}

impl InputMacroStep {
    /// 构造并清洗一条确定性输入宏步骤。
    #[must_use]
    pub fn new(tick_offset: u64, event: RawInputEvent) -> Self {
        Self {
            tick_offset,
            event: sanitize_raw_input_event(event),
        }
    }

    /// 构造键盘按键按下/松开宏步骤。
    #[must_use]
    pub const fn key(tick_offset: u64, code: KeyCode, pressed: bool) -> Self {
        Self {
            tick_offset,
            event: RawInputEvent::Key { code, pressed },
        }
    }

    /// 构造鼠标按键按下/松开宏步骤。
    #[must_use]
    pub const fn mouse_button(tick_offset: u64, button: MouseButton, pressed: bool) -> Self {
        Self {
            tick_offset,
            event: RawInputEvent::MouseButton { button, pressed },
        }
    }

    /// 构造鼠标相对位移宏步骤（自动清洗非有限值）。
    #[must_use]
    pub fn mouse_delta(tick_offset: u64, delta: Vec2) -> Self {
        Self::new(tick_offset, RawInputEvent::MouseDelta { delta })
    }

    /// 构造手柄按键按下/松开宏步骤。
    #[must_use]
    pub const fn gamepad_button(
        tick_offset: u64,
        id: GamepadId,
        button: GamepadButton,
        pressed: bool,
    ) -> Self {
        Self {
            tick_offset,
            event: RawInputEvent::GamepadButton {
                id,
                button,
                pressed,
            },
        }
    }

    /// 构造手柄模拟轴宏步骤（自动清洗 `NaN`/`±Inf`/`-0.0`）。
    #[must_use]
    pub fn gamepad_axis(tick_offset: u64, id: GamepadId, axis: GamepadAxis, value: f32) -> Self {
        Self::new(tick_offset, RawInputEvent::GamepadAxis { id, axis, value })
    }

    /// 构造窗口焦点切换宏步骤。
    #[must_use]
    pub const fn focus_changed(tick_offset: u64, focused: bool) -> Self {
        Self {
            tick_offset,
            event: RawInputEvent::WindowFocusChanged { focused },
        }
    }

    /// 构造窗口失焦宏步骤。
    #[must_use]
    pub const fn focus_lost(tick_offset: u64) -> Self {
        Self::focus_changed(tick_offset, false)
    }

    /// 构造窗口重新获得焦点宏步骤。
    #[must_use]
    pub const fn focus_gained(tick_offset: u64) -> Self {
        Self::focus_changed(tick_offset, true)
    }

    /// 返回经过浮点规范化清洗后的步骤副本。
    #[must_use]
    pub fn canonical(self) -> Self {
        Self {
            tick_offset: self.tick_offset,
            event: sanitize_raw_input_event(self.event),
        }
    }

    /// 执行逐比特规范相等比较。
    #[must_use]
    pub fn bit_eq(&self, other: &Self) -> bool {
        TickInputEvent::new(self.tick_offset, self.event)
            .bit_eq(&TickInputEvent::new(other.tick_offset, other.event))
    }
}

/// 编辑器态快照：退出 PIE 时恢复宏脚本配置并清零全部瞬态播放游标。
#[derive(Debug, Clone)]
struct InputScriptPlayerPieSnapshot {
    schedule: BTreeMap<u64, Vec<RawInputEvent>>,
    start_tick: u64,
    active: bool,
}

/// 确定性输入宏脚本调度器与回放注入器。
///
/// 按精确逻辑 `tick = start_tick + tick_offset` 向 `PendingInputQueue` 或 `InputRuntime`
/// 注入原始事件，保证同 Tick 多事件保序、单 Tick 不重复注入，并完整支持 `InputReplayCodec`
/// 闭环往返与 `PieParticipant` 零残留复位。
#[derive(Debug, Clone)]
pub struct InputScriptPlayer {
    schedule: BTreeMap<u64, Vec<RawInputEvent>>,
    start_tick: u64,
    active: bool,
    last_dispatched_tick: Option<u64>,
    injected_event_count: u64,
    pie_snapshot: Option<Box<InputScriptPlayerPieSnapshot>>,
}

impl Default for InputScriptPlayer {
    fn default() -> Self {
        Self::new()
    }
}

impl InputScriptPlayer {
    /// 创建起始 Tick 为 `0` 且处于激活状态的空宏调度器。
    #[must_use]
    pub fn new() -> Self {
        Self {
            schedule: BTreeMap::new(),
            start_tick: 0,
            active: true,
            last_dispatched_tick: None,
            injected_event_count: 0,
            pie_snapshot: None,
        }
    }

    /// 创建指定起始逻辑 Tick 的空宏调度器。
    #[must_use]
    pub fn with_start_tick(start_tick: u64) -> Self {
        Self {
            start_tick,
            ..Self::new()
        }
    }

    /// 从宏步骤迭代器构建调度器（自动按 `tick_offset` 聚合与清洗浮点值）。
    #[must_use]
    pub fn from_steps<I: IntoIterator<Item = InputMacroStep>>(start_tick: u64, steps: I) -> Self {
        let mut player = Self::with_start_tick(start_tick);
        player.extend_steps(steps);
        player
    }

    /// 从带绝对 Tick 的 `TickInputEvent` 切片构建调度器。
    ///
    /// 以切片中最小 Tick 作为 `start_tick`，其余事件自动转换为相对偏移量；空切片返回默认空调度器。
    #[must_use]
    pub fn from_tick_events(events: &[TickInputEvent]) -> Self {
        let Some(min_tick) = events.iter().map(|ev| ev.tick).min() else {
            return Self::new();
        };
        let mut player = Self::with_start_tick(min_tick);
        for ev in events {
            let offset = ev.tick.saturating_sub(min_tick);
            player.push_step(InputMacroStep::new(offset, ev.event));
        }
        player
    }

    /// 从 `InputReplayCodec` 编码的紧凑二进制字节流解码并构建宏调度器。
    pub fn from_replay_codec_bytes(bytes: &[u8]) -> Result<Self, InputError> {
        let (header, events) = InputReplayCodec::decode_with_header(bytes)?;
        let mut player = Self::with_start_tick(header.base_tick);
        for ev in events {
            let offset = ev.tick.saturating_sub(header.base_tick);
            player.push_step(InputMacroStep::new(offset, ev.event));
        }
        Ok(player)
    }

    /// 追加单条宏步骤（自动清洗非有限浮点值）。
    pub fn push_step(&mut self, step: InputMacroStep) -> &mut Self {
        let clean = step.canonical();
        self.schedule
            .entry(clean.tick_offset)
            .or_default()
            .push(clean.event);
        self
    }

    /// 批量追加宏步骤。
    pub fn extend_steps<I: IntoIterator<Item = InputMacroStep>>(&mut self, steps: I) -> &mut Self {
        for step in steps {
            self.push_step(step);
        }
        self
    }

    /// 快捷编排一次按键点按/长按（在 `press_offset` 按下，并在 `press_offset + hold_ticks` 松开）。
    ///
    /// 若 `hold_ticks == 0`，按下与松开在同一逻辑 Tick 内先后注入（覆盖快按不丢边沿场景）；
    /// 若加法将溢出 `u64::MAX`，释放事件安全跳过且不发生 panic。
    pub fn push_key_hold(
        &mut self,
        press_offset: u64,
        hold_ticks: u64,
        code: KeyCode,
    ) -> &mut Self {
        self.push_step(InputMacroStep::key(press_offset, code, true));
        if let Some(release_offset) = press_offset.checked_add(hold_ticks) {
            self.push_step(InputMacroStep::key(release_offset, code, false));
        }
        self
    }

    /// 快捷编排一条手柄轴值注入步骤（自动清洗非有限值）。
    pub fn push_axis(
        &mut self,
        tick_offset: u64,
        id: GamepadId,
        axis: GamepadAxis,
        value: f32,
    ) -> &mut Self {
        self.push_step(InputMacroStep::gamepad_axis(tick_offset, id, axis, value))
    }

    /// 快捷编排窗口失焦事件。
    pub fn push_focus_lost(&mut self, tick_offset: u64) -> &mut Self {
        self.push_step(InputMacroStep::focus_lost(tick_offset))
    }

    /// 快捷编排窗口恢复焦点事件。
    pub fn push_focus_gained(&mut self, tick_offset: u64) -> &mut Self {
        self.push_step(InputMacroStep::focus_gained(tick_offset))
    }

    /// 设置宏起始逻辑 Tick。
    pub fn set_start_tick(&mut self, start_tick: u64) {
        self.start_tick = start_tick;
    }

    /// 返回当前宏起始逻辑 Tick。
    #[must_use]
    pub const fn start_tick(&self) -> u64 {
        self.start_tick
    }

    /// 启用或暂停宏调度注入。
    pub fn set_active(&mut self, active: bool) {
        self.active = active;
    }

    /// 返回宏调度器当前是否处于激活状态。
    #[must_use]
    pub const fn is_active(&self) -> bool {
        self.active
    }

    /// 返回已编排的事件总条数。
    #[must_use]
    pub fn step_count(&self) -> usize {
        self.schedule.values().map(Vec::len).sum()
    }

    /// 返回已编排的独立偏移 Tick 数量。
    #[must_use]
    pub fn scheduled_tick_count(&self) -> usize {
        self.schedule.len()
    }

    /// 返回调度表是否为空。
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.schedule.is_empty()
    }

    /// 返回最大相对偏移 Tick（空表返回 `0`）。
    #[must_use]
    pub fn max_tick_offset(&self) -> u64 {
        self.schedule.keys().next_back().copied().unwrap_or(0)
    }

    /// 返回最近一次执行过分发的逻辑 Tick。
    #[must_use]
    pub const fn last_dispatched_tick(&self) -> Option<u64> {
        self.last_dispatched_tick
    }

    /// 返回自上次复位以来累计注入的事件总数。
    #[must_use]
    pub const fn injected_event_count(&self) -> u64 {
        self.injected_event_count
    }

    /// 判断截至当前已分发 Tick，宏脚本是否已全部播完。
    #[must_use]
    pub fn is_finished(&self) -> bool {
        let Some(&last_offset) = self.schedule.keys().next_back() else {
            return true;
        };
        let Some(last_tick) = self.last_dispatched_tick else {
            return false;
        };
        match self.start_tick.checked_add(last_offset) {
            Some(end_tick) => last_tick >= end_tick,
            None => true,
        }
    }

    /// 清空全部已编排步骤并复位播放游标。
    pub fn clear(&mut self) {
        self.schedule.clear();
        self.reset_playback();
    }

    /// 仅复位瞬态播放游标与累计计数，保留编排好的宏步骤与起始 Tick。
    pub fn reset_playback(&mut self) {
        self.last_dispatched_tick = None;
        self.injected_event_count = 0;
    }

    /// 将当前编排表导出为按绝对 Tick 升序排列的 `TickInputEvent` 序列。
    ///
    /// 若 `start_tick + offset` 溢出 `u64::MAX`，该不可达偏移会被安全跳过而绝不 panic。
    #[must_use]
    pub fn to_tick_events(&self) -> Vec<TickInputEvent> {
        let mut out = Vec::with_capacity(self.step_count());
        for (&offset, events) in &self.schedule {
            let Some(abs_tick) = self.start_tick.checked_add(offset) else {
                continue;
            };
            for &ev in events {
                out.push(TickInputEvent::new(abs_tick, sanitize_raw_input_event(ev)));
            }
        }
        out
    }

    /// 将当前编排表编码为 `InputReplayCodec` 紧凑二进制字节流。
    pub fn to_replay_codec_bytes(&self) -> Result<Vec<u8>, InputError> {
        let events = self.to_tick_events();
        InputReplayCodec::encode(&events)
    }

    /// 收集指定逻辑 `tick` 应注入的全部原始事件，并推进内部防重游标。
    ///
    /// - 若调度器未激活、`tick < start_tick` 或该 `tick` 已分发过（含乱序回退 Tick），返回空集合；
    /// - 返回的所有事件均经过浮点规范化清洗。
    pub fn collect_events_for_tick(&mut self, tick: u64) -> Vec<RawInputEvent> {
        if !self.active {
            return Vec::new();
        }
        if let Some(prev) = self.last_dispatched_tick
            && tick <= prev
        {
            return Vec::new();
        }
        let Some(offset) = tick.checked_sub(self.start_tick) else {
            return Vec::new();
        };
        self.last_dispatched_tick = Some(tick);
        let Some(events) = self.schedule.get(&offset) else {
            return Vec::new();
        };
        let sanitized: Vec<RawInputEvent> = events
            .iter()
            .copied()
            .map(sanitize_raw_input_event)
            .collect();
        self.injected_event_count = self
            .injected_event_count
            .saturating_add(sanitized.len() as u64);
        sanitized
    }

    /// 向 `PendingInputQueue` 注入指定逻辑 `tick` 的宏事件，返回实际注入条数。
    pub fn inject_into_queue(&mut self, tick: u64, queue: &mut PendingInputQueue) -> usize {
        let events = self.collect_events_for_tick(tick);
        let count = events.len();
        queue.extend(events);
        count
    }

    /// 向 `InputRuntime` 注入指定逻辑 `tick` 的宏事件，返回实际注入条数。
    pub fn inject_into_runtime(&mut self, tick: u64, runtime: &mut InputRuntime) -> usize {
        self.inject_into_queue(tick, &mut runtime.queue)
    }

    /// 在单个固定步进 Tick 中先按偏移注入宏事件（仅在帧首个 FixedUpdate Tick 注入），
    /// 再驱动 `InputRuntime::step_fixed_tick` 返回该 Tick 的 `ActionSnapshot`。
    pub fn step_runtime_tick<'a>(
        &mut self,
        tick: u64,
        is_first_fixed_tick_in_frame: bool,
        runtime: &'a mut InputRuntime,
    ) -> &'a ActionSnapshot {
        if is_first_fixed_tick_in_frame {
            let _ = self.inject_into_runtime(tick, runtime);
        }
        runtime.step_fixed_tick(tick, is_first_fixed_tick_in_frame)
    }

    /// 计算 64 位确定性状态哈希（覆盖编排表、起始 Tick、激活标志与播放游标）。
    #[must_use]
    pub fn state_hash_u64(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        hasher.write_u64(self.start_tick);
        hasher.write_bytes(&[u8::from(self.active)]);
        match self.last_dispatched_tick {
            None => hasher.write_bytes(&[0]),
            Some(t) => {
                hasher.write_bytes(&[1]);
                hasher.write_u64(t);
            }
        }
        hasher.write_u64(self.injected_event_count);
        hasher.write_u64(self.schedule.len() as u64);
        for (&offset, events) in &self.schedule {
            hasher.write_u64(offset);
            hasher.write_u64(events.len() as u64);
            for &ev in events {
                write_raw_event_hash(ev, &mut hasher);
            }
        }
        hasher.finish()
    }

    /// 将调度器完整确定性状态写入 `Blake3Hasher`。
    pub fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.start_tick);
        hasher.write_bool(self.active);
        match self.last_dispatched_tick {
            None => hasher.write_bytes(&[0]),
            Some(t) => {
                hasher.write_bytes(&[1]);
                hasher.write_u64(t);
            }
        }
        hasher.write_u64(self.injected_event_count);
        hasher.write_u64(self.schedule.len() as u64);
        for (&offset, events) in &self.schedule {
            hasher.write_u64(offset);
            hasher.write_u64(events.len() as u64);
            for &ev in events {
                write_raw_event_blake3(ev, hasher);
            }
        }
    }
}

impl PieParticipant for InputScriptPlayer {
    fn participant_name(&self) -> &'static str {
        "input_script_player"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(Box::new(InputScriptPlayerPieSnapshot {
            schedule: self.schedule.clone(),
            start_tick: self.start_tick,
            active: self.active,
        }));
    }

    fn reset_pie_state(&mut self) {
        self.reset_playback();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.schedule = snapshot.schedule;
            self.start_tick = snapshot.start_tick;
            self.active = snapshot.active;
            self.reset_playback();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        self.write_blake3(&mut hasher);
        hasher.finalize()
    }
}

fn write_raw_event_hash(event: RawInputEvent, hasher: &mut DeterministicHasher) {
    match sanitize_raw_input_event(event) {
        RawInputEvent::Key { code, pressed } => {
            hasher.write_bytes(&[0, u8::from(pressed)]);
            hasher.write_u32(code as u32);
        }
        RawInputEvent::MouseButton { button, pressed } => {
            hasher.write_bytes(&[1, u8::from(pressed)]);
            hasher.write_u32(button as u32);
        }
        RawInputEvent::MouseDelta { delta } => {
            hasher.write_bytes(&[2]);
            hasher.write_vec2(delta);
        }
        RawInputEvent::GamepadConnected { id } => {
            hasher.write_bytes(&[3]);
            hasher.write_u32(id.0);
        }
        RawInputEvent::GamepadDisconnected { id } => {
            hasher.write_bytes(&[4]);
            hasher.write_u32(id.0);
        }
        RawInputEvent::GamepadButton {
            id,
            button,
            pressed,
        } => {
            hasher.write_bytes(&[5, u8::from(pressed)]);
            hasher.write_u32(id.0);
            hasher.write_u32(button as u32);
        }
        RawInputEvent::GamepadAxis { id, axis, value } => {
            hasher.write_bytes(&[6]);
            hasher.write_u32(id.0);
            hasher.write_u32(axis as u32);
            hasher.write_f32(value);
        }
        RawInputEvent::WindowFocusChanged { focused } => {
            hasher.write_bytes(&[7, u8::from(focused)]);
        }
    }
}

fn write_raw_event_blake3(event: RawInputEvent, hasher: &mut Blake3Hasher) {
    match sanitize_raw_input_event(event) {
        RawInputEvent::Key { code, pressed } => {
            hasher.write_bytes(&[0, u8::from(pressed)]);
            hasher.write_u32(code as u32);
        }
        RawInputEvent::MouseButton { button, pressed } => {
            hasher.write_bytes(&[1, u8::from(pressed)]);
            hasher.write_u32(button as u32);
        }
        RawInputEvent::MouseDelta { delta } => {
            hasher.write_bytes(&[2]);
            hasher.write_vec2(delta);
        }
        RawInputEvent::GamepadConnected { id } => {
            hasher.write_bytes(&[3]);
            hasher.write_u32(id.0);
        }
        RawInputEvent::GamepadDisconnected { id } => {
            hasher.write_bytes(&[4]);
            hasher.write_u32(id.0);
        }
        RawInputEvent::GamepadButton {
            id,
            button,
            pressed,
        } => {
            hasher.write_bytes(&[5, u8::from(pressed)]);
            hasher.write_u32(id.0);
            hasher.write_u32(button as u32);
        }
        RawInputEvent::GamepadAxis { id, axis, value } => {
            hasher.write_bytes(&[6]);
            hasher.write_u32(id.0);
            hasher.write_u32(axis as u32);
            hasher.write_f32(value);
        }
        RawInputEvent::WindowFocusChanged { focused } => {
            hasher.write_bytes(&[7, u8::from(focused)]);
        }
    }
}

#[cfg(test)]
mod tests {
    use unbound_engine_core::Vec2;

    use super::{InputMacroStep, InputScriptPlayer};
    use crate::queue::RawInputEvent;
    use crate::types::{GamepadAxis, GamepadId, KeyCode};

    #[test]
    fn macro_step_sanitizes_non_finite_floats() {
        let axis = InputMacroStep::gamepad_axis(0, GamepadId(0), GamepadAxis::LeftStickX, f32::NAN);
        match axis.event {
            RawInputEvent::GamepadAxis { value, .. } => {
                assert_eq!(value.to_bits(), 0.0_f32.to_bits());
            }
            other => panic!("unexpected event variant: {other:?}"),
        }

        let delta = InputMacroStep::mouse_delta(1, Vec2::new(-0.0, f32::NEG_INFINITY));
        match delta.event {
            RawInputEvent::MouseDelta { delta } => {
                assert_eq!(delta.x.to_bits(), 0.0_f32.to_bits());
                assert_eq!(delta.y.to_bits(), 0.0_f32.to_bits());
            }
            other => panic!("unexpected event variant: {other:?}"),
        }
    }

    #[test]
    fn overflow_and_pre_start_ticks_never_panic() {
        let mut player = InputScriptPlayer::with_start_tick(u64::MAX - 2);
        player.push_key_hold(0, 10, KeyCode::Space);
        player.push_step(InputMacroStep::key(5, KeyCode::KeyW, true));

        assert!(player.collect_events_for_tick(0).is_empty());
        assert_eq!(player.collect_events_for_tick(u64::MAX - 2).len(), 1);
        // 相同 Tick 二次采集不重复注入
        assert!(player.collect_events_for_tick(u64::MAX - 2).is_empty());
        // 越界不可达偏移在导出时被安全跳过
        let exported = player.to_tick_events();
        assert_eq!(exported.len(), 1);
        assert_eq!(exported[0].tick, u64::MAX - 2);
    }
}
