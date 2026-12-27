use std::collections::BTreeMap;

use unbound_engine_core::{Blake3Hasher, DeterministicHasher, PieParticipant, Vec2};

use crate::InputRuntime;
use crate::error::InputError;
use crate::queue::{PendingInputQueue, RawInputEvent};
use crate::replay_codec::{InputReplayCodec, TickInputEvent};
use crate::types::{
    ActionSnapshot, GamepadAxis, GamepadButton, GamepadId, KeyCode, MouseButton, canonical_f32,
};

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

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct InputMacroStep {
    pub tick_offset: u64,
    pub event: RawInputEvent,
}

impl InputMacroStep {
    #[must_use]
    pub fn new(tick_offset: u64, event: RawInputEvent) -> Self {
        Self {
            tick_offset,
            event: sanitize_raw_input_event(event),
        }
    }

    #[must_use]
    pub const fn key(tick_offset: u64, code: KeyCode, pressed: bool) -> Self {
        Self {
            tick_offset,
            event: RawInputEvent::Key { code, pressed },
        }
    }

    #[must_use]
    pub const fn mouse_button(tick_offset: u64, button: MouseButton, pressed: bool) -> Self {
        Self {
            tick_offset,
            event: RawInputEvent::MouseButton { button, pressed },
        }
    }

    #[must_use]
    pub fn mouse_delta(tick_offset: u64, delta: Vec2) -> Self {
        Self::new(tick_offset, RawInputEvent::MouseDelta { delta })
    }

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

    #[must_use]
    pub fn gamepad_axis(tick_offset: u64, id: GamepadId, axis: GamepadAxis, value: f32) -> Self {
        Self::new(tick_offset, RawInputEvent::GamepadAxis { id, axis, value })
    }

    #[must_use]
    pub const fn focus_changed(tick_offset: u64, focused: bool) -> Self {
        Self {
            tick_offset,
            event: RawInputEvent::WindowFocusChanged { focused },
        }
    }

    #[must_use]
    pub const fn focus_lost(tick_offset: u64) -> Self {
        Self::focus_changed(tick_offset, false)
    }

    #[must_use]
    pub const fn focus_gained(tick_offset: u64) -> Self {
        Self::focus_changed(tick_offset, true)
    }

    #[must_use]
    pub fn canonical(self) -> Self {
        Self {
            tick_offset: self.tick_offset,
            event: sanitize_raw_input_event(self.event),
        }
    }

    #[must_use]
    pub fn bit_eq(&self, other: &Self) -> bool {
        TickInputEvent::new(self.tick_offset, self.event)
            .bit_eq(&TickInputEvent::new(other.tick_offset, other.event))
    }
}

#[derive(Debug, Clone)]
struct InputScriptPlayerPieSnapshot {
    schedule: BTreeMap<u64, Vec<RawInputEvent>>,
    start_tick: u64,
    active: bool,
}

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

    #[must_use]
    pub fn with_start_tick(start_tick: u64) -> Self {
        Self {
            start_tick,
            ..Self::new()
        }
    }

    #[must_use]
    pub fn from_steps<I: IntoIterator<Item = InputMacroStep>>(start_tick: u64, steps: I) -> Self {
        let mut player = Self::with_start_tick(start_tick);
        player.extend_steps(steps);
        player
    }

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

    pub fn from_replay_codec_bytes(bytes: &[u8]) -> Result<Self, InputError> {
        let (header, events) = InputReplayCodec::decode_with_header(bytes)?;
        let mut player = Self::with_start_tick(header.base_tick);
        for ev in events {
            let offset = ev.tick.saturating_sub(header.base_tick);
            player.push_step(InputMacroStep::new(offset, ev.event));
        }
        Ok(player)
    }

    pub fn push_step(&mut self, step: InputMacroStep) -> &mut Self {
        let clean = step.canonical();
        self.schedule
            .entry(clean.tick_offset)
            .or_default()
            .push(clean.event);
        self
    }

    pub fn extend_steps<I: IntoIterator<Item = InputMacroStep>>(&mut self, steps: I) -> &mut Self {
        for step in steps {
            self.push_step(step);
        }
        self
    }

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

    pub fn push_axis(
        &mut self,
        tick_offset: u64,
        id: GamepadId,
        axis: GamepadAxis,
        value: f32,
    ) -> &mut Self {
        self.push_step(InputMacroStep::gamepad_axis(tick_offset, id, axis, value))
    }

    pub fn push_focus_lost(&mut self, tick_offset: u64) -> &mut Self {
        self.push_step(InputMacroStep::focus_lost(tick_offset))
    }

    pub fn push_focus_gained(&mut self, tick_offset: u64) -> &mut Self {
        self.push_step(InputMacroStep::focus_gained(tick_offset))
    }

    pub fn set_start_tick(&mut self, start_tick: u64) {
        self.start_tick = start_tick;
    }

    #[must_use]
    pub const fn start_tick(&self) -> u64 {
        self.start_tick
    }

    pub fn set_active(&mut self, active: bool) {
        self.active = active;
    }

    #[must_use]
    pub const fn is_active(&self) -> bool {
        self.active
    }

    #[must_use]
    pub fn step_count(&self) -> usize {
        self.schedule.values().map(Vec::len).sum()
    }

    #[must_use]
    pub fn scheduled_tick_count(&self) -> usize {
        self.schedule.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.schedule.is_empty()
    }

    #[must_use]
    pub fn max_tick_offset(&self) -> u64 {
        self.schedule.keys().next_back().copied().unwrap_or(0)
    }

    #[must_use]
    pub const fn last_dispatched_tick(&self) -> Option<u64> {
        self.last_dispatched_tick
    }

    #[must_use]
    pub const fn injected_event_count(&self) -> u64 {
        self.injected_event_count
    }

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

    pub fn clear(&mut self) {
        self.schedule.clear();
        self.reset_playback();
    }

    pub fn reset_playback(&mut self) {
        self.last_dispatched_tick = None;
        self.injected_event_count = 0;
    }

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

    pub fn to_replay_codec_bytes(&self) -> Result<Vec<u8>, InputError> {
        let events = self.to_tick_events();
        InputReplayCodec::encode(&events)
    }

    pub fn collect_events_for_tick(&mut self, tick: u64) -> Vec<RawInputEvent> {
        let mut out = Vec::new();
        let _ = self.collect_events_for_tick_into(tick, &mut out);
        out
    }

    pub fn collect_events_for_tick_into(
        &mut self,
        tick: u64,
        out: &mut Vec<RawInputEvent>,
    ) -> usize {
        out.clear();
        if !self.active {
            return 0;
        }
        if let Some(prev) = self.last_dispatched_tick
            && tick <= prev
        {
            return 0;
        }
        let Some(offset) = tick.checked_sub(self.start_tick) else {
            return 0;
        };
        self.last_dispatched_tick = Some(tick);
        let Some(events) = self.schedule.get(&offset) else {
            return 0;
        };
        out.extend(events.iter().copied().map(sanitize_raw_input_event));
        self.injected_event_count = self.injected_event_count.saturating_add(out.len() as u64);
        out.len()
    }

    pub fn inject_into_queue(&mut self, tick: u64, queue: &mut PendingInputQueue) -> usize {
        if !self.active {
            return 0;
        }
        if let Some(prev) = self.last_dispatched_tick
            && tick <= prev
        {
            return 0;
        }
        let Some(offset) = tick.checked_sub(self.start_tick) else {
            return 0;
        };
        self.last_dispatched_tick = Some(tick);
        let Some(events) = self.schedule.get(&offset) else {
            return 0;
        };
        let count = events.len();
        for &ev in events {
            queue.push(sanitize_raw_input_event(ev));
        }
        self.injected_event_count = self.injected_event_count.saturating_add(count as u64);
        count
    }

    pub fn inject_into_runtime(&mut self, tick: u64, runtime: &mut InputRuntime) -> usize {
        self.inject_into_queue(tick, &mut runtime.queue)
    }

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

pub(crate) fn write_raw_event_hash(event: RawInputEvent, hasher: &mut DeterministicHasher) {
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

pub(crate) fn write_raw_event_blake3(event: RawInputEvent, hasher: &mut Blake3Hasher) {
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
        assert!(player.collect_events_for_tick(u64::MAX - 2).is_empty());
        let exported = player.to_tick_events();
        assert_eq!(exported.len(), 1);
        assert_eq!(exported[0].tick, u64::MAX - 2);
    }
}
