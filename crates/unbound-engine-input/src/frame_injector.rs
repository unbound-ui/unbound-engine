use std::collections::BTreeMap;

use unbound_engine_core::{Blake3Hasher, DeterministicHasher, Vec2};

use crate::error::InputError;
use crate::macro_injector::{
    InputScriptPlayer, sanitize_raw_input_event, write_raw_event_blake3, write_raw_event_hash,
};
use crate::queue::{InputSource, RawInputEvent};
use crate::replay::{ReplayFile, ReplayPlayer};
use crate::replay_codec::{InputReplayCodec, TickInputEvent};
use crate::types::{
    ActionId, ActionSnapshot, ActionValue, GamepadAxis, GamepadButton, GamepadId, KeyCode,
    MouseButton,
};
use crate::{InputRuntime, InputRuntimeSnapshot};

#[derive(Debug, Clone, PartialEq)]
pub struct SyntheticInputFrame {
    pub tick: u64,
    pub is_first_fixed_tick_in_frame: bool,
    pub events: Vec<RawInputEvent>,
    pub action_overrides: BTreeMap<ActionId, ActionValue>,
}

impl SyntheticInputFrame {
    #[must_use]
    pub fn new(tick: u64) -> Self {
        Self {
            tick,
            is_first_fixed_tick_in_frame: true,
            events: Vec::new(),
            action_overrides: BTreeMap::new(),
        }
    }

    #[must_use]
    pub const fn with_first_fixed_tick(mut self, is_first: bool) -> Self {
        self.is_first_fixed_tick_in_frame = is_first;
        self
    }

    #[must_use]
    pub fn with_event(mut self, event: RawInputEvent) -> Self {
        self.events.push(sanitize_raw_input_event(event));
        self
    }

    #[must_use]
    pub fn with_events<I: IntoIterator<Item = RawInputEvent>>(mut self, events: I) -> Self {
        for event in events {
            self.events.push(sanitize_raw_input_event(event));
        }
        self
    }

    #[must_use]
    pub fn with_key(self, code: KeyCode, pressed: bool) -> Self {
        self.with_event(RawInputEvent::Key { code, pressed })
    }

    #[must_use]
    pub fn with_mouse_button(self, button: MouseButton, pressed: bool) -> Self {
        self.with_event(RawInputEvent::MouseButton { button, pressed })
    }

    #[must_use]
    pub fn with_mouse_delta(self, delta: Vec2) -> Self {
        self.with_event(RawInputEvent::MouseDelta { delta })
    }

    #[must_use]
    pub fn with_gamepad_button(self, id: GamepadId, button: GamepadButton, pressed: bool) -> Self {
        self.with_event(RawInputEvent::GamepadButton {
            id,
            button,
            pressed,
        })
    }

    #[must_use]
    pub fn with_gamepad_axis(self, id: GamepadId, axis: GamepadAxis, value: f32) -> Self {
        self.with_event(RawInputEvent::GamepadAxis { id, axis, value })
    }

    #[must_use]
    pub fn with_focus(self, focused: bool) -> Self {
        self.with_event(RawInputEvent::WindowFocusChanged { focused })
    }

    #[must_use]
    pub fn with_action_override(mut self, action: ActionId, value: ActionValue) -> Self {
        self.action_overrides.insert(action, value.canonical());
        self
    }

    #[must_use]
    pub fn canonical(mut self) -> Self {
        for event in &mut self.events {
            *event = sanitize_raw_input_event(*event);
        }
        for value in self.action_overrides.values_mut() {
            *value = value.canonical();
        }
        self
    }

    pub fn write_hash(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(self.tick);
        hasher.write_bytes(&[u8::from(self.is_first_fixed_tick_in_frame)]);
        hasher.write_u64(self.events.len() as u64);
        for &ev in &self.events {
            write_raw_event_hash(ev, hasher);
        }
        hasher.write_u64(self.action_overrides.len() as u64);
        for (action, value) in &self.action_overrides {
            hasher.write_u32(action.0);
            value.write_hash(hasher);
        }
    }

    pub fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.tick);
        hasher.write_bool(self.is_first_fixed_tick_in_frame);
        hasher.write_u64(self.events.len() as u64);
        for &ev in &self.events {
            write_raw_event_blake3(ev, hasher);
        }
        hasher.write_u64(self.action_overrides.len() as u64);
        for (action, value) in &self.action_overrides {
            hasher.write_u32(action.0);
            value.write_blake3(hasher);
        }
    }
}

#[derive(Debug, Clone)]
pub struct InputInjectorSnapshot {
    frames: BTreeMap<u64, SyntheticInputFrame>,
    last_stepped_tick: Option<u64>,
    injected_event_count: u64,
    injected_override_count: u64,
    state_hash_u64: u64,
    state_hash_blake3: [u8; 32],
}

impl InputInjectorSnapshot {
    #[must_use]
    pub const fn last_stepped_tick(&self) -> Option<u64> {
        self.last_stepped_tick
    }

    #[must_use]
    pub const fn injected_event_count(&self) -> u64 {
        self.injected_event_count
    }

    #[must_use]
    pub const fn injected_override_count(&self) -> u64 {
        self.injected_override_count
    }

    #[must_use]
    pub const fn state_hash_u64(&self) -> u64 {
        self.state_hash_u64
    }

    #[must_use]
    pub const fn state_hash_blake3(&self) -> [u8; 32] {
        self.state_hash_blake3
    }
}

#[derive(Debug, Clone, Default)]
pub struct InputFrameInjector {
    frames: BTreeMap<u64, SyntheticInputFrame>,
    last_stepped_tick: Option<u64>,
    injected_event_count: u64,
    injected_override_count: u64,
}

impl InputFrameInjector {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn from_frames<I: IntoIterator<Item = SyntheticInputFrame>>(frames: I) -> Self {
        let mut injector = Self::new();
        for frame in frames {
            injector.schedule_frame(frame);
        }
        injector
    }

    #[must_use]
    pub fn from_script_player(player: &InputScriptPlayer) -> Self {
        Self::from_tick_events(&player.to_tick_events())
    }

    #[must_use]
    pub fn from_tick_events(events: &[TickInputEvent]) -> Self {
        let mut injector = Self::new();
        for ev in events {
            injector.push_raw_event(ev.tick, ev.event);
        }
        injector
    }

    pub fn from_replay_codec_bytes(bytes: &[u8]) -> Result<Self, InputError> {
        let events = InputReplayCodec::decode(bytes)?;
        Ok(Self::from_tick_events(&events))
    }

    #[must_use]
    pub fn from_replay_file(replay: &ReplayFile) -> Self {
        let mut injector = Self::new();
        if replay.frames.is_empty() {
            return injector;
        }
        let mut player = ReplayPlayer::new(replay.clone());
        for tick in 0..=replay.final_tick {
            let snap = player.sample_tick(tick);
            if snap.actions.is_empty() {
                continue;
            }
            let mut frame = SyntheticInputFrame::new(tick);
            for (action, value) in snap.actions {
                frame.action_overrides.insert(action, value.canonical());
            }
            injector.schedule_frame(frame);
        }
        injector
    }

    pub fn schedule_frame(&mut self, frame: SyntheticInputFrame) -> &mut Self {
        let clean = frame.canonical();
        match self.frames.get_mut(&clean.tick) {
            Some(existing) => {
                existing.is_first_fixed_tick_in_frame = clean.is_first_fixed_tick_in_frame;
                existing.events.extend(clean.events);
                for (action, value) in clean.action_overrides {
                    existing.action_overrides.insert(action, value);
                }
            }
            None => {
                self.frames.insert(clean.tick, clean);
            }
        }
        self
    }

    pub fn push_raw_event(&mut self, tick: u64, event: RawInputEvent) -> &mut Self {
        let clean = sanitize_raw_input_event(event);
        self.frames
            .entry(tick)
            .or_insert_with(|| SyntheticInputFrame::new(tick))
            .events
            .push(clean);
        self
    }

    pub fn push_action_override(
        &mut self,
        tick: u64,
        action: ActionId,
        value: ActionValue,
    ) -> &mut Self {
        self.frames
            .entry(tick)
            .or_insert_with(|| SyntheticInputFrame::new(tick))
            .action_overrides
            .insert(action, value.canonical());
        self
    }

    pub fn remove_frame(&mut self, tick: u64) -> Option<SyntheticInputFrame> {
        self.frames.remove(&tick)
    }

    #[must_use]
    pub fn frame(&self, tick: u64) -> Option<&SyntheticInputFrame> {
        self.frames.get(&tick)
    }

    #[must_use]
    pub fn frame_count(&self) -> usize {
        self.frames.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.frames.is_empty()
    }

    #[must_use]
    pub const fn last_stepped_tick(&self) -> Option<u64> {
        self.last_stepped_tick
    }

    #[must_use]
    pub const fn injected_event_count(&self) -> u64 {
        self.injected_event_count
    }

    #[must_use]
    pub const fn injected_override_count(&self) -> u64 {
        self.injected_override_count
    }

    pub fn reset_cursor(&mut self) {
        self.last_stepped_tick = None;
        self.injected_event_count = 0;
        self.injected_override_count = 0;
    }

    pub fn clear(&mut self) {
        self.frames.clear();
        self.reset_cursor();
    }

    #[must_use]
    pub fn to_tick_events(&self) -> Vec<TickInputEvent> {
        let mut out = Vec::new();
        for (&tick, frame) in &self.frames {
            for &ev in &frame.events {
                out.push(TickInputEvent::new(tick, sanitize_raw_input_event(ev)));
            }
        }
        out
    }

    pub fn to_replay_codec_bytes(&self) -> Result<Vec<u8>, InputError> {
        InputReplayCodec::encode(&self.to_tick_events())
    }

    pub fn inject_tick(
        &mut self,
        tick: u64,
        runtime: &mut InputRuntime,
    ) -> Result<usize, InputError> {
        if let Some(previous) = self.last_stepped_tick
            && tick <= previous
        {
            return Err(InputError::NonMonotonicTick {
                previous,
                current: tick,
            });
        }
        self.last_stepped_tick = Some(tick);
        let Some(frame) = self.frames.get(&tick) else {
            return Ok(0);
        };
        let count = frame.events.len();
        for &ev in &frame.events {
            runtime.push_raw(sanitize_raw_input_event(ev));
        }
        self.injected_event_count = self.injected_event_count.saturating_add(count as u64);
        Ok(count)
    }

    pub fn step_tick<'a>(
        &mut self,
        tick: u64,
        runtime: &'a mut InputRuntime,
    ) -> Result<&'a ActionSnapshot, InputError> {
        if let Some(previous) = self.last_stepped_tick
            && tick <= previous
        {
            return Err(InputError::NonMonotonicTick {
                previous,
                current: tick,
            });
        }
        self.last_stepped_tick = Some(tick);

        let is_first = if let Some(frame) = self.frames.get(&tick) {
            for &ev in &frame.events {
                runtime.push_raw(sanitize_raw_input_event(ev));
            }
            self.injected_event_count = self
                .injected_event_count
                .saturating_add(frame.events.len() as u64);
            frame.is_first_fixed_tick_in_frame
        } else {
            true
        };

        let _ = runtime.step_fixed_tick(tick, is_first);

        if let Some(frame) = self.frames.get(&tick)
            && !frame.action_overrides.is_empty()
        {
            for (&action, &value) in &frame.action_overrides {
                let clean = value.canonical();
                runtime.current_snapshot.set(action, clean);
                if let ActionValue::Digital(state) = clean
                    && state.just_pressed
                {
                    runtime.buffer.record_press(action, tick);
                }
            }
            self.injected_override_count = self
                .injected_override_count
                .saturating_add(frame.action_overrides.len() as u64);
        }

        Ok(&runtime.current_snapshot)
    }

    pub fn step_range(
        &mut self,
        start_tick: u64,
        end_tick_inclusive: u64,
        runtime: &mut InputRuntime,
    ) -> Result<Vec<ActionSnapshot>, InputError> {
        if start_tick > end_tick_inclusive {
            return Err(InputError::InvalidTickRange {
                start_tick,
                end_tick: end_tick_inclusive,
            });
        }
        let mut snapshots = Vec::new();
        let mut tick = start_tick;
        loop {
            let snap = self.step_tick(tick, runtime)?.clone();
            snapshots.push(snap);
            if tick == end_tick_inclusive {
                break;
            }
            tick += 1;
        }
        Ok(snapshots)
    }

    #[must_use]
    pub fn capture_snapshot(&self) -> InputInjectorSnapshot {
        InputInjectorSnapshot {
            frames: self.frames.clone(),
            last_stepped_tick: self.last_stepped_tick,
            injected_event_count: self.injected_event_count,
            injected_override_count: self.injected_override_count,
            state_hash_u64: self.state_hash_u64(),
            state_hash_blake3: self.state_hash_blake3(),
        }
    }

    pub fn restore_snapshot(&mut self, snapshot: &InputInjectorSnapshot) {
        self.frames = snapshot.frames.clone();
        self.last_stepped_tick = snapshot.last_stepped_tick;
        self.injected_event_count = snapshot.injected_event_count;
        self.injected_override_count = snapshot.injected_override_count;
    }

    #[must_use]
    pub fn state_hash_u64(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        match self.last_stepped_tick {
            None => hasher.write_bytes(&[0]),
            Some(t) => {
                hasher.write_bytes(&[1]);
                hasher.write_u64(t);
            }
        }
        hasher.write_u64(self.injected_event_count);
        hasher.write_u64(self.injected_override_count);
        hasher.write_u64(self.frames.len() as u64);
        for frame in self.frames.values() {
            frame.write_hash(&mut hasher);
        }
        hasher.finish()
    }

    pub fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        match self.last_stepped_tick {
            None => hasher.write_bytes(&[0]),
            Some(t) => {
                hasher.write_bytes(&[1]);
                hasher.write_u64(t);
            }
        }
        hasher.write_u64(self.injected_event_count);
        hasher.write_u64(self.injected_override_count);
        hasher.write_u64(self.frames.len() as u64);
        for frame in self.frames.values() {
            frame.write_blake3(hasher);
        }
    }

    #[must_use]
    pub fn state_hash_blake3(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        self.write_blake3(&mut hasher);
        hasher.finalize()
    }
}

#[derive(Debug, Clone)]
pub struct InputTimelineEntry {
    pub runtime: InputRuntimeSnapshot,
    pub injector: Option<InputInjectorSnapshot>,
}

impl InputTimelineEntry {
    #[must_use]
    pub const fn tick(&self) -> u64 {
        self.runtime.tick()
    }

    #[must_use]
    pub fn combined_hash_blake3(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_u64(self.runtime.tick());
        hasher.write_bytes(&self.runtime.input_layer_hash());
        match &self.injector {
            None => hasher.write_bytes(&[0]),
            Some(inj) => {
                hasher.write_bytes(&[1]);
                hasher.write_bytes(&inj.state_hash_blake3());
            }
        }
        hasher.finalize()
    }
}

#[derive(Debug, Clone, Default)]
pub struct InputSnapshotTimeline {
    entries: BTreeMap<u64, InputTimelineEntry>,
    max_snapshots: Option<usize>,
}

impl InputSnapshotTimeline {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn with_capacity_limit(max_snapshots: usize) -> Self {
        Self {
            entries: BTreeMap::new(),
            max_snapshots: Some(max_snapshots.max(1)),
        }
    }

    pub fn capture(
        &mut self,
        tick: u64,
        runtime: &InputRuntime,
        injector: Option<&InputFrameInjector>,
    ) -> [u8; 32] {
        let entry = InputTimelineEntry {
            runtime: runtime.capture_snapshot(tick),
            injector: injector.map(InputFrameInjector::capture_snapshot),
        };
        let hash = entry.combined_hash_blake3();
        self.entries.insert(tick, entry);
        if let Some(limit) = self.max_snapshots {
            while self.entries.len() > limit {
                if let Some(&oldest_tick) = self.entries.keys().next() {
                    self.entries.remove(&oldest_tick);
                } else {
                    break;
                }
            }
        }
        hash
    }

    pub fn rollback_exact(
        &self,
        target_tick: u64,
        runtime: &mut InputRuntime,
        injector: Option<&mut InputFrameInjector>,
    ) -> Result<(), InputError> {
        let Some(entry) = self.entries.get(&target_tick) else {
            return Err(InputError::SnapshotTickNotFound { target_tick });
        };
        runtime.restore_snapshot(&entry.runtime);
        if let (Some(inj), Some(inj_snap)) = (injector, &entry.injector) {
            inj.restore_snapshot(inj_snap);
        }
        Ok(())
    }

    pub fn rollback_to_nearest(
        &self,
        target_tick: u64,
        runtime: &mut InputRuntime,
        injector: Option<&mut InputFrameInjector>,
    ) -> Result<u64, InputError> {
        let Some((&restored_tick, entry)) = self.entries.range(..=target_tick).next_back() else {
            return Err(InputError::SnapshotTickNotFound { target_tick });
        };
        runtime.restore_snapshot(&entry.runtime);
        if let (Some(inj), Some(inj_snap)) = (injector, &entry.injector) {
            inj.restore_snapshot(inj_snap);
        }
        Ok(restored_tick)
    }

    pub fn truncate_after(&mut self, tick: u64) -> usize {
        let keys_to_remove: Vec<u64> = self.entries.keys().copied().filter(|&k| k > tick).collect();
        let removed = keys_to_remove.len();
        for key in keys_to_remove {
            self.entries.remove(&key);
        }
        removed
    }

    #[must_use]
    pub fn snapshot_at(&self, tick: u64) -> Option<&InputTimelineEntry> {
        self.entries.get(&tick)
    }

    #[must_use]
    pub fn latest_tick(&self) -> Option<u64> {
        self.entries.keys().next_back().copied()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }

    #[must_use]
    pub fn state_hash_blake3(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_u64(self.entries.len() as u64);
        for entry in self.entries.values() {
            hasher.write_bytes(&entry.combined_hash_blake3());
        }
        hasher.finalize()
    }
}

#[cfg(test)]
mod tests {
    use crate::InputRuntime;
    use crate::action_map::{
        ActionBinding, ActionMap, InputContext, InputContextId, InputContextStack,
    };
    use crate::error::InputError;
    use crate::frame_injector::{InputFrameInjector, InputSnapshotTimeline, SyntheticInputFrame};
    use crate::types::{ActionId, KeyCode};

    fn make_runtime() -> (InputRuntime, ActionId) {
        let jump = ActionId::from_name("jump");
        let ctx_id = InputContextId(1);
        let mut ctx = InputContext::new(ctx_id, "gameplay", 0, false);
        ctx.add_binding(ActionBinding::key(jump, KeyCode::Space));
        let mut map = ActionMap::new();
        map.insert_context(ctx);
        let mut stack = InputContextStack::new();
        stack.push(ctx_id);
        (InputRuntime::new(map, stack), jump)
    }

    #[test]
    fn frame_injector_step_rollback_and_replay_bit_exact() {
        let (mut runtime, jump) = make_runtime();
        let mut injector = InputFrameInjector::new();
        injector.schedule_frame(SyntheticInputFrame::new(2).with_key(KeyCode::Space, true));
        injector.schedule_frame(SyntheticInputFrame::new(5).with_key(KeyCode::Space, false));

        let mut timeline = InputSnapshotTimeline::new();
        for tick in 0..=3 {
            let _ = injector
                .step_tick(tick, &mut runtime)
                .unwrap_or_else(|err| panic!("step_tick failed: {err}"));
            timeline.capture(tick, &runtime, Some(&injector));
        }

        let snap_t3_hash = runtime.export_state_hash();
        let mut forward_hashes = Vec::new();
        for tick in 4..=8 {
            let _ = injector
                .step_tick(tick, &mut runtime)
                .unwrap_or_else(|err| panic!("step_tick failed: {err}"));
            forward_hashes.push(runtime.export_state_hash());
        }
        assert!(!runtime.current_snapshot.is_pressed(jump));

        assert!(
            timeline
                .rollback_exact(3, &mut runtime, Some(&mut injector))
                .is_ok()
        );
        assert_eq!(runtime.export_state_hash(), snap_t3_hash);
        assert!(runtime.current_snapshot.is_pressed(jump));

        let mut replayed_hashes = Vec::new();
        for tick in 4..=8 {
            let _ = injector
                .step_tick(tick, &mut runtime)
                .unwrap_or_else(|err| panic!("step_tick failed: {err}"));
            replayed_hashes.push(runtime.export_state_hash());
        }
        assert_eq!(replayed_hashes, forward_hashes);

        assert!(matches!(
            injector.step_tick(8, &mut runtime),
            Err(InputError::NonMonotonicTick {
                previous: 8,
                current: 8
            })
        ));
    }
}
