use std::collections::BTreeMap;

use unbound_engine_core::{Blake3Hasher, DeterministicHasher, Vec2};

use crate::action_map::{
    ActionKind, ActionMap, BindingSource, DigitalBinding, InputContextId, InputContextStack,
};
use crate::types::{
    ActionId, ActionSnapshot, ActionValue, DigitalState, GamepadAxis, GamepadButton, GamepadId,
    InputSourceKind, KeyCode, MouseButton, apply_axis1d_deadzone,
    apply_radial_deadzone_and_normalize, canonical_f32,
};

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum RawInputEvent {
    Key {
        code: KeyCode,
        pressed: bool,
    },
    MouseButton {
        button: MouseButton,
        pressed: bool,
    },
    MouseDelta {
        delta: Vec2,
    },
    GamepadConnected {
        id: GamepadId,
    },
    GamepadDisconnected {
        id: GamepadId,
    },
    GamepadButton {
        id: GamepadId,
        button: GamepadButton,
        pressed: bool,
    },
    GamepadAxis {
        id: GamepadId,
        axis: GamepadAxis,
        value: f32,
    },
    WindowFocusChanged {
        focused: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum TickDeviceObservation {
    KeyboardOrMouseDiscrete,
    MouseDelta(Vec2),
    GamepadConnected(GamepadId),
    GamepadDisconnected {
        id: GamepadId,
        cleared_buttons: u32,
        cleared_axes: u32,
    },
    GamepadButton(GamepadId),
    GamepadAxis {
        id: GamepadId,
        value: f32,
    },
}

#[inline]
fn sorted_set_insert<T: Ord>(vec: &mut Vec<T>, item: T) -> bool {
    match vec.binary_search(&item) {
        Ok(_) => false,
        Err(idx) => {
            vec.insert(idx, item);
            true
        }
    }
}

#[inline]
fn sorted_set_remove<T: Ord>(vec: &mut Vec<T>, item: &T) -> bool {
    match vec.binary_search(item) {
        Ok(idx) => {
            vec.remove(idx);
            true
        }
        Err(_) => false,
    }
}

#[inline]
fn sorted_map_insert<K: Ord, V>(vec: &mut Vec<(K, V)>, key: K, value: V) -> Option<V> {
    match vec.binary_search_by(|(k, _)| k.cmp(&key)) {
        Ok(idx) => Some(std::mem::replace(&mut vec[idx].1, value)),
        Err(idx) => {
            vec.insert(idx, (key, value));
            None
        }
    }
}

#[inline]
fn push_unique_binding(vec: &mut Vec<DigitalBinding>, binding: DigitalBinding) {
    if !vec.contains(&binding) {
        vec.push(binding);
    }
}

#[derive(Debug, Clone, Default)]
pub struct PendingInputQueue {
    pub(crate) pending: Vec<RawInputEvent>,
    pub(crate) held_keys: Vec<KeyCode>,
    pub(crate) held_mouse: Vec<MouseButton>,
    pub(crate) held_gamepad_buttons: Vec<((GamepadId, GamepadButton), bool)>,
    pub(crate) gamepad_axes: Vec<((GamepadId, GamepadAxis), f32)>,
    pub(crate) mouse_delta_accum: Vec2,
    pub(crate) active_source: InputSourceKind,
    pub(crate) last_tick_lost_focus: bool,
    pub(crate) last_tick_observations: Vec<TickDeviceObservation>,
    scratch_pending: Vec<RawInputEvent>,
    scratch_just_pressed: Vec<DigitalBinding>,
    scratch_just_released: Vec<DigitalBinding>,
    scratch_released_buttons: Vec<GamepadButton>,
    scratch_context_entries: Vec<(i32, usize, InputContextId, bool)>,
    scratch_active_contexts: Vec<InputContextId>,
    scratch_claimed_actions: Vec<ActionId>,
    scratch_ctx_actions: Vec<(ActionId, ActionValue)>,
}

impl PendingInputQueue {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&mut self, event: RawInputEvent) {
        self.pending.push(event);
    }

    pub fn push_focus_lost(&mut self) {
        self.pending
            .push(RawInputEvent::WindowFocusChanged { focused: false });
    }

    pub fn push_focus_gained(&mut self) {
        self.pending
            .push(RawInputEvent::WindowFocusChanged { focused: true });
    }

    pub fn extend<I: IntoIterator<Item = RawInputEvent>>(&mut self, events: I) {
        self.pending.extend(events);
    }

    #[must_use]
    pub fn pending_queue_len(&self) -> usize {
        self.pending.len()
    }

    #[must_use]
    pub fn mouse_delta(&self) -> Vec2 {
        self.mouse_delta_accum
    }

    #[must_use]
    pub const fn active_source(&self) -> InputSourceKind {
        self.active_source
    }

    pub fn set_active_source(&mut self, source: InputSourceKind) {
        self.active_source = source;
    }

    #[must_use]
    pub const fn last_tick_lost_focus(&self) -> bool {
        self.last_tick_lost_focus
    }

    #[must_use]
    pub fn last_tick_observations(&self) -> &[TickDeviceObservation] {
        &self.last_tick_observations
    }

    pub fn reset_pie_state(&mut self) {
        self.pending.clear();
        self.held_keys.clear();
        self.held_mouse.clear();
        self.held_gamepad_buttons.clear();
        self.gamepad_axes.clear();
        self.mouse_delta_accum = Vec2::ZERO;
        self.active_source = InputSourceKind::default();
        self.last_tick_lost_focus = false;
        self.last_tick_observations.clear();
    }

    pub fn consume_for_tick(
        &mut self,
        tick: u64,
        is_first_fixed_tick_in_frame: bool,
        action_map: &ActionMap,
        context_stack: &mut InputContextStack,
    ) -> ActionSnapshot {
        let mut snapshot = ActionSnapshot::new(tick, self.active_source);
        self.consume_for_tick_into(
            tick,
            is_first_fixed_tick_in_frame,
            action_map,
            context_stack,
            &mut snapshot,
        );
        snapshot
    }

    pub fn consume_for_tick_into(
        &mut self,
        tick: u64,
        is_first_fixed_tick_in_frame: bool,
        action_map: &ActionMap,
        context_stack: &mut InputContextStack,
        out: &mut ActionSnapshot,
    ) {
        self.scratch_just_pressed.clear();
        self.scratch_just_released.clear();
        self.mouse_delta_accum = Vec2::ZERO;
        self.last_tick_lost_focus = false;
        self.last_tick_observations.clear();

        if is_first_fixed_tick_in_frame {
            self.scratch_pending.clear();
            std::mem::swap(&mut self.pending, &mut self.scratch_pending);
            for i in 0..self.scratch_pending.len() {
                let event = self.scratch_pending[i];
                match event {
                    RawInputEvent::Key { code, pressed } => {
                        self.active_source = InputSourceKind::KeyboardMouse;
                        let binding = DigitalBinding::Key(code);
                        if pressed {
                            self.last_tick_observations
                                .push(TickDeviceObservation::KeyboardOrMouseDiscrete);
                            if sorted_set_insert(&mut self.held_keys, code)
                                && !context_stack.is_swallowed(binding)
                            {
                                push_unique_binding(&mut self.scratch_just_pressed, binding);
                            }
                        } else {
                            let was_held = sorted_set_remove(&mut self.held_keys, &code);
                            if was_held && !context_stack.is_swallowed(binding) {
                                push_unique_binding(&mut self.scratch_just_released, binding);
                            }
                            context_stack.release_swallow(binding);
                        }
                    }
                    RawInputEvent::MouseButton { button, pressed } => {
                        self.active_source = InputSourceKind::KeyboardMouse;
                        let binding = DigitalBinding::Mouse(button);
                        if pressed {
                            self.last_tick_observations
                                .push(TickDeviceObservation::KeyboardOrMouseDiscrete);
                            if sorted_set_insert(&mut self.held_mouse, button)
                                && !context_stack.is_swallowed(binding)
                            {
                                push_unique_binding(&mut self.scratch_just_pressed, binding);
                            }
                        } else {
                            let was_held = sorted_set_remove(&mut self.held_mouse, &button);
                            if was_held && !context_stack.is_swallowed(binding) {
                                push_unique_binding(&mut self.scratch_just_released, binding);
                            }
                            context_stack.release_swallow(binding);
                        }
                    }
                    RawInputEvent::MouseDelta { delta } => {
                        self.active_source = InputSourceKind::KeyboardMouse;
                        let clean = Vec2::new(canonical_f32(delta.x), canonical_f32(delta.y));
                        self.mouse_delta_accum += clean;
                        self.last_tick_observations
                            .push(TickDeviceObservation::MouseDelta(clean));
                    }
                    RawInputEvent::GamepadConnected { id } => {
                        self.active_source = InputSourceKind::Gamepad;
                        self.last_tick_observations
                            .push(TickDeviceObservation::GamepadConnected(id));
                    }
                    RawInputEvent::GamepadDisconnected { id } => {
                        self.scratch_released_buttons.clear();
                        let released_buttons = &mut self.scratch_released_buttons;
                        self.held_gamepad_buttons.retain(|&((gid, btn), pressed)| {
                            if gid == id {
                                if pressed {
                                    released_buttons.push(btn);
                                }
                                false
                            } else {
                                true
                            }
                        });
                        let cleared_buttons =
                            u32::try_from(self.scratch_released_buttons.len()).unwrap_or(u32::MAX);
                        for j in 0..self.scratch_released_buttons.len() {
                            let btn = self.scratch_released_buttons[j];
                            let held_elsewhere = self
                                .held_gamepad_buttons
                                .iter()
                                .any(|&((_, b), p)| b == btn && p);
                            if !held_elsewhere {
                                let binding = DigitalBinding::GamepadButton(btn);
                                if !context_stack.is_swallowed(binding) {
                                    push_unique_binding(&mut self.scratch_just_released, binding);
                                }
                                context_stack.release_swallow(binding);
                            }
                        }

                        let mut cleared_axes: u32 = 0;
                        self.gamepad_axes.retain(|&((gid, _), val)| {
                            if gid == id {
                                if val != 0.0 {
                                    cleared_axes = cleared_axes.saturating_add(1);
                                }
                                false
                            } else {
                                true
                            }
                        });

                        self.last_tick_observations.push(
                            TickDeviceObservation::GamepadDisconnected {
                                id,
                                cleared_buttons,
                                cleared_axes,
                            },
                        );
                    }
                    RawInputEvent::GamepadButton {
                        id,
                        button,
                        pressed,
                    } => {
                        self.active_source = InputSourceKind::Gamepad;
                        let binding = DigitalBinding::GamepadButton(button);
                        let prev = sorted_map_insert(
                            &mut self.held_gamepad_buttons,
                            (id, button),
                            pressed,
                        )
                        .unwrap_or(false);
                        if pressed {
                            self.last_tick_observations
                                .push(TickDeviceObservation::GamepadButton(id));
                            if !prev && !context_stack.is_swallowed(binding) {
                                push_unique_binding(&mut self.scratch_just_pressed, binding);
                            }
                        } else {
                            if prev && !context_stack.is_swallowed(binding) {
                                push_unique_binding(&mut self.scratch_just_released, binding);
                            }
                            context_stack.release_swallow(binding);
                        }
                    }
                    RawInputEvent::GamepadAxis { id, axis, value } => {
                        let clean = canonical_f32(value);
                        if clean.abs() > 0.15 {
                            self.active_source = InputSourceKind::Gamepad;
                        }
                        sorted_map_insert(&mut self.gamepad_axes, (id, axis), clean);
                        self.last_tick_observations
                            .push(TickDeviceObservation::GamepadAxis { id, value: clean });
                    }
                    RawInputEvent::WindowFocusChanged { focused: false } => {
                        self.last_tick_lost_focus = true;
                        for &code in &self.held_keys {
                            let binding = DigitalBinding::Key(code);
                            if !context_stack.is_swallowed(binding) {
                                push_unique_binding(&mut self.scratch_just_released, binding);
                            }
                            context_stack.release_swallow(binding);
                        }
                        self.held_keys.clear();

                        for &button in &self.held_mouse {
                            let binding = DigitalBinding::Mouse(button);
                            if !context_stack.is_swallowed(binding) {
                                push_unique_binding(&mut self.scratch_just_released, binding);
                            }
                            context_stack.release_swallow(binding);
                        }
                        self.held_mouse.clear();

                        for &((_, button), was_pressed) in &self.held_gamepad_buttons {
                            if was_pressed {
                                let binding = DigitalBinding::GamepadButton(button);
                                if !context_stack.is_swallowed(binding) {
                                    push_unique_binding(&mut self.scratch_just_released, binding);
                                }
                                context_stack.release_swallow(binding);
                            }
                        }
                        self.held_gamepad_buttons.clear();

                        self.gamepad_axes.clear();
                        self.mouse_delta_accum = Vec2::ZERO;
                    }
                    RawInputEvent::WindowFocusChanged { focused: true } => {}
                }
            }
            self.scratch_pending.clear();
        }

        out.tick = tick;
        out.active_source = self.active_source;

        context_stack.resolved_context_ids_into(
            action_map,
            &mut self.scratch_context_entries,
            &mut self.scratch_active_contexts,
        );
        self.scratch_claimed_actions.clear();

        for i in 0..self.scratch_active_contexts.len() {
            let ctx_id = self.scratch_active_contexts[i];
            let Some(ctx) = action_map.context(ctx_id) else {
                continue;
            };
            self.scratch_ctx_actions.clear();
            for binding in &ctx.bindings {
                if self.scratch_claimed_actions.contains(&binding.action) {
                    continue;
                }
                let evaluated = self.evaluate_binding(
                    binding.kind,
                    binding.source,
                    binding.deadzone,
                    context_stack,
                );
                if let Some((_, existing_val)) = self
                    .scratch_ctx_actions
                    .iter_mut()
                    .find(|(id, _)| *id == binding.action)
                {
                    match (existing_val, evaluated) {
                        (ActionValue::Digital(existing), ActionValue::Digital(incoming)) => {
                            existing.pressed |= incoming.pressed;
                            existing.just_pressed |= incoming.just_pressed;
                            existing.just_released |= incoming.just_released;
                        }
                        (ActionValue::Axis1D(existing), ActionValue::Axis1D(incoming)) => {
                            if incoming.abs() > existing.abs() {
                                *existing = incoming;
                            }
                        }
                        (ActionValue::Axis2D(existing), ActionValue::Axis2D(incoming)) => {
                            if incoming.length_squared() > existing.length_squared() {
                                *existing = incoming;
                            }
                        }
                        _ => {}
                    }
                } else {
                    self.scratch_ctx_actions
                        .push((binding.action, evaluated.canonical()));
                }
            }
            for &(action_id, value) in &self.scratch_ctx_actions {
                self.scratch_claimed_actions.push(action_id);
                let clean = value.canonical();
                if let Some(slot) = out.actions.get_mut(&action_id) {
                    *slot = clean;
                } else {
                    out.actions.insert(action_id, clean);
                }
            }
        }

        if out.actions.len() > self.scratch_claimed_actions.len() {
            let claimed = &self.scratch_claimed_actions;
            out.actions.retain(|id, _| claimed.contains(id));
        }
    }

    fn is_digital_held(&self, binding: DigitalBinding, context_stack: &InputContextStack) -> bool {
        if context_stack.is_swallowed(binding) {
            return false;
        }
        match binding {
            DigitalBinding::Key(code) => self.held_keys.binary_search(&code).is_ok(),
            DigitalBinding::Mouse(btn) => self.held_mouse.binary_search(&btn).is_ok(),
            DigitalBinding::GamepadButton(btn) => self
                .held_gamepad_buttons
                .iter()
                .any(|&((_, b), pressed)| b == btn && pressed),
        }
    }

    fn max_gamepad_axis(&self, axis: GamepadAxis) -> f32 {
        let mut best = 0.0f32;
        for &((_, a), val) in &self.gamepad_axes {
            if a == axis && val.abs() > best.abs() {
                best = val;
            }
        }
        canonical_f32(best)
    }

    fn evaluate_binding(
        &self,
        kind: ActionKind,
        source: BindingSource,
        deadzone: crate::types::DeadzoneConfig,
        context_stack: &InputContextStack,
    ) -> ActionValue {
        match (kind, source) {
            (ActionKind::Digital, BindingSource::Digital(d)) => {
                let swallowed = context_stack.is_swallowed(d);
                ActionValue::Digital(DigitalState {
                    pressed: !swallowed && self.is_digital_held(d, context_stack),
                    just_pressed: !swallowed && self.scratch_just_pressed.contains(&d),
                    just_released: !swallowed && self.scratch_just_released.contains(&d),
                })
            }
            (ActionKind::Axis1D, BindingSource::GamepadAxis { axis, invert }) => {
                let raw = self.max_gamepad_axis(axis);
                let signed = if invert { -raw } else { raw };
                ActionValue::Axis1D(apply_axis1d_deadzone(signed, deadzone))
            }
            (ActionKind::Axis1D, BindingSource::CompositeAxis1D { negative, positive }) => {
                let neg = if self.is_digital_held(negative, context_stack) {
                    1.0
                } else {
                    0.0
                };
                let pos = if self.is_digital_held(positive, context_stack) {
                    1.0
                } else {
                    0.0
                };
                ActionValue::Axis1D(canonical_f32(pos - neg))
            }
            (
                ActionKind::Axis2D,
                BindingSource::CompositeAxis2D {
                    up,
                    down,
                    left,
                    right,
                },
            ) => {
                let x = f32::from(u8::from(self.is_digital_held(right, context_stack)))
                    - f32::from(u8::from(self.is_digital_held(left, context_stack)));
                let y = f32::from(u8::from(self.is_digital_held(up, context_stack)))
                    - f32::from(u8::from(self.is_digital_held(down, context_stack)));
                ActionValue::Axis2D(apply_radial_deadzone_and_normalize(
                    Vec2::new(x, y),
                    deadzone,
                ))
            }
            (
                ActionKind::Axis2D,
                BindingSource::GamepadStick2D {
                    x_axis,
                    y_axis,
                    invert_x,
                    invert_y,
                },
            ) => {
                let rx = self.max_gamepad_axis(x_axis);
                let ry = self.max_gamepad_axis(y_axis);
                let raw = Vec2::new(
                    if invert_x { -rx } else { rx },
                    if invert_y { -ry } else { ry },
                );
                ActionValue::Axis2D(apply_radial_deadzone_and_normalize(raw, deadzone))
            }
            (ActionKind::Digital, _) => ActionValue::Digital(DigitalState::default()),
            (ActionKind::Axis1D, _) => ActionValue::Axis1D(0.0),
            (ActionKind::Axis2D, _) => ActionValue::Axis2D(Vec2::ZERO),
        }
    }

    #[must_use]
    pub fn state_hash(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        hasher.write_u64(self.pending.len() as u64);
        for ev in &self.pending {
            match *ev {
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
                    hasher.write_vec2(Vec2::new(canonical_f32(delta.x), canonical_f32(delta.y)));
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
                    hasher.write_f32(canonical_f32(value));
                }
                RawInputEvent::WindowFocusChanged { focused } => {
                    hasher.write_bytes(&[7, u8::from(focused)]);
                }
            }
        }
        hasher.write_bytes(&[self.active_source.to_u8()]);
        hasher.write_u64(self.held_keys.len() as u64);
        for key in &self.held_keys {
            hasher.write_u32(*key as u32);
        }
        hasher.write_u64(self.held_mouse.len() as u64);
        for btn in &self.held_mouse {
            hasher.write_u32(*btn as u32);
        }
        hasher.write_u64(self.held_gamepad_buttons.len() as u64);
        for &((gid, btn), pressed) in &self.held_gamepad_buttons {
            hasher.write_u32(gid.0);
            hasher.write_u32(btn as u32);
            hasher.write_bytes(&[u8::from(pressed)]);
        }
        hasher.write_u64(self.gamepad_axes.len() as u64);
        for &((gid, axis), val) in &self.gamepad_axes {
            hasher.write_u32(gid.0);
            hasher.write_u32(axis as u32);
            hasher.write_f32(val);
        }
        hasher.write_vec2(self.mouse_delta_accum);
        hasher.finish()
    }

    pub fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.pending.len() as u64);
        for ev in &self.pending {
            match *ev {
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
                    hasher.write_vec2(Vec2::new(canonical_f32(delta.x), canonical_f32(delta.y)));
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
                    hasher.write_f32(canonical_f32(value));
                }
                RawInputEvent::WindowFocusChanged { focused } => {
                    hasher.write_bytes(&[7, u8::from(focused)]);
                }
            }
        }
        hasher.write_bytes(&[self.active_source.to_u8()]);
        hasher.write_u64(self.held_keys.len() as u64);
        for key in &self.held_keys {
            hasher.write_u32(*key as u32);
        }
        hasher.write_u64(self.held_mouse.len() as u64);
        for btn in &self.held_mouse {
            hasher.write_u32(*btn as u32);
        }
        hasher.write_u64(self.held_gamepad_buttons.len() as u64);
        for &((gid, btn), pressed) in &self.held_gamepad_buttons {
            hasher.write_u32(gid.0);
            hasher.write_u32(btn as u32);
            hasher.write_bytes(&[u8::from(pressed)]);
        }
        hasher.write_u64(self.gamepad_axes.len() as u64);
        for &((gid, axis), val) in &self.gamepad_axes {
            hasher.write_u32(gid.0);
            hasher.write_u32(axis as u32);
            hasher.write_f32(val);
        }
        hasher.write_vec2(self.mouse_delta_accum);
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ActionBuffer {
    pub(crate) buffered_press_ticks: Vec<(ActionId, u64)>,
}

impl ActionBuffer {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record_snapshot(&mut self, snapshot: &ActionSnapshot) {
        for (action, value) in &snapshot.actions {
            if let ActionValue::Digital(d) = value
                && d.just_pressed
            {
                self.record_press(*action, snapshot.tick);
            }
        }
    }

    pub fn record_press(&mut self, action: ActionId, tick: u64) {
        match self
            .buffered_press_ticks
            .binary_search_by_key(&action, |(a, _)| *a)
        {
            Ok(idx) => self.buffered_press_ticks[idx].1 = tick,
            Err(idx) => self.buffered_press_ticks.insert(idx, (action, tick)),
        }
    }

    #[must_use]
    pub fn is_buffered(&self, action: ActionId, current_tick: u64, window_ticks: u64) -> bool {
        self.buffered_press_ticks
            .binary_search_by_key(&action, |(a, _)| *a)
            .ok()
            .is_some_and(|idx| {
                let t = self.buffered_press_ticks[idx].1;
                current_tick >= t && current_tick.saturating_sub(t) <= window_ticks
            })
    }

    pub fn consume(&mut self, action: ActionId, current_tick: u64, window_ticks: u64) -> bool {
        let Ok(idx) = self
            .buffered_press_ticks
            .binary_search_by_key(&action, |(a, _)| *a)
        else {
            return false;
        };
        let recorded_tick = self.buffered_press_ticks[idx].1;
        if current_tick >= recorded_tick
            && current_tick.saturating_sub(recorded_tick) <= window_ticks
        {
            self.buffered_press_ticks.remove(idx);
            true
        } else {
            if current_tick > recorded_tick {
                self.buffered_press_ticks.remove(idx);
            }
            false
        }
    }

    pub fn prune_older_than(&mut self, current_tick: u64, max_age_ticks: u64) {
        self.buffered_press_ticks
            .retain(|&(_, t)| current_tick < t || current_tick.saturating_sub(t) <= max_age_ticks);
    }

    pub fn clear(&mut self) {
        self.buffered_press_ticks.clear();
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.buffered_press_ticks.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.buffered_press_ticks.is_empty()
    }

    #[must_use]
    pub fn state_hash(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        hasher.write_u64(self.buffered_press_ticks.len() as u64);
        for &(action, tick) in &self.buffered_press_ticks {
            hasher.write_u32(action.0);
            hasher.write_u64(tick);
        }
        hasher.finish()
    }

    pub fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.buffered_press_ticks.len() as u64);
        for &(action, tick) in &self.buffered_press_ticks {
            hasher.write_u32(action.0);
            hasher.write_u64(tick);
        }
    }
}

pub trait InputSource: Send + Sync {
    fn sample_tick(&mut self, tick: u64) -> ActionSnapshot;
}

#[derive(Debug, Clone, Default)]
pub struct LiveInputSource {
    pub queue: PendingInputQueue,
    pub action_map: ActionMap,
    pub context_stack: InputContextStack,
    first_fixed_tick_pending: bool,
}

impl LiveInputSource {
    #[must_use]
    pub fn new(action_map: ActionMap, context_stack: InputContextStack) -> Self {
        Self {
            queue: PendingInputQueue::new(),
            action_map,
            context_stack,
            first_fixed_tick_pending: true,
        }
    }

    pub fn begin_frame(&mut self) {
        self.first_fixed_tick_pending = true;
    }

    pub fn push_raw(&mut self, event: RawInputEvent) {
        self.queue.push(event);
    }

    pub fn sample_tick_into(&mut self, tick: u64, out: &mut ActionSnapshot) {
        let is_first = self.first_fixed_tick_pending;
        self.first_fixed_tick_pending = false;
        self.queue.consume_for_tick_into(
            tick,
            is_first,
            &self.action_map,
            &mut self.context_stack,
            out,
        );
    }
}

impl InputSource for LiveInputSource {
    fn sample_tick(&mut self, tick: u64) -> ActionSnapshot {
        let is_first = self.first_fixed_tick_pending;
        self.first_fixed_tick_pending = false;
        self.queue
            .consume_for_tick(tick, is_first, &self.action_map, &mut self.context_stack)
    }
}

#[derive(Debug, Clone, Default)]
pub struct ScriptedInputSource {
    schedule: BTreeMap<u64, ActionSnapshot>,
    current: ActionSnapshot,
}

impl ScriptedInputSource {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert_snapshot(&mut self, snapshot: ActionSnapshot) {
        self.schedule.insert(snapshot.tick, snapshot);
    }

    pub fn sample_tick_into(&mut self, tick: u64, out: &mut ActionSnapshot) {
        if let Some(exact) = self.schedule.get(&tick) {
            self.current.tick = exact.tick;
            self.current.active_source = exact.active_source;
            for (&id, &val) in &exact.actions {
                if let Some(slot) = self.current.actions.get_mut(&id) {
                    *slot = val;
                } else {
                    self.current.actions.insert(id, val);
                }
            }
            if self.current.actions.len() > exact.actions.len() {
                self.current
                    .actions
                    .retain(|id, _| exact.actions.contains_key(id));
            }
        } else {
            self.current.tick = tick;
            for val in self.current.actions.values_mut() {
                *val = val.without_edges();
            }
        }

        out.tick = self.current.tick;
        out.active_source = self.current.active_source;
        for (&id, &val) in &self.current.actions {
            if let Some(slot) = out.actions.get_mut(&id) {
                *slot = val;
            } else {
                out.actions.insert(id, val);
            }
        }
        if out.actions.len() > self.current.actions.len() {
            let current = &self.current.actions;
            out.actions.retain(|id, _| current.contains_key(id));
        }
    }
}

impl InputSource for ScriptedInputSource {
    fn sample_tick(&mut self, tick: u64) -> ActionSnapshot {
        if let Some(exact) = self.schedule.get(&tick) {
            self.current = exact.clone();
            return exact.clone();
        }
        let mut carried = ActionSnapshot::new(tick, self.current.active_source);
        for (id, value) in &self.current.actions {
            carried.set(*id, value.without_edges());
        }
        self.current = carried.clone();
        carried
    }
}
