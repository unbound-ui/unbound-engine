use std::collections::{BTreeMap, BTreeSet};

use unbound_engine_core::Vec2;

use crate::InputRuntime;
use crate::accessibility::{
    DeadzonePreset, DeadzoneShape, HoldToToggleRule, InputAccessibilityLayer, ResponseCurve,
    StickResponseConfig, ToggleFocusPolicy,
};
use crate::action_map::{
    ActionBinding, ActionKind, ActionMap, BindingSource, DigitalBinding, InputContext,
    InputContextId, InputContextStack,
};
use crate::combo::{BufferedPressEntry, ChordComboRecognizer, ChordDefinition, ComboId, ComboRule};
use crate::device::{
    ActiveDeviceChangedEvent, ActiveInputDevice, DeviceSwitchConfig, GamepadFamily, GamepadInfo,
    GamepadLifecycleEvent, InputDeviceTracker,
};
use crate::haptics::{
    ActiveHapticEffect, HapticCommand, HapticController, HapticTarget, HapticTrace,
    HapticTraceEntry, HapticTraceEvent, RumbleEnvelope, RumbleMotorLevel,
};
use crate::queue::{ActionBuffer, PendingInputQueue, RawInputEvent, TickDeviceObservation};
use crate::types::{
    ActionId, ActionSnapshot, ActionValue, DeadzoneConfig, DigitalState, GamepadAxis,
    GamepadButton, GamepadId, InputSourceKind, KeyCode, MouseButton, canonical_f32,
};

const SNAPSHOT_MAGIC: &[u8; 4] = b"UINP";
const SNAPSHOT_VERSION: u16 = 1;
const MAX_COLLECTION_LEN: usize = 1_000_000;
const MAX_STRING_BYTES: usize = 1_048_576;

pub(crate) fn encode_input_runtime(runtime: &InputRuntime) -> Vec<u8> {
    let mut buf = Vec::with_capacity(512);
    encode_input_runtime_into(runtime, &mut buf);
    buf
}

pub(crate) fn encode_input_runtime_into(runtime: &InputRuntime, out: &mut Vec<u8>) {
    out.clear();
    let mut w = Encoder { buf: out };
    w.write_bytes(SNAPSHOT_MAGIC);
    w.write_u16(SNAPSHOT_VERSION);

    encode_action_map(&mut w, &runtime.action_map);
    encode_context_stack(&mut w, &runtime.context_stack);
    encode_queue(&mut w, &runtime.queue);
    encode_buffer(&mut w, &runtime.buffer);
    encode_chord_combo(&mut w, &runtime.chord_combo);
    encode_accessibility(&mut w, &runtime.accessibility);
    encode_device_tracker(&mut w, &runtime.device_tracker);
    encode_haptics(&mut w, &runtime.haptics);
    encode_action_snapshot(&mut w, &runtime.current_snapshot);
}

pub(crate) fn decode_input_runtime(runtime: &mut InputRuntime, bytes: &[u8]) -> Result<(), String> {
    let mut r = Decoder::new(bytes);
    let magic = r.read_fixed::<4>()?;
    if &magic != SNAPSHOT_MAGIC {
        return Err(String::from("invalid input runtime snapshot magic"));
    }
    let version = r.read_u16()?;
    if version != SNAPSHOT_VERSION {
        return Err(format!(
            "unsupported input runtime snapshot version {version} (expected {SNAPSHOT_VERSION})"
        ));
    }

    let action_map = decode_action_map(&mut r)?;
    let context_stack = decode_context_stack(&mut r)?;
    let queue = decode_queue(&mut r)?;
    let buffer = decode_buffer(&mut r)?;
    let chord_combo = decode_chord_combo(&mut r)?;
    let accessibility = decode_accessibility(&mut r)?;
    let device_tracker = decode_device_tracker(&mut r)?;
    let haptics = decode_haptics(&mut r)?;
    let current_snapshot = decode_action_snapshot(&mut r)?;

    if r.remaining() != 0 {
        return Err(format!(
            "unexpected {} trailing byte(s) in input runtime snapshot",
            r.remaining()
        ));
    }

    runtime.action_map = action_map;
    runtime.context_stack = context_stack;
    runtime.queue = queue;
    runtime.buffer = buffer;
    runtime.chord_combo = chord_combo;
    runtime.accessibility = accessibility;
    runtime.device_tracker = device_tracker;
    runtime.haptics = haptics;
    runtime.current_snapshot = current_snapshot;
    Ok(())
}

struct Encoder<'a> {
    buf: &'a mut Vec<u8>,
}

impl Encoder<'_> {

    fn write_bytes(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    fn write_u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    fn write_bool(&mut self, v: bool) {
        self.write_u8(u8::from(v));
    }

    fn write_u16(&mut self, v: u16) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    fn write_u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    fn write_i32(&mut self, v: i32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    fn write_u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    fn write_len(&mut self, len: usize) {
        let clamped = u32::try_from(len).unwrap_or(u32::MAX);
        self.write_u32(clamped);
    }

    fn write_f32(&mut self, v: f32) {
        self.write_u32(canonical_f32(v).to_bits());
    }

    fn write_vec2(&mut self, v: Vec2) {
        self.write_f32(v.x);
        self.write_f32(v.y);
    }

    fn write_str(&mut self, s: &str) {
        self.write_len(s.len());
        self.write_bytes(s.as_bytes());
    }

    fn write_opt_u16(&mut self, v: Option<u16>) {
        match v {
            None => self.write_u8(0),
            Some(val) => {
                self.write_u8(1);
                self.write_u16(val);
            }
        }
    }

    fn write_opt_u32(&mut self, v: Option<u32>) {
        match v {
            None => self.write_u8(0),
            Some(val) => {
                self.write_u8(1);
                self.write_u32(val);
            }
        }
    }

    fn write_opt_u64(&mut self, v: Option<u64>) {
        match v {
            None => self.write_u8(0),
            Some(val) => {
                self.write_u8(1);
                self.write_u64(val);
            }
        }
    }
}

struct Decoder<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Decoder<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.pos)
    }

    fn read_slice(&mut self, len: usize) -> Result<&'a [u8], String> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| String::from("snapshot length overflow"))?;
        if end > self.bytes.len() {
            return Err(String::from("unexpected EOF in input runtime snapshot"));
        }
        let slice = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_fixed<const N: usize>(&mut self) -> Result<[u8; N], String> {
        let slice = self.read_slice(N)?;
        let mut out = [0u8; N];
        out.copy_from_slice(slice);
        Ok(out)
    }

    fn read_u8(&mut self) -> Result<u8, String> {
        Ok(self.read_fixed::<1>()?[0])
    }

    fn read_bool(&mut self) -> Result<bool, String> {
        match self.read_u8()? {
            0 => Ok(false),
            1 => Ok(true),
            other => Err(format!("invalid boolean tag {other}")),
        }
    }

    fn read_u16(&mut self) -> Result<u16, String> {
        Ok(u16::from_le_bytes(self.read_fixed::<2>()?))
    }

    fn read_u32(&mut self) -> Result<u32, String> {
        Ok(u32::from_le_bytes(self.read_fixed::<4>()?))
    }

    fn read_i32(&mut self) -> Result<i32, String> {
        Ok(i32::from_le_bytes(self.read_fixed::<4>()?))
    }

    fn read_u64(&mut self) -> Result<u64, String> {
        Ok(u64::from_le_bytes(self.read_fixed::<8>()?))
    }

    fn read_len(&mut self, max_len: usize) -> Result<usize, String> {
        let raw = self.read_u32()? as usize;
        if raw > max_len {
            return Err(format!("collection length {raw} exceeds maximum {max_len}"));
        }
        Ok(raw)
    }

    fn read_f32(&mut self) -> Result<f32, String> {
        let val = f32::from_bits(self.read_u32()?);
        if !val.is_finite() {
            return Err(String::from("non-finite f32 in input runtime snapshot"));
        }
        Ok(canonical_f32(val))
    }

    fn read_vec2(&mut self) -> Result<Vec2, String> {
        let x = self.read_f32()?;
        let y = self.read_f32()?;
        Ok(Vec2::new(x, y))
    }

    fn read_str(&mut self) -> Result<String, String> {
        let len = self.read_len(MAX_STRING_BYTES)?;
        let raw = self.read_slice(len)?;
        String::from_utf8(raw.to_vec())
            .map_err(|_| String::from("invalid UTF-8 string in input runtime snapshot"))
    }

    fn read_opt_u16(&mut self) -> Result<Option<u16>, String> {
        match self.read_u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.read_u16()?)),
            other => Err(format!("invalid Option<u16> tag {other}")),
        }
    }

    fn read_opt_u32(&mut self) -> Result<Option<u32>, String> {
        match self.read_u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.read_u32()?)),
            other => Err(format!("invalid Option<u32> tag {other}")),
        }
    }

    fn read_opt_u64(&mut self) -> Result<Option<u64>, String> {
        match self.read_u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.read_u64()?)),
            other => Err(format!("invalid Option<u64> tag {other}")),
        }
    }
}

fn encode_key_code(code: KeyCode) -> u8 {
    match code {
        KeyCode::KeyA => 0,
        KeyCode::KeyB => 1,
        KeyCode::KeyC => 2,
        KeyCode::KeyD => 3,
        KeyCode::KeyE => 4,
        KeyCode::KeyF => 5,
        KeyCode::KeyG => 6,
        KeyCode::KeyH => 7,
        KeyCode::KeyI => 8,
        KeyCode::KeyJ => 9,
        KeyCode::KeyK => 10,
        KeyCode::KeyL => 11,
        KeyCode::KeyM => 12,
        KeyCode::KeyN => 13,
        KeyCode::KeyO => 14,
        KeyCode::KeyP => 15,
        KeyCode::KeyQ => 16,
        KeyCode::KeyR => 17,
        KeyCode::KeyS => 18,
        KeyCode::KeyT => 19,
        KeyCode::KeyU => 20,
        KeyCode::KeyV => 21,
        KeyCode::KeyW => 22,
        KeyCode::KeyX => 23,
        KeyCode::KeyY => 24,
        KeyCode::KeyZ => 25,
        KeyCode::Digit0 => 26,
        KeyCode::Digit1 => 27,
        KeyCode::Digit2 => 28,
        KeyCode::Digit3 => 29,
        KeyCode::Digit4 => 30,
        KeyCode::Digit5 => 31,
        KeyCode::Digit6 => 32,
        KeyCode::Digit7 => 33,
        KeyCode::Digit8 => 34,
        KeyCode::Digit9 => 35,
        KeyCode::Space => 36,
        KeyCode::Enter => 37,
        KeyCode::Escape => 38,
        KeyCode::Tab => 39,
        KeyCode::Backspace => 40,
        KeyCode::ShiftLeft => 41,
        KeyCode::ShiftRight => 42,
        KeyCode::ControlLeft => 43,
        KeyCode::ControlRight => 44,
        KeyCode::AltLeft => 45,
        KeyCode::AltRight => 46,
        KeyCode::ArrowUp => 47,
        KeyCode::ArrowDown => 48,
        KeyCode::ArrowLeft => 49,
        KeyCode::ArrowRight => 50,
        KeyCode::F1 => 51,
        KeyCode::F2 => 52,
        KeyCode::F3 => 53,
        KeyCode::F4 => 54,
        KeyCode::F5 => 55,
        KeyCode::F6 => 56,
        KeyCode::F7 => 57,
        KeyCode::F8 => 58,
        KeyCode::F9 => 59,
        KeyCode::F10 => 60,
        KeyCode::F11 => 61,
        KeyCode::F12 => 62,
    }
}

fn decode_key_code(raw: u8) -> Result<KeyCode, String> {
    match raw {
        0 => Ok(KeyCode::KeyA),
        1 => Ok(KeyCode::KeyB),
        2 => Ok(KeyCode::KeyC),
        3 => Ok(KeyCode::KeyD),
        4 => Ok(KeyCode::KeyE),
        5 => Ok(KeyCode::KeyF),
        6 => Ok(KeyCode::KeyG),
        7 => Ok(KeyCode::KeyH),
        8 => Ok(KeyCode::KeyI),
        9 => Ok(KeyCode::KeyJ),
        10 => Ok(KeyCode::KeyK),
        11 => Ok(KeyCode::KeyL),
        12 => Ok(KeyCode::KeyM),
        13 => Ok(KeyCode::KeyN),
        14 => Ok(KeyCode::KeyO),
        15 => Ok(KeyCode::KeyP),
        16 => Ok(KeyCode::KeyQ),
        17 => Ok(KeyCode::KeyR),
        18 => Ok(KeyCode::KeyS),
        19 => Ok(KeyCode::KeyT),
        20 => Ok(KeyCode::KeyU),
        21 => Ok(KeyCode::KeyV),
        22 => Ok(KeyCode::KeyW),
        23 => Ok(KeyCode::KeyX),
        24 => Ok(KeyCode::KeyY),
        25 => Ok(KeyCode::KeyZ),
        26 => Ok(KeyCode::Digit0),
        27 => Ok(KeyCode::Digit1),
        28 => Ok(KeyCode::Digit2),
        29 => Ok(KeyCode::Digit3),
        30 => Ok(KeyCode::Digit4),
        31 => Ok(KeyCode::Digit5),
        32 => Ok(KeyCode::Digit6),
        33 => Ok(KeyCode::Digit7),
        34 => Ok(KeyCode::Digit8),
        35 => Ok(KeyCode::Digit9),
        36 => Ok(KeyCode::Space),
        37 => Ok(KeyCode::Enter),
        38 => Ok(KeyCode::Escape),
        39 => Ok(KeyCode::Tab),
        40 => Ok(KeyCode::Backspace),
        41 => Ok(KeyCode::ShiftLeft),
        42 => Ok(KeyCode::ShiftRight),
        43 => Ok(KeyCode::ControlLeft),
        44 => Ok(KeyCode::ControlRight),
        45 => Ok(KeyCode::AltLeft),
        46 => Ok(KeyCode::AltRight),
        47 => Ok(KeyCode::ArrowUp),
        48 => Ok(KeyCode::ArrowDown),
        49 => Ok(KeyCode::ArrowLeft),
        50 => Ok(KeyCode::ArrowRight),
        51 => Ok(KeyCode::F1),
        52 => Ok(KeyCode::F2),
        53 => Ok(KeyCode::F3),
        54 => Ok(KeyCode::F4),
        55 => Ok(KeyCode::F5),
        56 => Ok(KeyCode::F6),
        57 => Ok(KeyCode::F7),
        58 => Ok(KeyCode::F8),
        59 => Ok(KeyCode::F9),
        60 => Ok(KeyCode::F10),
        61 => Ok(KeyCode::F11),
        62 => Ok(KeyCode::F12),
        other => Err(format!("invalid KeyCode tag {other}")),
    }
}

fn encode_mouse_button(btn: MouseButton) -> u8 {
    match btn {
        MouseButton::Left => 0,
        MouseButton::Right => 1,
        MouseButton::Middle => 2,
        MouseButton::Back => 3,
        MouseButton::Forward => 4,
    }
}

fn decode_mouse_button(raw: u8) -> Result<MouseButton, String> {
    match raw {
        0 => Ok(MouseButton::Left),
        1 => Ok(MouseButton::Right),
        2 => Ok(MouseButton::Middle),
        3 => Ok(MouseButton::Back),
        4 => Ok(MouseButton::Forward),
        other => Err(format!("invalid MouseButton tag {other}")),
    }
}

fn encode_gamepad_button(btn: GamepadButton) -> u8 {
    match btn {
        GamepadButton::South => 0,
        GamepadButton::East => 1,
        GamepadButton::North => 2,
        GamepadButton::West => 3,
        GamepadButton::LeftBumper => 4,
        GamepadButton::RightBumper => 5,
        GamepadButton::LeftTrigger => 6,
        GamepadButton::RightTrigger => 7,
        GamepadButton::Select => 8,
        GamepadButton::Start => 9,
        GamepadButton::Mode => 10,
        GamepadButton::LeftThumb => 11,
        GamepadButton::RightThumb => 12,
        GamepadButton::DPadUp => 13,
        GamepadButton::DPadDown => 14,
        GamepadButton::DPadLeft => 15,
        GamepadButton::DPadRight => 16,
    }
}

fn decode_gamepad_button(raw: u8) -> Result<GamepadButton, String> {
    match raw {
        0 => Ok(GamepadButton::South),
        1 => Ok(GamepadButton::East),
        2 => Ok(GamepadButton::North),
        3 => Ok(GamepadButton::West),
        4 => Ok(GamepadButton::LeftBumper),
        5 => Ok(GamepadButton::RightBumper),
        6 => Ok(GamepadButton::LeftTrigger),
        7 => Ok(GamepadButton::RightTrigger),
        8 => Ok(GamepadButton::Select),
        9 => Ok(GamepadButton::Start),
        10 => Ok(GamepadButton::Mode),
        11 => Ok(GamepadButton::LeftThumb),
        12 => Ok(GamepadButton::RightThumb),
        13 => Ok(GamepadButton::DPadUp),
        14 => Ok(GamepadButton::DPadDown),
        15 => Ok(GamepadButton::DPadLeft),
        16 => Ok(GamepadButton::DPadRight),
        other => Err(format!("invalid GamepadButton tag {other}")),
    }
}

fn encode_gamepad_axis(axis: GamepadAxis) -> u8 {
    match axis {
        GamepadAxis::LeftStickX => 0,
        GamepadAxis::LeftStickY => 1,
        GamepadAxis::RightStickX => 2,
        GamepadAxis::RightStickY => 3,
        GamepadAxis::LeftTrigger => 4,
        GamepadAxis::RightTrigger => 5,
        GamepadAxis::DPadX => 6,
        GamepadAxis::DPadY => 7,
    }
}

fn decode_gamepad_axis(raw: u8) -> Result<GamepadAxis, String> {
    match raw {
        0 => Ok(GamepadAxis::LeftStickX),
        1 => Ok(GamepadAxis::LeftStickY),
        2 => Ok(GamepadAxis::RightStickX),
        3 => Ok(GamepadAxis::RightStickY),
        4 => Ok(GamepadAxis::LeftTrigger),
        5 => Ok(GamepadAxis::RightTrigger),
        6 => Ok(GamepadAxis::DPadX),
        7 => Ok(GamepadAxis::DPadY),
        other => Err(format!("invalid GamepadAxis tag {other}")),
    }
}

fn encode_digital_binding(w: &mut Encoder<'_>, b: DigitalBinding) {
    match b {
        DigitalBinding::Key(k) => {
            w.write_u8(0);
            w.write_u8(encode_key_code(k));
        }
        DigitalBinding::Mouse(m) => {
            w.write_u8(1);
            w.write_u8(encode_mouse_button(m));
        }
        DigitalBinding::GamepadButton(g) => {
            w.write_u8(2);
            w.write_u8(encode_gamepad_button(g));
        }
    }
}

fn decode_digital_binding(r: &mut Decoder<'_>) -> Result<DigitalBinding, String> {
    match r.read_u8()? {
        0 => Ok(DigitalBinding::Key(decode_key_code(r.read_u8()?)?)),
        1 => Ok(DigitalBinding::Mouse(decode_mouse_button(r.read_u8()?)?)),
        2 => Ok(DigitalBinding::GamepadButton(decode_gamepad_button(
            r.read_u8()?,
        )?)),
        other => Err(format!("invalid DigitalBinding tag {other}")),
    }
}

fn encode_binding_source(w: &mut Encoder<'_>, src: BindingSource) {
    match src {
        BindingSource::Digital(d) => {
            w.write_u8(0);
            encode_digital_binding(w, d);
        }
        BindingSource::GamepadAxis { axis, invert } => {
            w.write_u8(1);
            w.write_u8(encode_gamepad_axis(axis));
            w.write_bool(invert);
        }
        BindingSource::CompositeAxis1D { negative, positive } => {
            w.write_u8(2);
            encode_digital_binding(w, negative);
            encode_digital_binding(w, positive);
        }
        BindingSource::CompositeAxis2D {
            up,
            down,
            left,
            right,
        } => {
            w.write_u8(3);
            encode_digital_binding(w, up);
            encode_digital_binding(w, down);
            encode_digital_binding(w, left);
            encode_digital_binding(w, right);
        }
        BindingSource::GamepadStick2D {
            x_axis,
            y_axis,
            invert_x,
            invert_y,
        } => {
            w.write_u8(4);
            w.write_u8(encode_gamepad_axis(x_axis));
            w.write_u8(encode_gamepad_axis(y_axis));
            w.write_bool(invert_x);
            w.write_bool(invert_y);
        }
    }
}

fn decode_binding_source(r: &mut Decoder<'_>) -> Result<BindingSource, String> {
    match r.read_u8()? {
        0 => Ok(BindingSource::Digital(decode_digital_binding(r)?)),
        1 => Ok(BindingSource::GamepadAxis {
            axis: decode_gamepad_axis(r.read_u8()?)?,
            invert: r.read_bool()?,
        }),
        2 => Ok(BindingSource::CompositeAxis1D {
            negative: decode_digital_binding(r)?,
            positive: decode_digital_binding(r)?,
        }),
        3 => Ok(BindingSource::CompositeAxis2D {
            up: decode_digital_binding(r)?,
            down: decode_digital_binding(r)?,
            left: decode_digital_binding(r)?,
            right: decode_digital_binding(r)?,
        }),
        4 => Ok(BindingSource::GamepadStick2D {
            x_axis: decode_gamepad_axis(r.read_u8()?)?,
            y_axis: decode_gamepad_axis(r.read_u8()?)?,
            invert_x: r.read_bool()?,
            invert_y: r.read_bool()?,
        }),
        other => Err(format!("invalid BindingSource tag {other}")),
    }
}

fn encode_action_map(w: &mut Encoder<'_>, map: &ActionMap) {
    w.write_len(map.contexts.len());
    for (id, ctx) in &map.contexts {
        w.write_u32(id.0);
        w.write_str(&ctx.name);
        w.write_i32(ctx.priority);
        w.write_bool(ctx.blocks_lower_contexts);
        w.write_len(ctx.bindings.len());
        for binding in &ctx.bindings {
            w.write_u32(binding.action.0);
            let kind_tag = match binding.kind {
                ActionKind::Digital => 0,
                ActionKind::Axis1D => 1,
                ActionKind::Axis2D => 2,
            };
            w.write_u8(kind_tag);
            encode_binding_source(w, binding.source);
            w.write_f32(binding.deadzone.inner);
            w.write_f32(binding.deadzone.outer);
        }
    }
}

fn decode_action_map(r: &mut Decoder<'_>) -> Result<ActionMap, String> {
    let count = r.read_len(MAX_COLLECTION_LEN)?;
    let mut contexts = BTreeMap::new();
    for _ in 0..count {
        let id = InputContextId(r.read_u32()?);
        let name = r.read_str()?;
        let priority = r.read_i32()?;
        let blocks_lower_contexts = r.read_bool()?;
        let b_count = r.read_len(MAX_COLLECTION_LEN)?;
        let mut bindings = Vec::with_capacity(b_count);
        for _ in 0..b_count {
            let action = ActionId(r.read_u32()?);
            let kind = match r.read_u8()? {
                0 => ActionKind::Digital,
                1 => ActionKind::Axis1D,
                2 => ActionKind::Axis2D,
                other => return Err(format!("invalid ActionKind tag {other}")),
            };
            let source = decode_binding_source(r)?;
            let inner = r.read_f32()?;
            let outer = r.read_f32()?;
            bindings.push(ActionBinding {
                action,
                kind,
                source,
                deadzone: DeadzoneConfig { inner, outer },
            });
        }
        contexts.insert(
            id,
            InputContext {
                id,
                name,
                priority,
                blocks_lower_contexts,
                bindings,
            },
        );
    }
    Ok(ActionMap { contexts })
}

fn encode_context_stack(w: &mut Encoder<'_>, stack: &InputContextStack) {
    w.write_len(stack.active_ids.len());
    for id in &stack.active_ids {
        w.write_u32(id.0);
    }
    w.write_len(stack.swallowed_until_released.len());
    for &b in &stack.swallowed_until_released {
        encode_digital_binding(w, b);
    }
}

fn decode_context_stack(r: &mut Decoder<'_>) -> Result<InputContextStack, String> {
    let active_len = r.read_len(MAX_COLLECTION_LEN)?;
    let mut active_ids = Vec::with_capacity(active_len);
    for _ in 0..active_len {
        active_ids.push(InputContextId(r.read_u32()?));
    }
    let swallowed_len = r.read_len(MAX_COLLECTION_LEN)?;
    let mut stack = InputContextStack::new();
    stack.active_ids = active_ids;
    stack.swallowed_until_released.reserve(swallowed_len);
    for _ in 0..swallowed_len {
        stack.swallow_until_released(decode_digital_binding(r)?);
    }
    Ok(stack)
}

fn encode_raw_input_event(w: &mut Encoder<'_>, ev: RawInputEvent) {
    match ev {
        RawInputEvent::Key { code, pressed } => {
            w.write_u8(0);
            w.write_u8(encode_key_code(code));
            w.write_bool(pressed);
        }
        RawInputEvent::MouseButton { button, pressed } => {
            w.write_u8(1);
            w.write_u8(encode_mouse_button(button));
            w.write_bool(pressed);
        }
        RawInputEvent::MouseDelta { delta } => {
            w.write_u8(2);
            w.write_vec2(delta);
        }
        RawInputEvent::GamepadConnected { id } => {
            w.write_u8(3);
            w.write_u32(id.0);
        }
        RawInputEvent::GamepadDisconnected { id } => {
            w.write_u8(4);
            w.write_u32(id.0);
        }
        RawInputEvent::GamepadButton {
            id,
            button,
            pressed,
        } => {
            w.write_u8(5);
            w.write_u32(id.0);
            w.write_u8(encode_gamepad_button(button));
            w.write_bool(pressed);
        }
        RawInputEvent::GamepadAxis { id, axis, value } => {
            w.write_u8(6);
            w.write_u32(id.0);
            w.write_u8(encode_gamepad_axis(axis));
            w.write_f32(value);
        }
        RawInputEvent::WindowFocusChanged { focused } => {
            w.write_u8(7);
            w.write_bool(focused);
        }
    }
}

fn decode_raw_input_event(r: &mut Decoder<'_>) -> Result<RawInputEvent, String> {
    match r.read_u8()? {
        0 => Ok(RawInputEvent::Key {
            code: decode_key_code(r.read_u8()?)?,
            pressed: r.read_bool()?,
        }),
        1 => Ok(RawInputEvent::MouseButton {
            button: decode_mouse_button(r.read_u8()?)?,
            pressed: r.read_bool()?,
        }),
        2 => Ok(RawInputEvent::MouseDelta {
            delta: r.read_vec2()?,
        }),
        3 => Ok(RawInputEvent::GamepadConnected {
            id: GamepadId(r.read_u32()?),
        }),
        4 => Ok(RawInputEvent::GamepadDisconnected {
            id: GamepadId(r.read_u32()?),
        }),
        5 => Ok(RawInputEvent::GamepadButton {
            id: GamepadId(r.read_u32()?),
            button: decode_gamepad_button(r.read_u8()?)?,
            pressed: r.read_bool()?,
        }),
        6 => Ok(RawInputEvent::GamepadAxis {
            id: GamepadId(r.read_u32()?),
            axis: decode_gamepad_axis(r.read_u8()?)?,
            value: r.read_f32()?,
        }),
        7 => Ok(RawInputEvent::WindowFocusChanged {
            focused: r.read_bool()?,
        }),
        other => Err(format!("invalid RawInputEvent tag {other}")),
    }
}

fn encode_tick_observation(w: &mut Encoder<'_>, obs: TickDeviceObservation) {
    match obs {
        TickDeviceObservation::KeyboardOrMouseDiscrete => w.write_u8(0),
        TickDeviceObservation::MouseDelta(v) => {
            w.write_u8(1);
            w.write_vec2(v);
        }
        TickDeviceObservation::GamepadConnected(id) => {
            w.write_u8(2);
            w.write_u32(id.0);
        }
        TickDeviceObservation::GamepadDisconnected {
            id,
            cleared_buttons,
            cleared_axes,
        } => {
            w.write_u8(3);
            w.write_u32(id.0);
            w.write_u32(cleared_buttons);
            w.write_u32(cleared_axes);
        }
        TickDeviceObservation::GamepadButton(id) => {
            w.write_u8(4);
            w.write_u32(id.0);
        }
        TickDeviceObservation::GamepadAxis { id, value } => {
            w.write_u8(5);
            w.write_u32(id.0);
            w.write_f32(value);
        }
    }
}

fn decode_tick_observation(r: &mut Decoder<'_>) -> Result<TickDeviceObservation, String> {
    match r.read_u8()? {
        0 => Ok(TickDeviceObservation::KeyboardOrMouseDiscrete),
        1 => Ok(TickDeviceObservation::MouseDelta(r.read_vec2()?)),
        2 => Ok(TickDeviceObservation::GamepadConnected(GamepadId(
            r.read_u32()?,
        ))),
        3 => Ok(TickDeviceObservation::GamepadDisconnected {
            id: GamepadId(r.read_u32()?),
            cleared_buttons: r.read_u32()?,
            cleared_axes: r.read_u32()?,
        }),
        4 => Ok(TickDeviceObservation::GamepadButton(GamepadId(
            r.read_u32()?,
        ))),
        5 => Ok(TickDeviceObservation::GamepadAxis {
            id: GamepadId(r.read_u32()?),
            value: r.read_f32()?,
        }),
        other => Err(format!("invalid TickDeviceObservation tag {other}")),
    }
}

fn encode_queue(w: &mut Encoder<'_>, queue: &PendingInputQueue) {
    w.write_len(queue.pending.len());
    for &ev in &queue.pending {
        encode_raw_input_event(w, ev);
    }
    w.write_len(queue.held_keys.len());
    for &k in &queue.held_keys {
        w.write_u8(encode_key_code(k));
    }
    w.write_len(queue.held_mouse.len());
    for &m in &queue.held_mouse {
        w.write_u8(encode_mouse_button(m));
    }
    w.write_len(queue.held_gamepad_buttons.len());
    for &((gid, btn), pressed) in &queue.held_gamepad_buttons {
        w.write_u32(gid.0);
        w.write_u8(encode_gamepad_button(btn));
        w.write_bool(pressed);
    }
    w.write_len(queue.gamepad_axes.len());
    for &((gid, axis), val) in &queue.gamepad_axes {
        w.write_u32(gid.0);
        w.write_u8(encode_gamepad_axis(axis));
        w.write_f32(val);
    }
    w.write_vec2(queue.mouse_delta_accum);
    w.write_u8(queue.active_source.to_u8());
    w.write_bool(queue.last_tick_lost_focus);
    w.write_len(queue.last_tick_observations.len());
    for &obs in &queue.last_tick_observations {
        encode_tick_observation(w, obs);
    }
}

fn decode_queue(r: &mut Decoder<'_>) -> Result<PendingInputQueue, String> {
    let pending_len = r.read_len(MAX_COLLECTION_LEN)?;
    let mut pending = Vec::with_capacity(pending_len);
    for _ in 0..pending_len {
        pending.push(decode_raw_input_event(r)?);
    }
    let keys_len = r.read_len(MAX_COLLECTION_LEN)?;
    let mut held_keys = Vec::with_capacity(keys_len);
    for _ in 0..keys_len {
        let key = decode_key_code(r.read_u8()?)?;
        if let Err(idx) = held_keys.binary_search(&key) {
            held_keys.insert(idx, key);
        }
    }
    let mouse_len = r.read_len(MAX_COLLECTION_LEN)?;
    let mut held_mouse = Vec::with_capacity(mouse_len);
    for _ in 0..mouse_len {
        let btn = decode_mouse_button(r.read_u8()?)?;
        if let Err(idx) = held_mouse.binary_search(&btn) {
            held_mouse.insert(idx, btn);
        }
    }
    let pad_btn_len = r.read_len(MAX_COLLECTION_LEN)?;
    let mut held_gamepad_buttons = Vec::with_capacity(pad_btn_len);
    for _ in 0..pad_btn_len {
        let gid = GamepadId(r.read_u32()?);
        let btn = decode_gamepad_button(r.read_u8()?)?;
        let pressed = r.read_bool()?;
        let key = (gid, btn);
        match held_gamepad_buttons.binary_search_by_key(&key, |(k, _)| *k) {
            Ok(idx) => held_gamepad_buttons[idx].1 = pressed,
            Err(idx) => held_gamepad_buttons.insert(idx, (key, pressed)),
        }
    }
    let pad_axis_len = r.read_len(MAX_COLLECTION_LEN)?;
    let mut gamepad_axes = Vec::with_capacity(pad_axis_len);
    for _ in 0..pad_axis_len {
        let gid = GamepadId(r.read_u32()?);
        let axis = decode_gamepad_axis(r.read_u8()?)?;
        let val = r.read_f32()?;
        let key = (gid, axis);
        match gamepad_axes.binary_search_by_key(&key, |(k, _)| *k) {
            Ok(idx) => gamepad_axes[idx].1 = val,
            Err(idx) => gamepad_axes.insert(idx, (key, val)),
        }
    }
    let mouse_delta_accum = r.read_vec2()?;
    let active_source = InputSourceKind::from_u8(r.read_u8()?)
        .ok_or_else(|| String::from("invalid InputSourceKind tag"))?;
    let last_tick_lost_focus = r.read_bool()?;
    let obs_len = r.read_len(MAX_COLLECTION_LEN)?;
    let mut last_tick_observations = Vec::with_capacity(obs_len);
    for _ in 0..obs_len {
        last_tick_observations.push(decode_tick_observation(r)?);
    }
    let mut queue = PendingInputQueue::new();
    queue.pending = pending;
    queue.held_keys = held_keys;
    queue.held_mouse = held_mouse;
    queue.held_gamepad_buttons = held_gamepad_buttons;
    queue.gamepad_axes = gamepad_axes;
    queue.mouse_delta_accum = mouse_delta_accum;
    queue.active_source = active_source;
    queue.last_tick_lost_focus = last_tick_lost_focus;
    queue.last_tick_observations = last_tick_observations;
    Ok(queue)
}

fn encode_buffer(w: &mut Encoder<'_>, buf: &ActionBuffer) {
    w.write_len(buf.buffered_press_ticks.len());
    for &(action, tick) in &buf.buffered_press_ticks {
        w.write_u32(action.0);
        w.write_u64(tick);
    }
}

fn decode_buffer(r: &mut Decoder<'_>) -> Result<ActionBuffer, String> {
    let len = r.read_len(MAX_COLLECTION_LEN)?;
    let mut buf = ActionBuffer::new();
    buf.buffered_press_ticks.reserve(len);
    for _ in 0..len {
        let action = ActionId(r.read_u32()?);
        let tick = r.read_u64()?;
        buf.record_press(action, tick);
    }
    Ok(buf)
}

fn encode_chord_combo(w: &mut Encoder<'_>, cc: &ChordComboRecognizer) {
    w.write_u64(cc.buffer_window_ticks);
    w.write_len(cc.max_history_len);
    w.write_bool(cc.chord_holdback_enabled);
    w.write_u64(cc.next_seq);
    w.write_opt_u64(cc.last_resolved_tick);

    w.write_len(cc.chords.len());
    for (&id, chord) in &cc.chords {
        w.write_u32(id.0);
        w.write_u64(chord.window_ticks);
        w.write_i32(chord.priority);
        w.write_bool(chord.consume_inputs);
        w.write_len(chord.actions.len());
        for &a in &chord.actions {
            w.write_u32(a.0);
        }
    }

    w.write_len(cc.combos.len());
    for (&id, rule) in &cc.combos {
        w.write_u32(id.0);
        w.write_u64(rule.max_gap_ticks);
        w.write_opt_u64(rule.max_total_ticks);
        w.write_i32(rule.priority);
        w.write_bool(rule.consume_inputs);
        w.write_len(rule.steps.len());
        for &step in &rule.steps {
            w.write_u32(step.0);
        }
    }

    w.write_len(cc.history.len());
    for ev in &cc.history {
        w.write_u64(ev.seq);
        w.write_u64(ev.sim_tick);
        w.write_u32(ev.action.0);
        w.write_bool(ev.consumed);
        w.write_bool(ev.dispatched_as_single);
    }

    w.write_len(cc.fired_rules.len());
    for &(id, seq) in &cc.fired_rules {
        w.write_u32(id.0);
        w.write_u64(seq);
    }
}

fn decode_chord_combo(r: &mut Decoder<'_>) -> Result<ChordComboRecognizer, String> {
    let mut cc = ChordComboRecognizer::new();
    cc.buffer_window_ticks = r.read_u64()?;
    cc.max_history_len = r.read_len(MAX_COLLECTION_LEN)?;
    cc.chord_holdback_enabled = r.read_bool()?;
    cc.next_seq = r.read_u64()?;
    cc.last_resolved_tick = r.read_opt_u64()?;

    let chord_len = r.read_len(MAX_COLLECTION_LEN)?;
    for _ in 0..chord_len {
        let id = ComboId(r.read_u32()?);
        let window_ticks = r.read_u64()?;
        let priority = r.read_i32()?;
        let consume_inputs = r.read_bool()?;
        let act_len = r.read_len(MAX_COLLECTION_LEN)?;
        let mut actions = Vec::with_capacity(act_len);
        for _ in 0..act_len {
            actions.push(ActionId(r.read_u32()?));
        }
        cc.chords.insert(
            id,
            ChordDefinition {
                id,
                actions,
                window_ticks,
                priority,
                consume_inputs,
            },
        );
    }

    let combo_len = r.read_len(MAX_COLLECTION_LEN)?;
    for _ in 0..combo_len {
        let id = ComboId(r.read_u32()?);
        let max_gap_ticks = r.read_u64()?;
        let max_total_ticks = r.read_opt_u64()?;
        let priority = r.read_i32()?;
        let consume_inputs = r.read_bool()?;
        let step_len = r.read_len(MAX_COLLECTION_LEN)?;
        let mut steps = Vec::with_capacity(step_len);
        for _ in 0..step_len {
            steps.push(ActionId(r.read_u32()?));
        }
        cc.combos.insert(
            id,
            ComboRule {
                id,
                steps,
                max_gap_ticks,
                max_total_ticks,
                priority,
                consume_inputs,
            },
        );
    }

    let hist_len = r.read_len(MAX_COLLECTION_LEN)?;
    cc.history = Vec::with_capacity(hist_len);
    for _ in 0..hist_len {
        cc.history.push(BufferedPressEntry {
            seq: r.read_u64()?,
            sim_tick: r.read_u64()?,
            action: ActionId(r.read_u32()?),
            consumed: r.read_bool()?,
            dispatched_as_single: r.read_bool()?,
        });
    }

    let fired_len = r.read_len(MAX_COLLECTION_LEN)?;
    for _ in 0..fired_len {
        let id = ComboId(r.read_u32()?);
        let seq = r.read_u64()?;
        let _ = cc.insert_fired_rule(id, seq);
    }

    Ok(cc)
}

fn encode_stick_response_config(w: &mut Encoder<'_>, cfg: StickResponseConfig) {
    match cfg.deadzone {
        DeadzonePreset::None => w.write_u8(0),
        DeadzonePreset::Precise => w.write_u8(1),
        DeadzonePreset::Standard => w.write_u8(2),
        DeadzonePreset::Relaxed => w.write_u8(3),
        DeadzonePreset::AxialStandard => w.write_u8(4),
        DeadzonePreset::AxialRelaxed => w.write_u8(5),
        DeadzonePreset::Custom {
            shape,
            inner,
            outer,
        } => {
            w.write_u8(6);
            w.write_u8(match shape {
                DeadzoneShape::Radial => 0,
                DeadzoneShape::Axial => 1,
            });
            w.write_f32(inner);
            w.write_f32(outer);
        }
    }
    w.write_u8(match cfg.curve {
        ResponseCurve::Linear => 0,
        ResponseCurve::Quadratic => 1,
        ResponseCurve::Cubic => 2,
        ResponseCurve::SCurve => 3,
    });
    w.write_f32(cfg.sensitivity);
    w.write_bool(cfg.invert_x);
    w.write_bool(cfg.invert_y);
}

fn decode_stick_response_config(r: &mut Decoder<'_>) -> Result<StickResponseConfig, String> {
    let deadzone = match r.read_u8()? {
        0 => DeadzonePreset::None,
        1 => DeadzonePreset::Precise,
        2 => DeadzonePreset::Standard,
        3 => DeadzonePreset::Relaxed,
        4 => DeadzonePreset::AxialStandard,
        5 => DeadzonePreset::AxialRelaxed,
        6 => {
            let shape = match r.read_u8()? {
                0 => DeadzoneShape::Radial,
                1 => DeadzoneShape::Axial,
                other => return Err(format!("invalid DeadzoneShape tag {other}")),
            };
            let inner = r.read_f32()?;
            let outer = r.read_f32()?;
            DeadzonePreset::Custom {
                shape,
                inner,
                outer,
            }
        }
        other => return Err(format!("invalid DeadzonePreset tag {other}")),
    };
    let curve = match r.read_u8()? {
        0 => ResponseCurve::Linear,
        1 => ResponseCurve::Quadratic,
        2 => ResponseCurve::Cubic,
        3 => ResponseCurve::SCurve,
        other => return Err(format!("invalid ResponseCurve tag {other}")),
    };
    let sensitivity = r.read_f32()?;
    let invert_x = r.read_bool()?;
    let invert_y = r.read_bool()?;
    Ok(StickResponseConfig {
        deadzone,
        curve,
        sensitivity,
        invert_x,
        invert_y,
    }
    .sanitized())
}

fn encode_accessibility(w: &mut Encoder<'_>, acc: &InputAccessibilityLayer) {
    w.write_len(acc.hold_to_toggle.len());
    for (&action, &rule) in &acc.hold_to_toggle {
        w.write_u32(action.0);
        w.write_bool(rule.enabled);
        w.write_u8(match rule.focus_policy {
            ToggleFocusPolicy::ReleaseOnFocusLoss => 0,
            ToggleFocusPolicy::PreserveOnFocusLoss => 1,
        });
    }
    w.write_len(acc.latched_toggles.len());
    for &action in &acc.latched_toggles {
        w.write_u32(action.0);
    }
    w.write_len(acc.axis_1d_curves.len());
    for (&action, &cfg) in &acc.axis_1d_curves {
        w.write_u32(action.0);
        encode_stick_response_config(w, cfg);
    }
    w.write_len(acc.axis_2d_curves.len());
    for (&action, &cfg) in &acc.axis_2d_curves {
        w.write_u32(action.0);
        encode_stick_response_config(w, cfg);
    }
    match acc.default_stick_curve {
        None => w.write_u8(0),
        Some(cfg) => {
            w.write_u8(1);
            encode_stick_response_config(w, cfg);
        }
    }
}

fn decode_accessibility(r: &mut Decoder<'_>) -> Result<InputAccessibilityLayer, String> {
    let mut acc = InputAccessibilityLayer::new();
    let htt_len = r.read_len(MAX_COLLECTION_LEN)?;
    for _ in 0..htt_len {
        let action = ActionId(r.read_u32()?);
        let enabled = r.read_bool()?;
        let focus_policy = match r.read_u8()? {
            0 => ToggleFocusPolicy::ReleaseOnFocusLoss,
            1 => ToggleFocusPolicy::PreserveOnFocusLoss,
            other => return Err(format!("invalid ToggleFocusPolicy tag {other}")),
        };
        acc.hold_to_toggle.insert(
            action,
            HoldToToggleRule {
                enabled,
                focus_policy,
            },
        );
    }
    let latch_len = r.read_len(MAX_COLLECTION_LEN)?;
    for _ in 0..latch_len {
        acc.insert_latched_toggle(ActionId(r.read_u32()?));
    }
    let c1_len = r.read_len(MAX_COLLECTION_LEN)?;
    for _ in 0..c1_len {
        let action = ActionId(r.read_u32()?);
        let cfg = decode_stick_response_config(r)?;
        acc.axis_1d_curves.insert(action, cfg);
    }
    let c2_len = r.read_len(MAX_COLLECTION_LEN)?;
    for _ in 0..c2_len {
        let action = ActionId(r.read_u32()?);
        let cfg = decode_stick_response_config(r)?;
        acc.axis_2d_curves.insert(action, cfg);
    }
    acc.default_stick_curve = match r.read_u8()? {
        0 => None,
        1 => Some(decode_stick_response_config(r)?),
        other => return Err(format!("invalid Option<StickResponseConfig> tag {other}")),
    };
    Ok(acc)
}

fn encode_active_device(w: &mut Encoder<'_>, dev: ActiveInputDevice) {
    match dev {
        ActiveInputDevice::KeyboardMouse => w.write_u8(0),
        ActiveInputDevice::Gamepad { id, family } => {
            w.write_u8(1);
            w.write_u32(id.0);
            w.write_u8(family.to_u8());
        }
    }
}

fn decode_active_device(r: &mut Decoder<'_>) -> Result<ActiveInputDevice, String> {
    match r.read_u8()? {
        0 => Ok(ActiveInputDevice::KeyboardMouse),
        1 => {
            let id = GamepadId(r.read_u32()?);
            let family = GamepadFamily::from_u8(r.read_u8()?)
                .ok_or_else(|| String::from("invalid GamepadFamily tag"))?;
            Ok(ActiveInputDevice::Gamepad { id, family })
        }
        other => Err(format!("invalid ActiveInputDevice tag {other}")),
    }
}

fn encode_device_tracker(w: &mut Encoder<'_>, dt: &InputDeviceTracker) {
    w.write_f32(dt.config.gamepad_axis_threshold);
    w.write_f32(dt.config.mouse_delta_threshold);
    w.write_u64(dt.config.min_switch_interval_ticks);
    encode_active_device(w, dt.active_device);
    w.write_opt_u64(dt.last_switch_tick);

    w.write_len(dt.gamepads.len());
    for (&id, info) in &dt.gamepads {
        w.write_u32(id.0);
        w.write_str(&info.name);
        w.write_opt_u16(info.vendor_id);
        w.write_opt_u16(info.product_id);
        w.write_u8(info.family.to_u8());
        w.write_bool(info.connected);
    }

    w.write_len(dt.disconnected_history.len());
    for &id in &dt.disconnected_history {
        w.write_u32(id.0);
    }

    w.write_len(dt.lifecycle_events.len());
    for &ev in &dt.lifecycle_events {
        match ev {
            GamepadLifecycleEvent::Connected { tick, id, family } => {
                w.write_u8(0);
                w.write_u64(tick);
                w.write_u32(id.0);
                w.write_u8(family.to_u8());
            }
            GamepadLifecycleEvent::Disconnected {
                tick,
                id,
                family,
                cleared_buttons,
                cleared_axes,
            } => {
                w.write_u8(1);
                w.write_u64(tick);
                w.write_u32(id.0);
                w.write_u8(family.to_u8());
                w.write_u32(cleared_buttons);
                w.write_u32(cleared_axes);
            }
            GamepadLifecycleEvent::Reconnected { tick, id, family } => {
                w.write_u8(2);
                w.write_u64(tick);
                w.write_u32(id.0);
                w.write_u8(family.to_u8());
            }
        }
    }

    w.write_len(dt.device_change_events.len());
    for &ev in &dt.device_change_events {
        w.write_u64(ev.tick);
        encode_active_device(w, ev.previous);
        encode_active_device(w, ev.current);
    }

    w.write_bool(dt.touched);
}

fn decode_device_tracker(r: &mut Decoder<'_>) -> Result<InputDeviceTracker, String> {
    let gamepad_axis_threshold = r.read_f32()?;
    let mouse_delta_threshold = r.read_f32()?;
    let min_switch_interval_ticks = r.read_u64()?;
    let config = DeviceSwitchConfig::new(
        gamepad_axis_threshold,
        mouse_delta_threshold,
        min_switch_interval_ticks,
    );
    let active_device = decode_active_device(r)?;
    let last_switch_tick = r.read_opt_u64()?;

    let gp_len = r.read_len(MAX_COLLECTION_LEN)?;
    let mut gamepads = BTreeMap::new();
    for _ in 0..gp_len {
        let id = GamepadId(r.read_u32()?);
        let name = r.read_str()?;
        let vendor_id = r.read_opt_u16()?;
        let product_id = r.read_opt_u16()?;
        let family = GamepadFamily::from_u8(r.read_u8()?)
            .ok_or_else(|| String::from("invalid GamepadFamily tag"))?;
        let connected = r.read_bool()?;
        gamepads.insert(
            id,
            GamepadInfo {
                id,
                name,
                vendor_id,
                product_id,
                family,
                connected,
            },
        );
    }

    let disc_len = r.read_len(MAX_COLLECTION_LEN)?;
    let mut disconnected_history = BTreeSet::new();
    for _ in 0..disc_len {
        disconnected_history.insert(GamepadId(r.read_u32()?));
    }

    let lc_len = r.read_len(MAX_COLLECTION_LEN)?;
    let mut lifecycle_events = Vec::with_capacity(lc_len);
    for _ in 0..lc_len {
        let ev = match r.read_u8()? {
            0 => GamepadLifecycleEvent::Connected {
                tick: r.read_u64()?,
                id: GamepadId(r.read_u32()?),
                family: GamepadFamily::from_u8(r.read_u8()?)
                    .ok_or_else(|| String::from("invalid GamepadFamily tag"))?,
            },
            1 => GamepadLifecycleEvent::Disconnected {
                tick: r.read_u64()?,
                id: GamepadId(r.read_u32()?),
                family: GamepadFamily::from_u8(r.read_u8()?)
                    .ok_or_else(|| String::from("invalid GamepadFamily tag"))?,
                cleared_buttons: r.read_u32()?,
                cleared_axes: r.read_u32()?,
            },
            2 => GamepadLifecycleEvent::Reconnected {
                tick: r.read_u64()?,
                id: GamepadId(r.read_u32()?),
                family: GamepadFamily::from_u8(r.read_u8()?)
                    .ok_or_else(|| String::from("invalid GamepadFamily tag"))?,
            },
            other => return Err(format!("invalid GamepadLifecycleEvent tag {other}")),
        };
        lifecycle_events.push(ev);
    }

    let ch_len = r.read_len(MAX_COLLECTION_LEN)?;
    let mut device_change_events = Vec::with_capacity(ch_len);
    for _ in 0..ch_len {
        device_change_events.push(ActiveDeviceChangedEvent {
            tick: r.read_u64()?,
            previous: decode_active_device(r)?,
            current: decode_active_device(r)?,
        });
    }

    let touched = r.read_bool()?;

    Ok(InputDeviceTracker {
        config,
        active_device,
        last_switch_tick,
        gamepads,
        disconnected_history,
        lifecycle_events,
        device_change_events,
        touched,
    })
}

fn encode_rumble_envelope(w: &mut Encoder<'_>, env: RumbleEnvelope) {
    match env {
        RumbleEnvelope::Constant => w.write_u8(0),
        RumbleEnvelope::LinearDecay => w.write_u8(1),
        RumbleEnvelope::EaseOutQuad => w.write_u8(2),
        RumbleEnvelope::Pulse {
            on_ticks,
            off_ticks,
        } => {
            w.write_u8(3);
            w.write_u32(on_ticks);
            w.write_u32(off_ticks);
        }
    }
}

fn decode_rumble_envelope(r: &mut Decoder<'_>) -> Result<RumbleEnvelope, String> {
    match r.read_u8()? {
        0 => Ok(RumbleEnvelope::Constant),
        1 => Ok(RumbleEnvelope::LinearDecay),
        2 => Ok(RumbleEnvelope::EaseOutQuad),
        3 => Ok(RumbleEnvelope::Pulse {
            on_ticks: r.read_u32()?,
            off_ticks: r.read_u32()?,
        }),
        other => Err(format!("invalid RumbleEnvelope tag {other}")),
    }
}

fn encode_haptic_target(w: &mut Encoder<'_>, target: HapticTarget) {
    match target {
        HapticTarget::ActiveGamepad => w.write_u8(0),
        HapticTarget::Gamepad(id) => {
            w.write_u8(1);
            w.write_u32(id.0);
        }
        HapticTarget::AllConnected => w.write_u8(2),
    }
}

fn decode_haptic_target(r: &mut Decoder<'_>) -> Result<HapticTarget, String> {
    match r.read_u8()? {
        0 => Ok(HapticTarget::ActiveGamepad),
        1 => Ok(HapticTarget::Gamepad(GamepadId(r.read_u32()?))),
        2 => Ok(HapticTarget::AllConnected),
        other => Err(format!("invalid HapticTarget tag {other}")),
    }
}

fn encode_haptics(w: &mut Encoder<'_>, h: &HapticController) {
    w.write_len(h.max_active_effects);
    w.write_bool(h.enabled);
    w.write_f32(h.intensity_scale);
    w.write_bool(h.recording_enabled);
    w.write_u64(h.next_seq);

    w.write_len(h.active_effects.len());
    for eff in &h.active_effects {
        w.write_u64(eff.seq);
        w.write_u64(eff.start_tick);
        encode_haptic_target(w, eff.command.target);
        w.write_f32(eff.command.strong_magnitude);
        w.write_f32(eff.command.weak_magnitude);
        w.write_u32(eff.command.duration_ticks);
        encode_rumble_envelope(w, eff.command.envelope);
        w.write_u8(eff.command.priority);
        w.write_opt_u32(eff.command.tag);
    }

    w.write_len(h.current_levels.len());
    for (&gid, &lvl) in &h.current_levels {
        w.write_u32(gid.0);
        w.write_f32(lvl.strong);
        w.write_f32(lvl.weak);
    }

    w.write_len(h.last_recorded_levels.len());
    for (&gid, &lvl) in &h.last_recorded_levels {
        w.write_u32(gid.0);
        w.write_f32(lvl.strong);
        w.write_f32(lvl.weak);
    }

    w.write_len(h.trace.motor_frames.len());
    for frame in &h.trace.motor_frames {
        w.write_u64(frame.tick);
        w.write_u32(frame.gamepad.0);
        w.write_f32(frame.level.strong);
        w.write_f32(frame.level.weak);
    }

    w.write_len(h.trace.events.len());
    for &ev in &h.trace.events {
        match ev {
            HapticTraceEvent::Submitted {
                tick,
                target,
                strong,
                weak,
                duration_ticks,
                envelope,
                priority,
                tag,
            } => {
                w.write_u8(0);
                w.write_u64(tick);
                encode_haptic_target(w, target);
                w.write_f32(strong);
                w.write_f32(weak);
                w.write_u32(duration_ticks);
                encode_rumble_envelope(w, envelope);
                w.write_u8(priority);
                w.write_opt_u32(tag);
            }
            HapticTraceEvent::Coalesced { tick, tag } => {
                w.write_u8(1);
                w.write_u64(tick);
                w.write_u32(tag);
            }
            HapticTraceEvent::Evicted {
                tick,
                evicted_priority,
                incoming_priority,
            } => {
                w.write_u8(2);
                w.write_u64(tick);
                w.write_u8(evicted_priority);
                w.write_u8(incoming_priority);
            }
            HapticTraceEvent::CancelledOnDisconnect {
                tick,
                gamepad,
                cancelled_count,
            } => {
                w.write_u8(3);
                w.write_u64(tick);
                w.write_u32(gamepad.0);
                w.write_u32(cancelled_count);
            }
            HapticTraceEvent::StoppedAll { tick } => {
                w.write_u8(4);
                w.write_u64(tick);
            }
        }
    }

    w.write_bool(h.touched);
}

fn decode_haptics(r: &mut Decoder<'_>) -> Result<HapticController, String> {
    let mut h = HapticController::new();
    h.max_active_effects = r.read_len(MAX_COLLECTION_LEN)?.max(1);
    h.enabled = r.read_bool()?;
    h.intensity_scale = r.read_f32()?;
    h.recording_enabled = r.read_bool()?;
    h.next_seq = r.read_u64()?;

    let eff_len = r.read_len(MAX_COLLECTION_LEN)?;
    h.active_effects = Vec::with_capacity(eff_len);
    for _ in 0..eff_len {
        let seq = r.read_u64()?;
        let start_tick = r.read_u64()?;
        let target = decode_haptic_target(r)?;
        let strong_magnitude = r.read_f32()?;
        let weak_magnitude = r.read_f32()?;
        let duration_ticks = r.read_u32()?;
        let envelope = decode_rumble_envelope(r)?;
        let priority = r.read_u8()?;
        let tag = r.read_opt_u32()?;
        h.active_effects.push(ActiveHapticEffect {
            seq,
            start_tick,
            command: HapticCommand {
                target,
                strong_magnitude,
                weak_magnitude,
                duration_ticks,
                envelope,
                priority,
                tag,
            },
        });
    }

    let cur_len = r.read_len(MAX_COLLECTION_LEN)?;
    for _ in 0..cur_len {
        let gid = GamepadId(r.read_u32()?);
        let strong = r.read_f32()?;
        let weak = r.read_f32()?;
        h.current_levels
            .insert(gid, RumbleMotorLevel::new(strong, weak));
    }

    let rec_len = r.read_len(MAX_COLLECTION_LEN)?;
    for _ in 0..rec_len {
        let gid = GamepadId(r.read_u32()?);
        let strong = r.read_f32()?;
        let weak = r.read_f32()?;
        h.last_recorded_levels
            .insert(gid, RumbleMotorLevel::new(strong, weak));
    }

    let frames_len = r.read_len(MAX_COLLECTION_LEN)?;
    let mut motor_frames = Vec::with_capacity(frames_len);
    for _ in 0..frames_len {
        motor_frames.push(HapticTraceEntry {
            tick: r.read_u64()?,
            gamepad: GamepadId(r.read_u32()?),
            level: RumbleMotorLevel::new(r.read_f32()?, r.read_f32()?),
        });
    }

    let events_len = r.read_len(MAX_COLLECTION_LEN)?;
    let mut events = Vec::with_capacity(events_len);
    for _ in 0..events_len {
        let ev = match r.read_u8()? {
            0 => HapticTraceEvent::Submitted {
                tick: r.read_u64()?,
                target: decode_haptic_target(r)?,
                strong: r.read_f32()?,
                weak: r.read_f32()?,
                duration_ticks: r.read_u32()?,
                envelope: decode_rumble_envelope(r)?,
                priority: r.read_u8()?,
                tag: r.read_opt_u32()?,
            },
            1 => HapticTraceEvent::Coalesced {
                tick: r.read_u64()?,
                tag: r.read_u32()?,
            },
            2 => HapticTraceEvent::Evicted {
                tick: r.read_u64()?,
                evicted_priority: r.read_u8()?,
                incoming_priority: r.read_u8()?,
            },
            3 => HapticTraceEvent::CancelledOnDisconnect {
                tick: r.read_u64()?,
                gamepad: GamepadId(r.read_u32()?),
                cancelled_count: r.read_u32()?,
            },
            4 => HapticTraceEvent::StoppedAll {
                tick: r.read_u64()?,
            },
            other => return Err(format!("invalid HapticTraceEvent tag {other}")),
        };
        events.push(ev);
    }

    h.trace = HapticTrace {
        motor_frames,
        events,
    };
    h.touched = r.read_bool()?;
    Ok(h)
}

fn encode_action_snapshot(w: &mut Encoder<'_>, snap: &ActionSnapshot) {
    w.write_u64(snap.tick);
    w.write_u8(snap.active_source.to_u8());
    w.write_len(snap.actions.len());
    for (&id, &val) in &snap.actions {
        w.write_u32(id.0);
        match val.canonical() {
            ActionValue::Digital(d) => {
                w.write_u8(0);
                w.write_bool(d.pressed);
                w.write_bool(d.just_pressed);
                w.write_bool(d.just_released);
            }
            ActionValue::Axis1D(v) => {
                w.write_u8(1);
                w.write_f32(v);
            }
            ActionValue::Axis2D(v) => {
                w.write_u8(2);
                w.write_vec2(v);
            }
        }
    }
}

fn decode_action_snapshot(r: &mut Decoder<'_>) -> Result<ActionSnapshot, String> {
    let tick = r.read_u64()?;
    let active_source = InputSourceKind::from_u8(r.read_u8()?)
        .ok_or_else(|| String::from("invalid InputSourceKind tag in ActionSnapshot"))?;
    let len = r.read_len(MAX_COLLECTION_LEN)?;
    let mut actions = BTreeMap::new();
    for _ in 0..len {
        let id = ActionId(r.read_u32()?);
        let val = match r.read_u8()? {
            0 => ActionValue::Digital(DigitalState {
                pressed: r.read_bool()?,
                just_pressed: r.read_bool()?,
                just_released: r.read_bool()?,
            }),
            1 => ActionValue::Axis1D(r.read_f32()?),
            2 => ActionValue::Axis2D(r.read_vec2()?),
            other => return Err(format!("invalid ActionValue tag {other}")),
        };
        actions.insert(id, val);
    }
    Ok(ActionSnapshot {
        tick,
        active_source,
        actions,
    })
}
