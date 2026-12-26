use std::collections::BTreeMap;

use unbound_engine_core::{HashLayer, TimeMachineError, TimeMachineParticipant, Vec2};

use crate::InputRuntime;
use crate::accessibility::InputAccessibilityLayer;
use crate::action_map::{ActionKind, ActionMap, BindingSource, DigitalBinding, InputContextStack};
use crate::combo::ChordComboRecognizer;
use crate::device::InputDeviceTracker;
use crate::haptics::HapticController;
use crate::queue::{ActionBuffer, PendingInputQueue};
use crate::replay_codec::{
    gamepad_axis_from_u8, gamepad_axis_to_u8, gamepad_button_from_u8, gamepad_button_to_u8,
    key_code_from_u8, key_code_to_u8, mouse_button_from_u8, mouse_button_to_u8,
};
use crate::types::{
    ActionId, ActionSnapshot, ActionValue, DigitalState, GamepadAxis, GamepadButton, GamepadId,
    InputSourceKind, KeyCode, MouseButton, canonical_f32,
};

pub const INPUT_SNAPSHOT_MAGIC: [u8; 4] = *b"UBIS";
pub const INPUT_SNAPSHOT_VERSION: u16 = 1;
const MAX_SNAPSHOT_COLLECTION_LEN: usize = 65_536;
const MAX_SNAPSHOT_STRING_BYTES: usize = 65_536;

pub(crate) struct BinWriter {
    buf: Vec<u8>,
}

impl BinWriter {
    pub(crate) fn new() -> Self {
        Self {
            buf: Vec::with_capacity(256),
        }
    }

    pub(crate) fn into_bytes(self) -> Vec<u8> {
        self.buf
    }

    pub(crate) fn write_bytes(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    pub(crate) fn write_u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    pub(crate) fn write_bool(&mut self, v: bool) {
        self.buf.push(u8::from(v));
    }

    pub(crate) fn write_u16(&mut self, v: u16) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub(crate) fn write_u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub(crate) fn write_i32(&mut self, v: i32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub(crate) fn write_u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub(crate) fn write_usize(&mut self, v: usize) {
        let clamped = u32::try_from(v).unwrap_or(u32::MAX);
        self.write_u32(clamped);
    }

    pub(crate) fn write_f32(&mut self, v: f32) {
        self.write_u32(canonical_f32(v).to_bits());
    }

    pub(crate) fn write_vec2(&mut self, v: Vec2) {
        self.write_f32(v.x);
        self.write_f32(v.y);
    }

    pub(crate) fn write_str(&mut self, s: &str) {
        self.write_usize(s.len());
        self.write_bytes(s.as_bytes());
    }

    pub(crate) fn write_blob(&mut self, bytes: &[u8]) {
        self.write_usize(bytes.len());
        self.write_bytes(bytes);
    }

    pub(crate) fn write_opt_u16(&mut self, v: Option<u16>) {
        match v {
            None => self.write_u8(0),
            Some(val) => {
                self.write_u8(1);
                self.write_u16(val);
            }
        }
    }

    pub(crate) fn write_opt_u32(&mut self, v: Option<u32>) {
        match v {
            None => self.write_u8(0),
            Some(val) => {
                self.write_u8(1);
                self.write_u32(val);
            }
        }
    }

    pub(crate) fn write_opt_u64(&mut self, v: Option<u64>) {
        match v {
            None => self.write_u8(0),
            Some(val) => {
                self.write_u8(1);
                self.write_u64(val);
            }
        }
    }

    pub(crate) fn write_key_code(&mut self, code: KeyCode) {
        self.write_u8(key_code_to_u8(code));
    }

    pub(crate) fn write_mouse_button(&mut self, button: MouseButton) {
        self.write_u8(mouse_button_to_u8(button));
    }

    pub(crate) fn write_gamepad_button(&mut self, button: GamepadButton) {
        self.write_u8(gamepad_button_to_u8(button));
    }

    pub(crate) fn write_gamepad_axis(&mut self, axis: GamepadAxis) {
        self.write_u8(gamepad_axis_to_u8(axis));
    }

    pub(crate) fn write_digital_binding(&mut self, binding: DigitalBinding) {
        match binding {
            DigitalBinding::Key(code) => {
                self.write_u8(0);
                self.write_key_code(code);
            }
            DigitalBinding::Mouse(button) => {
                self.write_u8(1);
                self.write_mouse_button(button);
            }
            DigitalBinding::GamepadButton(button) => {
                self.write_u8(2);
                self.write_gamepad_button(button);
            }
        }
    }

    pub(crate) fn write_action_kind(&mut self, kind: ActionKind) {
        let tag = match kind {
            ActionKind::Digital => 0,
            ActionKind::Axis1D => 1,
            ActionKind::Axis2D => 2,
        };
        self.write_u8(tag);
    }

    pub(crate) fn write_binding_source(&mut self, source: BindingSource) {
        match source {
            BindingSource::Digital(b) => {
                self.write_u8(0);
                self.write_digital_binding(b);
            }
            BindingSource::GamepadAxis { axis, invert } => {
                self.write_u8(1);
                self.write_gamepad_axis(axis);
                self.write_bool(invert);
            }
            BindingSource::CompositeAxis1D { negative, positive } => {
                self.write_u8(2);
                self.write_digital_binding(negative);
                self.write_digital_binding(positive);
            }
            BindingSource::CompositeAxis2D {
                up,
                down,
                left,
                right,
            } => {
                self.write_u8(3);
                self.write_digital_binding(up);
                self.write_digital_binding(down);
                self.write_digital_binding(left);
                self.write_digital_binding(right);
            }
            BindingSource::GamepadStick2D {
                x_axis,
                y_axis,
                invert_x,
                invert_y,
            } => {
                self.write_u8(4);
                self.write_gamepad_axis(x_axis);
                self.write_gamepad_axis(y_axis);
                self.write_bool(invert_x);
                self.write_bool(invert_y);
            }
        }
    }
}

pub(crate) struct BinReader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> BinReader<'a> {
    pub(crate) const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    pub(crate) const fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.pos)
    }

    pub(crate) fn read_exact(&mut self, len: usize) -> Result<&'a [u8], String> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| String::from("binary snapshot offset overflow"))?;
        let slice = self
            .bytes
            .get(self.pos..end)
            .ok_or_else(|| format!("unexpected EOF reading {len} bytes at offset {}", self.pos))?;
        self.pos = end;
        Ok(slice)
    }

    pub(crate) fn read_u8(&mut self) -> Result<u8, String> {
        Ok(self.read_exact(1)?[0])
    }

    pub(crate) fn read_bool(&mut self) -> Result<bool, String> {
        match self.read_u8()? {
            0 => Ok(false),
            1 => Ok(true),
            other => Err(format!("invalid boolean byte {other}")),
        }
    }

    pub(crate) fn read_u16(&mut self) -> Result<u16, String> {
        let raw = self.read_exact(2)?;
        Ok(u16::from_le_bytes([raw[0], raw[1]]))
    }

    pub(crate) fn read_u32(&mut self) -> Result<u32, String> {
        let raw = self.read_exact(4)?;
        Ok(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]))
    }

    pub(crate) fn read_i32(&mut self) -> Result<i32, String> {
        let raw = self.read_exact(4)?;
        Ok(i32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]))
    }

    pub(crate) fn read_u64(&mut self) -> Result<u64, String> {
        let raw = self.read_exact(8)?;
        Ok(u64::from_le_bytes([
            raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
        ]))
    }

    pub(crate) fn read_len(&mut self) -> Result<usize, String> {
        let len = self.read_u32()? as usize;
        if len > MAX_SNAPSHOT_COLLECTION_LEN {
            return Err(format!(
                "collection length {len} exceeds limit {MAX_SNAPSHOT_COLLECTION_LEN}"
            ));
        }
        Ok(len)
    }

    pub(crate) fn read_f32(&mut self) -> Result<f32, String> {
        Ok(canonical_f32(f32::from_bits(self.read_u32()?)))
    }

    pub(crate) fn read_vec2(&mut self) -> Result<Vec2, String> {
        let x = self.read_f32()?;
        let y = self.read_f32()?;
        Ok(Vec2::new(x, y))
    }

    pub(crate) fn read_string(&mut self) -> Result<String, String> {
        let len = self.read_u32()? as usize;
        if len > MAX_SNAPSHOT_STRING_BYTES {
            return Err(format!(
                "string length {len} exceeds limit {MAX_SNAPSHOT_STRING_BYTES}"
            ));
        }
        let raw = self.read_exact(len)?;
        std::str::from_utf8(raw)
            .map(ToOwned::to_owned)
            .map_err(|err| format!("invalid UTF-8 string in input snapshot: {err}"))
    }

    pub(crate) fn read_blob(&mut self) -> Result<&'a [u8], String> {
        let len = self.read_u32()? as usize;
        if len > 4 * 1024 * 1024 {
            return Err(format!("embedded blob length {len} exceeds 4 MiB limit"));
        }
        self.read_exact(len)
    }

    pub(crate) fn read_opt_u16(&mut self) -> Result<Option<u16>, String> {
        match self.read_u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.read_u16()?)),
            other => Err(format!("invalid Option<u16> tag {other}")),
        }
    }

    pub(crate) fn read_opt_u32(&mut self) -> Result<Option<u32>, String> {
        match self.read_u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.read_u32()?)),
            other => Err(format!("invalid Option<u32> tag {other}")),
        }
    }

    pub(crate) fn read_opt_u64(&mut self) -> Result<Option<u64>, String> {
        match self.read_u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.read_u64()?)),
            other => Err(format!("invalid Option<u64> tag {other}")),
        }
    }

    pub(crate) fn read_key_code(&mut self) -> Result<KeyCode, String> {
        let raw = self.read_u8()?;
        key_code_from_u8(raw).ok_or_else(|| format!("invalid KeyCode tag {raw}"))
    }

    pub(crate) fn read_mouse_button(&mut self) -> Result<MouseButton, String> {
        let raw = self.read_u8()?;
        mouse_button_from_u8(raw).ok_or_else(|| format!("invalid MouseButton tag {raw}"))
    }

    pub(crate) fn read_gamepad_button(&mut self) -> Result<GamepadButton, String> {
        let raw = self.read_u8()?;
        gamepad_button_from_u8(raw).ok_or_else(|| format!("invalid GamepadButton tag {raw}"))
    }

    pub(crate) fn read_gamepad_axis(&mut self) -> Result<GamepadAxis, String> {
        let raw = self.read_u8()?;
        gamepad_axis_from_u8(raw).ok_or_else(|| format!("invalid GamepadAxis tag {raw}"))
    }

    pub(crate) fn read_digital_binding(&mut self) -> Result<DigitalBinding, String> {
        match self.read_u8()? {
            0 => Ok(DigitalBinding::Key(self.read_key_code()?)),
            1 => Ok(DigitalBinding::Mouse(self.read_mouse_button()?)),
            2 => Ok(DigitalBinding::GamepadButton(self.read_gamepad_button()?)),
            other => Err(format!("invalid DigitalBinding tag {other}")),
        }
    }

    pub(crate) fn read_action_kind(&mut self) -> Result<ActionKind, String> {
        match self.read_u8()? {
            0 => Ok(ActionKind::Digital),
            1 => Ok(ActionKind::Axis1D),
            2 => Ok(ActionKind::Axis2D),
            other => Err(format!("invalid ActionKind tag {other}")),
        }
    }

    pub(crate) fn read_binding_source(&mut self) -> Result<BindingSource, String> {
        match self.read_u8()? {
            0 => Ok(BindingSource::Digital(self.read_digital_binding()?)),
            1 => Ok(BindingSource::GamepadAxis {
                axis: self.read_gamepad_axis()?,
                invert: self.read_bool()?,
            }),
            2 => Ok(BindingSource::CompositeAxis1D {
                negative: self.read_digital_binding()?,
                positive: self.read_digital_binding()?,
            }),
            3 => Ok(BindingSource::CompositeAxis2D {
                up: self.read_digital_binding()?,
                down: self.read_digital_binding()?,
                left: self.read_digital_binding()?,
                right: self.read_digital_binding()?,
            }),
            4 => Ok(BindingSource::GamepadStick2D {
                x_axis: self.read_gamepad_axis()?,
                y_axis: self.read_gamepad_axis()?,
                invert_x: self.read_bool()?,
                invert_y: self.read_bool()?,
            }),
            other => Err(format!("invalid BindingSource tag {other}")),
        }
    }
}

fn encode_action_snapshot(snapshot: &ActionSnapshot, w: &mut BinWriter) {
    w.write_u64(snapshot.tick);
    w.write_u8(snapshot.active_source.to_u8());
    w.write_usize(snapshot.actions.len());
    for (&action_id, value) in &snapshot.actions {
        w.write_u32(action_id.0);
        match *value {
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

fn decode_action_snapshot(r: &mut BinReader<'_>) -> Result<ActionSnapshot, String> {
    let tick = r.read_u64()?;
    let src_raw = r.read_u8()?;
    let active_source = InputSourceKind::from_u8(src_raw)
        .ok_or_else(|| format!("invalid InputSourceKind tag {src_raw}"))?;
    let count = r.read_len()?;
    let mut actions = BTreeMap::new();
    for _ in 0..count {
        let action_id = ActionId(r.read_u32()?);
        let value = match r.read_u8()? {
            0 => ActionValue::Digital(DigitalState {
                pressed: r.read_bool()?,
                just_pressed: r.read_bool()?,
                just_released: r.read_bool()?,
            }),
            1 => ActionValue::Axis1D(r.read_f32()?),
            2 => ActionValue::Axis2D(r.read_vec2()?),
            other => return Err(format!("invalid ActionValue tag {other}")),
        };
        actions.insert(action_id, value);
    }
    Ok(ActionSnapshot {
        tick,
        active_source,
        actions,
    })
}

pub(crate) fn encode_input_runtime(runtime: &InputRuntime) -> Vec<u8> {
    let mut w = BinWriter::new();
    w.write_bytes(&INPUT_SNAPSHOT_MAGIC);
    w.write_u16(INPUT_SNAPSHOT_VERSION);

    runtime.action_map.encode_snapshot(&mut w);
    runtime.context_stack.encode_snapshot(&mut w);
    runtime.queue.encode_snapshot(&mut w);
    runtime.buffer.encode_snapshot(&mut w);
    runtime.chord_combo.encode_snapshot(&mut w);
    runtime.accessibility.encode_snapshot(&mut w);
    runtime.device_tracker.encode_snapshot(&mut w);
    runtime.haptics.encode_snapshot(&mut w);
    encode_action_snapshot(&runtime.current_snapshot, &mut w);

    w.into_bytes()
}

pub(crate) fn decode_input_runtime(
    runtime: &mut InputRuntime,
    bytes: &[u8],
) -> Result<(), TimeMachineError> {
    decode_input_runtime_inner(runtime, bytes).map_err(|detail| {
        TimeMachineError::ParticipantDecodeFailed {
            participant_name: String::from("input"),
            detail,
        }
    })
}

fn decode_input_runtime_inner(runtime: &mut InputRuntime, bytes: &[u8]) -> Result<(), String> {
    let mut r = BinReader::new(bytes);
    let magic = r.read_exact(4)?;
    if magic != INPUT_SNAPSHOT_MAGIC {
        return Err(format!(
            "invalid InputRuntime snapshot magic {magic:?} (expected {INPUT_SNAPSHOT_MAGIC:?})"
        ));
    }
    let version = r.read_u16()?;
    if version != INPUT_SNAPSHOT_VERSION {
        return Err(format!(
            "unsupported InputRuntime snapshot version {version} (expected {INPUT_SNAPSHOT_VERSION})"
        ));
    }

    let action_map = ActionMap::decode_snapshot(&mut r)?;
    let context_stack = InputContextStack::decode_snapshot(&mut r)?;
    let queue = PendingInputQueue::decode_snapshot(&mut r)?;
    let buffer = ActionBuffer::decode_snapshot(&mut r)?;
    let chord_combo = ChordComboRecognizer::decode_snapshot(&mut r)?;
    let accessibility = InputAccessibilityLayer::decode_snapshot(&mut r)?;
    let device_tracker = InputDeviceTracker::decode_snapshot(&mut r)?;
    let haptics = HapticController::decode_snapshot(&mut r)?;
    let current_snapshot = decode_action_snapshot(&mut r)?;

    if r.remaining() != 0 {
        return Err(format!(
            "InputRuntime snapshot has {} unexpected trailing bytes",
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

impl TimeMachineParticipant for InputRuntime {
    fn hash_layer(&self) -> HashLayer {
        HashLayer::Input
    }

    fn encode_snapshot_blob(&self) -> Vec<u8> {
        encode_input_runtime(self)
    }

    fn decode_snapshot_blob(&mut self, bytes: &[u8]) -> Result<(), TimeMachineError> {
        decode_input_runtime(self, bytes)
    }
}

#[cfg(test)]
mod tests {
    use unbound_engine_core::{
        HashLayer, PieParticipant, TimeMachineError, TimeMachineParticipant, Vec2,
        capture_keyframe_from_participants, restore_keyframe_to_participants,
    };

    use crate::{
        ActionBinding, ActionId, ChordDefinition, ComboId, ComboRule, DeadzonePreset,
        DigitalBinding, GamepadAxis, GamepadButton, GamepadFamily, GamepadId, GamepadInfo,
        HapticCommand, HapticTarget, HoldToToggleRule, InputContext, InputContextId,
        InputContextStack, InputRuntime, KeyCode, MouseButton, RawInputEvent, ResponseCurve,
        RumbleEnvelope, StickResponseConfig, ToggleFocusPolicy,
    };

    fn build_populated_runtime() -> InputRuntime {
        let jump = ActionId::from_name("jump");
        let dash = ActionId::from_name("dash");
        let fire = ActionId::from_name("fire");

        let ctx_id = InputContextId(1);
        let mut ctx = InputContext::new(ctx_id, "gameplay", 10, false);
        ctx.add_binding(ActionBinding::key(jump, KeyCode::Space));
        ctx.add_binding(ActionBinding::key(dash, KeyCode::ShiftLeft));
        ctx.add_binding(ActionBinding::mouse(fire, MouseButton::Left));

        let mut map = crate::ActionMap::new();
        map.insert_context(ctx);
        let mut stack = InputContextStack::new();
        stack.push(ctx_id);
        stack.swallow_until_released(DigitalBinding::Key(KeyCode::Escape));

        let mut runtime = InputRuntime::new(map, stack);
        runtime.chord_combo.register_chord(ChordDefinition {
            id: ComboId(1),
            actions: vec![jump, dash],
            window_ticks: 4,
            priority: 10,
            consume_inputs: true,
        });
        runtime.chord_combo.register_combo(ComboRule {
            id: ComboId(2),
            steps: vec![jump, fire],
            max_gap_ticks: 8,
            max_total_ticks: Some(12),
            priority: 5,
            consume_inputs: false,
        });
        runtime.accessibility.set_hold_to_toggle(
            dash,
            HoldToToggleRule {
                enabled: true,
                focus_policy: ToggleFocusPolicy::PreserveOnFocusLoss,
            },
        );
        runtime.accessibility.set_axis_2d_curve(
            jump,
            StickResponseConfig {
                deadzone: DeadzonePreset::Custom {
                    shape: crate::DeadzoneShape::Axial,
                    inner: 0.15,
                    outer: 0.92,
                },
                curve: ResponseCurve::SCurve,
                sensitivity: 1.25,
                invert_x: false,
                invert_y: true,
            },
        );
        runtime.device_tracker.register_gamepad_info(GamepadInfo {
            id: GamepadId(0),
            name: String::from("TestPad"),
            vendor_id: Some(0x045E),
            product_id: Some(0x02EA),
            family: GamepadFamily::Xbox,
            connected: true,
        });
        runtime.haptics.set_recording_enabled(true);
        runtime.submit_haptic(
            1,
            HapticCommand {
                target: HapticTarget::Gamepad(GamepadId(0)),
                strong_magnitude: 0.75,
                weak_magnitude: 0.25,
                duration_ticks: 6,
                envelope: RumbleEnvelope::Pulse {
                    on_ticks: 2,
                    off_ticks: 1,
                },
                priority: 3,
                tag: Some(99),
            },
        );

        runtime.push_raw(RawInputEvent::GamepadConnected { id: GamepadId(0) });
        runtime.push_raw(RawInputEvent::Key {
            code: KeyCode::Space,
            pressed: true,
        });
        runtime.push_raw(RawInputEvent::GamepadAxis {
            id: GamepadId(0),
            axis: GamepadAxis::LeftStickX,
            value: 0.5,
        });
        let _ = runtime.step_fixed_tick_with_dispatch(1, true);

        runtime.push_raw(RawInputEvent::Key {
            code: KeyCode::ShiftLeft,
            pressed: true,
        });
        runtime.push_raw(RawInputEvent::MouseDelta {
            delta: Vec2::new(4.0, -2.0),
        });
        let _ = runtime.step_fixed_tick_with_dispatch(2, true);

        // Leave a pending event in queue to prove pending queue state roundtrips too.
        runtime.push_raw(RawInputEvent::GamepadButton {
            id: GamepadId(0),
            button: GamepadButton::South,
            pressed: true,
        });
        runtime
    }

    #[test]
    fn input_runtime_time_machine_snapshot_roundtrips_and_replays_identically() {
        let mut runtime = build_populated_runtime();
        assert_eq!(runtime.hash_layer(), HashLayer::Input);

        let expected_layer_hash = runtime.state_hash();
        let expected_runtime_hash = runtime.runtime_hash();
        let keyframe = {
            let mut participants: [&mut dyn TimeMachineParticipant; 1] = [&mut runtime];
            capture_keyframe_from_participants(2, &mut participants)
                .expect("capture input keyframe")
        };

        // Advance forward to compute expected future state at tick 4.
        let mut reference = runtime.clone();
        reference.push_raw(RawInputEvent::MouseButton {
            button: MouseButton::Left,
            pressed: true,
        });
        let _ = reference.step_fixed_tick_with_dispatch(3, true);
        let _ = reference.step_fixed_tick_with_dispatch(4, false);
        let expected_tick4_hash = reference.state_hash();

        // Heavily mutate live runtime on a divergent branch.
        runtime.push_raw(RawInputEvent::Key {
            code: KeyCode::Space,
            pressed: false,
        });
        runtime.push_raw(RawInputEvent::GamepadDisconnected { id: GamepadId(0) });
        let _ = runtime.step_fixed_tick_with_dispatch(3, true);
        assert_ne!(runtime.state_hash(), expected_layer_hash);

        // Rewind to tick 2 via TimeMachine restore_keyframe_to_participants.
        {
            let mut participants: [&mut dyn TimeMachineParticipant; 1] = [&mut runtime];
            let restored_world = restore_keyframe_to_participants(&keyframe, &mut participants)
                .expect("restore input keyframe");
            assert_eq!(restored_world, keyframe.world_hash);
        }
        assert_eq!(runtime.state_hash(), expected_layer_hash);
        assert_eq!(runtime.runtime_hash(), expected_runtime_hash);

        // Re-step ticks 3..=4 with identical inputs and verify bit-for-bit match.
        runtime.push_raw(RawInputEvent::MouseButton {
            button: MouseButton::Left,
            pressed: true,
        });
        let _ = runtime.step_fixed_tick_with_dispatch(3, true);
        let _ = runtime.step_fixed_tick_with_dispatch(4, false);
        assert_eq!(runtime.state_hash(), expected_tick4_hash);
    }

    #[test]
    fn input_runtime_time_machine_rejects_corrupt_truncated_or_bad_version_blobs() {
        let mut runtime = build_populated_runtime();
        let valid = runtime.encode_snapshot_blob();

        let mut bad_magic = valid.clone();
        bad_magic[0] ^= 0xFF;
        assert!(matches!(
            runtime.decode_snapshot_blob(&bad_magic),
            Err(TimeMachineError::ParticipantDecodeFailed { .. })
        ));

        let mut bad_ver = valid.clone();
        bad_ver[4] = 99;
        assert!(matches!(
            runtime.decode_snapshot_blob(&bad_ver),
            Err(TimeMachineError::ParticipantDecodeFailed { .. })
        ));

        let truncated = &valid[..valid.len() / 2];
        assert!(matches!(
            runtime.decode_snapshot_blob(truncated),
            Err(TimeMachineError::ParticipantDecodeFailed { .. })
        ));

        let mut trailing = valid.clone();
        trailing.push(0xAA);
        assert!(matches!(
            runtime.decode_snapshot_blob(&trailing),
            Err(TimeMachineError::ParticipantDecodeFailed { .. })
        ));
    }
}
