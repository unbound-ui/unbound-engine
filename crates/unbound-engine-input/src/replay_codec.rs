//! 紧凑确定性输入流增量编解码器（`InputReplayCodec`）。
//!
//! 针对按 Tick 升序排列的 `TickInputEvent` 序列提供零第三方依赖的紧凑二进制编码与解码：
//! - 4 字节魔数头（`UBIS`）+ 2 字节版本号 + 2 字节保留标志位；
//! - LEB128 变长整数编码基准 Tick、事件数量与相邻 Tick 增量（Delta）；
//! - 尾部 8 字节确定性校验和（`DeterministicHasher`）；
//! - 对截断、损坏、版本不匹配、越界计数与畸形变长整数提供 100% 零 panic 结构化报错。

use unbound_engine_core::{DeterministicHasher, Vec2};

use crate::error::InputError;
use crate::queue::RawInputEvent;
use crate::types::{GamepadAxis, GamepadButton, GamepadId, KeyCode, MouseButton, canonical_f32};

/// 输入事件增量流的 4 字节魔数头。
pub const INPUT_STREAM_MAGIC: &[u8; 4] = b"UBIS";

/// 当前输入事件增量流二进制格式版本。
pub const INPUT_STREAM_VERSION: u16 = 1;

/// 单条输入流允许解码的最大事件数量上限（防止畸形流触发 OOM 分配）。
pub const MAX_INPUT_STREAM_EVENTS: usize = 1_000_000;

/// 最小合法流长度：4 字节魔数 + 2 字节版本 + 2 字节标志 + 8 字节尾部校验和。
const MIN_STREAM_LEN: usize = 4 + 2 + 2 + 8;

/// 带有固定仿真 Tick 时间戳的原始输入事件。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TickInputEvent {
    /// 事件发生的固定仿真 Tick 编号。
    pub tick: u64,
    /// 原始输入事件内容。
    pub event: RawInputEvent,
}

impl TickInputEvent {
    /// 构造带 Tick 时间戳的输入事件。
    #[must_use]
    pub const fn new(tick: u64, event: RawInputEvent) -> Self {
        Self { tick, event }
    }

    /// 返回浮点字段规范化（`-0.0 -> +0.0`、非有限值 `-> 0.0`）后的事件副本。
    #[must_use]
    pub fn canonical(self) -> Self {
        let event = match self.event {
            RawInputEvent::MouseDelta { delta } => RawInputEvent::MouseDelta {
                delta: Vec2::new(canonical_f32(delta.x), canonical_f32(delta.y)),
            },
            RawInputEvent::GamepadAxis { id, axis, value } => RawInputEvent::GamepadAxis {
                id,
                axis,
                value: canonical_f32(value),
            },
            other => other,
        };
        Self {
            tick: self.tick,
            event,
        }
    }

    /// 执行逐比特规范相等比较（区分 `-0.0` 与非有限值清洗后的一致性）。
    #[must_use]
    pub fn bit_eq(&self, other: &Self) -> bool {
        if self.tick != other.tick {
            return false;
        }
        match (self.canonical().event, other.canonical().event) {
            (
                RawInputEvent::Key {
                    code: c1,
                    pressed: p1,
                },
                RawInputEvent::Key {
                    code: c2,
                    pressed: p2,
                },
            ) => c1 == c2 && p1 == p2,
            (
                RawInputEvent::MouseButton {
                    button: b1,
                    pressed: p1,
                },
                RawInputEvent::MouseButton {
                    button: b2,
                    pressed: p2,
                },
            ) => b1 == b2 && p1 == p2,
            (
                RawInputEvent::MouseDelta { delta: d1 },
                RawInputEvent::MouseDelta { delta: d2 },
            ) => d1.x.to_bits() == d2.x.to_bits() && d1.y.to_bits() == d2.y.to_bits(),
            (
                RawInputEvent::GamepadConnected { id: a },
                RawInputEvent::GamepadConnected { id: b },
            )
            | (
                RawInputEvent::GamepadDisconnected { id: a },
                RawInputEvent::GamepadDisconnected { id: b },
            ) => a == b,
            (
                RawInputEvent::GamepadButton {
                    id: i1,
                    button: b1,
                    pressed: p1,
                },
                RawInputEvent::GamepadButton {
                    id: i2,
                    button: b2,
                    pressed: p2,
                },
            ) => i1 == i2 && b1 == b2 && p1 == p2,
            (
                RawInputEvent::GamepadAxis {
                    id: i1,
                    axis: a1,
                    value: v1,
                },
                RawInputEvent::GamepadAxis {
                    id: i2,
                    axis: a2,
                    value: v2,
                },
            ) => i1 == i2 && a1 == a2 && v1.to_bits() == v2.to_bits(),
            (
                RawInputEvent::WindowFocusChanged { focused: f1 },
                RawInputEvent::WindowFocusChanged { focused: f2 },
            ) => f1 == f2,
            _ => false,
        }
    }
}

/// 输入事件增量流头部元数据。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InputStreamHeader {
    /// 流格式版本号（当前为 `INPUT_STREAM_VERSION`）。
    pub version: u16,
    /// 保留标志位（当前必须为 `0`）。
    pub flags: u16,
    /// 首条事件的基准 Tick（空流时为 `0`）。
    pub base_tick: u64,
    /// 流中包含的事件总数。
    pub event_count: u32,
}

/// 紧凑确定性输入流增量编解码器。
#[derive(Debug, Clone, Copy, Default)]
pub struct InputReplayCodec;

impl InputReplayCodec {
    /// 将按 Tick 非递减排序的输入事件序列编码为紧凑二进制字节流。
    ///
    /// - 若输入序列存在 `event.tick < previous_tick`，返回 `InputError::NonMonotonicTick`；
    /// - 若事件数量超过 `MAX_INPUT_STREAM_EVENTS`，返回 `InputError::InvalidReplayHeader`；
    /// - 浮点值自动执行规范化（`-0.0 -> +0.0`，`NaN/±Inf -> 0.0`），确保跨平台逐字节一致。
    pub fn encode(events: &[TickInputEvent]) -> Result<Vec<u8>, InputError> {
        if events.len() > MAX_INPUT_STREAM_EVENTS {
            return Err(InputError::InvalidReplayHeader(
                "input stream event count exceeds maximum limit",
            ));
        }
        let event_count = u32::try_from(events.len()).map_err(|_| {
            InputError::InvalidReplayHeader("input stream event count exceeds u32 range")
        })?;

        let base_tick = events.first().map_or(0, |ev| ev.tick);
        let mut buf = Vec::with_capacity(MIN_STREAM_LEN + events.len().saturating_mul(4));
        buf.extend_from_slice(INPUT_STREAM_MAGIC);
        buf.extend_from_slice(&INPUT_STREAM_VERSION.to_le_bytes());
        buf.extend_from_slice(&0_u16.to_le_bytes());
        write_varint_u64(&mut buf, base_tick);
        write_varint_u64(&mut buf, u64::from(event_count));

        let mut prev_tick = base_tick;
        for &raw_ev in events {
            if raw_ev.tick < prev_tick {
                return Err(InputError::NonMonotonicTick {
                    previous: prev_tick,
                    current: raw_ev.tick,
                });
            }
            let delta = raw_ev.tick - prev_tick;
            prev_tick = raw_ev.tick;
            write_varint_u64(&mut buf, delta);
            encode_raw_event(&mut buf, raw_ev.canonical().event);
        }

        let checksum = compute_stream_checksum(&buf);
        buf.extend_from_slice(&checksum.to_le_bytes());
        Ok(buf)
    }

    /// 校验魔数、版本头与尾部校验和，解码出头部元数据与完整事件序列。
    pub fn decode_with_header(
        bytes: &[u8],
    ) -> Result<(InputStreamHeader, Vec<TickInputEvent>), InputError> {
        if bytes.len() >= 4 && &bytes[..4] != INPUT_STREAM_MAGIC {
            return Err(InputError::InvalidReplayHeader(
                "input stream magic mismatch",
            ));
        }
        if bytes.len() < MIN_STREAM_LEN {
            return Err(InputError::UnexpectedEof);
        }

        let version = u16::from_le_bytes([bytes[4], bytes[5]]);
        if version != INPUT_STREAM_VERSION {
            return Err(InputError::UnsupportedReplayVersion {
                found: version,
                expected: INPUT_STREAM_VERSION,
            });
        }

        let payload_len = bytes.len() - 8;
        let payload = &bytes[..payload_len];
        let expected_checksum = u64::from_le_bytes([
            bytes[payload_len],
            bytes[payload_len + 1],
            bytes[payload_len + 2],
            bytes[payload_len + 3],
            bytes[payload_len + 4],
            bytes[payload_len + 5],
            bytes[payload_len + 6],
            bytes[payload_len + 7],
        ]);
        let actual_checksum = compute_stream_checksum(payload);
        if actual_checksum != expected_checksum {
            return Err(InputError::ChecksumMismatch {
                expected: expected_checksum,
                actual: actual_checksum,
            });
        }

        let mut cursor = StreamCursor::new(payload);
        // 跳过已校验的 4 字节魔数与 2 字节版本
        let _ = cursor.read_exact(6)?;
        let flags = cursor.read_u16()?;
        if flags != 0 {
            return Err(InputError::InvalidReplayHeader(
                "unsupported input stream flags",
            ));
        }

        let base_tick = cursor.read_varint_u64()?;
        let event_count_u64 = cursor.read_varint_u64()?;
        let event_count_usize = usize::try_from(event_count_u64).map_err(|_| {
            InputError::InvalidReplayHeader("input stream event count exceeds platform usize")
        })?;
        if event_count_usize > MAX_INPUT_STREAM_EVENTS {
            return Err(InputError::InvalidReplayHeader(
                "input stream event count exceeds maximum limit",
            ));
        }
        let event_count = u32::try_from(event_count_usize).map_err(|_| {
            InputError::InvalidReplayHeader("input stream event count exceeds u32 range")
        })?;

        // 限制预分配上限，避免恶意小载荷携带极大 event_count 导致过度分配
        let mut events = Vec::with_capacity(event_count_usize.min(4096));
        let mut current_tick = base_tick;
        for _ in 0..event_count_usize {
            let tick_delta = cursor.read_varint_u64()?;
            current_tick = current_tick
                .checked_add(tick_delta)
                .ok_or(InputError::InvalidReplayHeader(
                    "tick delta overflow in input stream",
                ))?;
            let event = decode_raw_event(&mut cursor)?;
            events.push(TickInputEvent {
                tick: current_tick,
                event,
            });
        }

        if cursor.offset != payload.len() {
            return Err(InputError::InvalidReplayHeader(
                "trailing bytes in input stream",
            ));
        }

        let header = InputStreamHeader {
            version,
            flags,
            base_tick,
            event_count,
        };
        Ok((header, events))
    }

    /// 校验并解码完整的输入事件序列。
    pub fn decode(bytes: &[u8]) -> Result<Vec<TickInputEvent>, InputError> {
        let (_, events) = Self::decode_with_header(bytes)?;
        Ok(events)
    }

    /// 仅校验头部魔数、版本、标志位与基础元信息（不解码事件体，但仍校验尾部校验和）。
    pub fn peek_header(bytes: &[u8]) -> Result<InputStreamHeader, InputError> {
        let (header, _) = Self::decode_with_header(bytes)?;
        Ok(header)
    }
}

fn compute_stream_checksum(payload: &[u8]) -> u64 {
    let mut hasher = DeterministicHasher::new();
    hasher.write_bytes(payload);
    hasher.finish()
}

fn write_varint_u64(out: &mut Vec<u8>, mut value: u64) {
    loop {
        let mut byte = (value & 0x7F) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            break;
        }
    }
}

fn encode_raw_event(out: &mut Vec<u8>, event: RawInputEvent) {
    match event {
        RawInputEvent::Key { code, pressed } => {
            out.push(u8::from(pressed) << 7);
            out.push(key_code_to_u8(code));
        }
        RawInputEvent::MouseButton { button, pressed } => {
            out.push(1 | (u8::from(pressed) << 7));
            out.push(mouse_button_to_u8(button));
        }
        RawInputEvent::MouseDelta { delta } => {
            out.push(2);
            out.extend_from_slice(&canonical_f32(delta.x).to_bits().to_le_bytes());
            out.extend_from_slice(&canonical_f32(delta.y).to_bits().to_le_bytes());
        }
        RawInputEvent::GamepadConnected { id } => {
            out.push(3);
            write_varint_u64(out, u64::from(id.0));
        }
        RawInputEvent::GamepadDisconnected { id } => {
            out.push(4);
            write_varint_u64(out, u64::from(id.0));
        }
        RawInputEvent::GamepadButton {
            id,
            button,
            pressed,
        } => {
            out.push(5 | (u8::from(pressed) << 7));
            write_varint_u64(out, u64::from(id.0));
            out.push(gamepad_button_to_u8(button));
        }
        RawInputEvent::GamepadAxis { id, axis, value } => {
            out.push(6);
            write_varint_u64(out, u64::from(id.0));
            out.push(gamepad_axis_to_u8(axis));
            out.extend_from_slice(&canonical_f32(value).to_bits().to_le_bytes());
        }
        RawInputEvent::WindowFocusChanged { focused } => {
            out.push(7 | (u8::from(focused) << 7));
        }
    }
}

fn decode_raw_event(cursor: &mut StreamCursor<'_>) -> Result<RawInputEvent, InputError> {
    let tag_byte = cursor.read_u8()?;
    // 保留位 [6..4] 必须为 0
    if (tag_byte & 0x70) != 0 {
        return Err(InputError::InvalidReplayHeader(
            "non-zero reserved bits in input event tag",
        ));
    }
    let tag = tag_byte & 0x0F;
    let flag = (tag_byte & 0x80) != 0;

    match tag {
        0 => {
            let code = key_code_from_u8(cursor.read_u8()?)
                .ok_or(InputError::InvalidReplayHeader("invalid key code in stream"))?;
            Ok(RawInputEvent::Key {
                code,
                pressed: flag,
            })
        }
        1 => {
            let button = mouse_button_from_u8(cursor.read_u8()?).ok_or(
                InputError::InvalidReplayHeader("invalid mouse button in stream"),
            )?;
            Ok(RawInputEvent::MouseButton {
                button,
                pressed: flag,
            })
        }
        2 => {
            if flag {
                return Err(InputError::InvalidReplayHeader(
                    "unexpected flag bit on mouse delta event",
                ));
            }
            let x = cursor.read_f32()?;
            let y = cursor.read_f32()?;
            Ok(RawInputEvent::MouseDelta {
                delta: Vec2::new(x, y),
            })
        }
        3 => {
            if flag {
                return Err(InputError::InvalidReplayHeader(
                    "unexpected flag bit on gamepad connected event",
                ));
            }
            let id = cursor.read_varint_u32()?;
            Ok(RawInputEvent::GamepadConnected { id: GamepadId(id) })
        }
        4 => {
            if flag {
                return Err(InputError::InvalidReplayHeader(
                    "unexpected flag bit on gamepad disconnected event",
                ));
            }
            let id = cursor.read_varint_u32()?;
            Ok(RawInputEvent::GamepadDisconnected { id: GamepadId(id) })
        }
        5 => {
            let id = cursor.read_varint_u32()?;
            let button = gamepad_button_from_u8(cursor.read_u8()?).ok_or(
                InputError::InvalidReplayHeader("invalid gamepad button in stream"),
            )?;
            Ok(RawInputEvent::GamepadButton {
                id: GamepadId(id),
                button,
                pressed: flag,
            })
        }
        6 => {
            if flag {
                return Err(InputError::InvalidReplayHeader(
                    "unexpected flag bit on gamepad axis event",
                ));
            }
            let id = cursor.read_varint_u32()?;
            let axis = gamepad_axis_from_u8(cursor.read_u8()?).ok_or(
                InputError::InvalidReplayHeader("invalid gamepad axis in stream"),
            )?;
            let value = cursor.read_f32()?;
            Ok(RawInputEvent::GamepadAxis {
                id: GamepadId(id),
                axis,
                value,
            })
        }
        7 => Ok(RawInputEvent::WindowFocusChanged { focused: flag }),
        _ => Err(InputError::InvalidReplayHeader(
            "unknown event tag in input stream",
        )),
    }
}

struct StreamCursor<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> StreamCursor<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }

    fn read_exact(&mut self, len: usize) -> Result<&'a [u8], InputError> {
        let end = self
            .offset
            .checked_add(len)
            .ok_or(InputError::UnexpectedEof)?;
        if end > self.bytes.len() {
            return Err(InputError::UnexpectedEof);
        }
        let slice = &self.bytes[self.offset..end];
        self.offset = end;
        Ok(slice)
    }

    fn read_u8(&mut self) -> Result<u8, InputError> {
        Ok(self.read_exact(1)?[0])
    }

    fn read_u16(&mut self) -> Result<u16, InputError> {
        let b = self.read_exact(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    fn read_f32(&mut self) -> Result<f32, InputError> {
        let b = self.read_exact(4)?;
        let bits = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
        Ok(canonical_f32(f32::from_bits(bits)))
    }

    fn read_varint_u64(&mut self) -> Result<u64, InputError> {
        let mut result: u64 = 0;
        let mut shift: u32 = 0;
        for step in 0..10 {
            let byte = self.read_u8()?;
            // 第 10 个字节仅允许最低 1 比特有效（否则溢出 u64）
            if step == 9 && byte > 1 {
                return Err(InputError::InvalidReplayHeader(
                    "varint u64 overflow in input stream",
                ));
            }
            let payload = u64::from(byte & 0x7F);
            result |= payload << shift;
            if (byte & 0x80) == 0 {
                // 拒绝非规范冗余零字节编码（例如 0x80 0x00）
                if step > 0 && byte == 0 {
                    return Err(InputError::InvalidReplayHeader(
                        "non-canonical varint in input stream",
                    ));
                }
                return Ok(result);
            }
            shift += 7;
        }
        Err(InputError::InvalidReplayHeader(
            "unterminated varint in input stream",
        ))
    }

    fn read_varint_u32(&mut self) -> Result<u32, InputError> {
        let val = self.read_varint_u64()?;
        u32::try_from(val).map_err(|_| {
            InputError::InvalidReplayHeader("varint u32 overflow in input stream")
        })
    }
}

const fn key_code_to_u8(code: KeyCode) -> u8 {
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

const fn key_code_from_u8(raw: u8) -> Option<KeyCode> {
    match raw {
        0 => Some(KeyCode::KeyA),
        1 => Some(KeyCode::KeyB),
        2 => Some(KeyCode::KeyC),
        3 => Some(KeyCode::KeyD),
        4 => Some(KeyCode::KeyE),
        5 => Some(KeyCode::KeyF),
        6 => Some(KeyCode::KeyG),
        7 => Some(KeyCode::KeyH),
        8 => Some(KeyCode::KeyI),
        9 => Some(KeyCode::KeyJ),
        10 => Some(KeyCode::KeyK),
        11 => Some(KeyCode::KeyL),
        12 => Some(KeyCode::KeyM),
        13 => Some(KeyCode::KeyN),
        14 => Some(KeyCode::KeyO),
        15 => Some(KeyCode::KeyP),
        16 => Some(KeyCode::KeyQ),
        17 => Some(KeyCode::KeyR),
        18 => Some(KeyCode::KeyS),
        19 => Some(KeyCode::KeyT),
        20 => Some(KeyCode::KeyU),
        21 => Some(KeyCode::KeyV),
        22 => Some(KeyCode::KeyW),
        23 => Some(KeyCode::KeyX),
        24 => Some(KeyCode::KeyY),
        25 => Some(KeyCode::KeyZ),
        26 => Some(KeyCode::Digit0),
        27 => Some(KeyCode::Digit1),
        28 => Some(KeyCode::Digit2),
        29 => Some(KeyCode::Digit3),
        30 => Some(KeyCode::Digit4),
        31 => Some(KeyCode::Digit5),
        32 => Some(KeyCode::Digit6),
        33 => Some(KeyCode::Digit7),
        34 => Some(KeyCode::Digit8),
        35 => Some(KeyCode::Digit9),
        36 => Some(KeyCode::Space),
        37 => Some(KeyCode::Enter),
        38 => Some(KeyCode::Escape),
        39 => Some(KeyCode::Tab),
        40 => Some(KeyCode::Backspace),
        41 => Some(KeyCode::ShiftLeft),
        42 => Some(KeyCode::ShiftRight),
        43 => Some(KeyCode::ControlLeft),
        44 => Some(KeyCode::ControlRight),
        45 => Some(KeyCode::AltLeft),
        46 => Some(KeyCode::AltRight),
        47 => Some(KeyCode::ArrowUp),
        48 => Some(KeyCode::ArrowDown),
        49 => Some(KeyCode::ArrowLeft),
        50 => Some(KeyCode::ArrowRight),
        51 => Some(KeyCode::F1),
        52 => Some(KeyCode::F2),
        53 => Some(KeyCode::F3),
        54 => Some(KeyCode::F4),
        55 => Some(KeyCode::F5),
        56 => Some(KeyCode::F6),
        57 => Some(KeyCode::F7),
        58 => Some(KeyCode::F8),
        59 => Some(KeyCode::F9),
        60 => Some(KeyCode::F10),
        61 => Some(KeyCode::F11),
        62 => Some(KeyCode::F12),
        _ => None,
    }
}

const fn mouse_button_to_u8(btn: MouseButton) -> u8 {
    match btn {
        MouseButton::Left => 0,
        MouseButton::Right => 1,
        MouseButton::Middle => 2,
        MouseButton::Back => 3,
        MouseButton::Forward => 4,
    }
}

const fn mouse_button_from_u8(raw: u8) -> Option<MouseButton> {
    match raw {
        0 => Some(MouseButton::Left),
        1 => Some(MouseButton::Right),
        2 => Some(MouseButton::Middle),
        3 => Some(MouseButton::Back),
        4 => Some(MouseButton::Forward),
        _ => None,
    }
}

const fn gamepad_button_to_u8(btn: GamepadButton) -> u8 {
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

const fn gamepad_button_from_u8(raw: u8) -> Option<GamepadButton> {
    match raw {
        0 => Some(GamepadButton::South),
        1 => Some(GamepadButton::East),
        2 => Some(GamepadButton::North),
        3 => Some(GamepadButton::West),
        4 => Some(GamepadButton::LeftBumper),
        5 => Some(GamepadButton::RightBumper),
        6 => Some(GamepadButton::LeftTrigger),
        7 => Some(GamepadButton::RightTrigger),
        8 => Some(GamepadButton::Select),
        9 => Some(GamepadButton::Start),
        10 => Some(GamepadButton::Mode),
        11 => Some(GamepadButton::LeftThumb),
        12 => Some(GamepadButton::RightThumb),
        13 => Some(GamepadButton::DPadUp),
        14 => Some(GamepadButton::DPadDown),
        15 => Some(GamepadButton::DPadLeft),
        16 => Some(GamepadButton::DPadRight),
        _ => None,
    }
}

const fn gamepad_axis_to_u8(axis: GamepadAxis) -> u8 {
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

const fn gamepad_axis_from_u8(raw: u8) -> Option<GamepadAxis> {
    match raw {
        0 => Some(GamepadAxis::LeftStickX),
        1 => Some(GamepadAxis::LeftStickY),
        2 => Some(GamepadAxis::RightStickX),
        3 => Some(GamepadAxis::RightStickY),
        4 => Some(GamepadAxis::LeftTrigger),
        5 => Some(GamepadAxis::RightTrigger),
        6 => Some(GamepadAxis::DPadX),
        7 => Some(GamepadAxis::DPadY),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use unbound_engine_core::Vec2;

    use super::{
        INPUT_STREAM_VERSION, InputReplayCodec, InputStreamHeader, TickInputEvent,
    };
    use crate::error::InputError;
    use crate::queue::RawInputEvent;
    use crate::types::{GamepadAxis, GamepadButton, GamepadId, KeyCode, MouseButton};

    #[test]
    fn empty_stream_roundtrips_cleanly() {
        let encoded = InputReplayCodec::encode(&[])
            .unwrap_or_else(|err| panic!("empty encode failed: {err}"));
        let (header, decoded) = InputReplayCodec::decode_with_header(&encoded)
            .unwrap_or_else(|err| panic!("empty decode failed: {err}"));
        assert_eq!(
            header,
            InputStreamHeader {
                version: INPUT_STREAM_VERSION,
                flags: 0,
                base_tick: 0,
                event_count: 0,
            }
        );
        assert!(decoded.is_empty());
    }

    #[test]
    fn non_monotonic_ticks_rejected_on_encode() {
        let events = vec![
            TickInputEvent::new(
                10,
                RawInputEvent::Key {
                    code: KeyCode::Space,
                    pressed: true,
                },
            ),
            TickInputEvent::new(
                9,
                RawInputEvent::Key {
                    code: KeyCode::Space,
                    pressed: false,
                },
            ),
        ];
        assert_eq!(
            InputReplayCodec::encode(&events),
            Err(InputError::NonMonotonicTick {
                previous: 10,
                current: 9,
            })
        );
    }

    #[test]
    fn all_variants_compact_roundtrip_and_version_check() {
        let events = vec![
            TickInputEvent::new(
                100,
                RawInputEvent::Key {
                    code: KeyCode::KeyW,
                    pressed: true,
                },
            ),
            TickInputEvent::new(
                100,
                RawInputEvent::MouseButton {
                    button: MouseButton::Left,
                    pressed: true,
                },
            ),
            TickInputEvent::new(
                101,
                RawInputEvent::MouseDelta {
                    delta: Vec2::new(-0.0, 3.25),
                },
            ),
            TickInputEvent::new(102, RawInputEvent::GamepadConnected { id: GamepadId(2) }),
            TickInputEvent::new(
                103,
                RawInputEvent::GamepadButton {
                    id: GamepadId(2),
                    button: GamepadButton::South,
                    pressed: true,
                },
            ),
            TickInputEvent::new(
                105,
                RawInputEvent::GamepadAxis {
                    id: GamepadId(2),
                    axis: GamepadAxis::LeftStickX,
                    value: -0.75,
                },
            ),
            TickInputEvent::new(
                106,
                RawInputEvent::WindowFocusChanged { focused: false },
            ),
            TickInputEvent::new(107, RawInputEvent::GamepadDisconnected { id: GamepadId(2) }),
        ];

        let encoded = InputReplayCodec::encode(&events)
            .unwrap_or_else(|err| panic!("encode failed: {err}"));
        let decoded = InputReplayCodec::decode(&encoded)
            .unwrap_or_else(|err| panic!("decode failed: {err}"));
        assert_eq!(decoded.len(), events.len());
        for (a, b) in events.iter().zip(decoded.iter()) {
            assert!(a.bit_eq(b));
        }

        // 篡改版本号必须返回结构化 UnsupportedReplayVersion 错误
        let mut bad_ver = encoded;
        bad_ver[4] = 99;
        bad_ver[5] = 0;
        assert_eq!(
            InputReplayCodec::decode(&bad_ver),
            Err(InputError::UnsupportedReplayVersion {
                found: 99,
                expected: INPUT_STREAM_VERSION,
            })
        );
    }
}
