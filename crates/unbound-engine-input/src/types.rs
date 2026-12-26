use std::collections::BTreeMap;

use unbound_engine_core::{Blake3Hasher, DeterministicHasher, Vec2};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ActionId(pub u32);

impl ActionId {
    #[must_use]
    pub fn from_name(name: &str) -> Self {
        let mut hasher = DeterministicHasher::new();
        hasher.write_bytes(name.as_bytes());
        let h = hasher.finish();
        Self(((h >> 32) ^ h) as u32)
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum InputSourceKind {
    #[default]
    KeyboardMouse,
    Gamepad,
}

impl InputSourceKind {
    #[must_use]
    pub(crate) const fn to_u8(self) -> u8 {
        match self {
            Self::KeyboardMouse => 0,
            Self::Gamepad => 1,
        }
    }

    pub(crate) const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::KeyboardMouse),
            1 => Some(Self::Gamepad),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KeyCode {
    KeyA,
    KeyB,
    KeyC,
    KeyD,
    KeyE,
    KeyF,
    KeyG,
    KeyH,
    KeyI,
    KeyJ,
    KeyK,
    KeyL,
    KeyM,
    KeyN,
    KeyO,
    KeyP,
    KeyQ,
    KeyR,
    KeyS,
    KeyT,
    KeyU,
    KeyV,
    KeyW,
    KeyX,
    KeyY,
    KeyZ,
    Digit0,
    Digit1,
    Digit2,
    Digit3,
    Digit4,
    Digit5,
    Digit6,
    Digit7,
    Digit8,
    Digit9,
    Space,
    Enter,
    Escape,
    Tab,
    Backspace,
    ShiftLeft,
    ShiftRight,
    ControlLeft,
    ControlRight,
    AltLeft,
    AltRight,
    ArrowUp,
    ArrowDown,
    ArrowLeft,
    ArrowRight,
    F1,
    F2,
    F3,
    F4,
    F5,
    F6,
    F7,
    F8,
    F9,
    F10,
    F11,
    F12,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MouseButton {
    Left,
    Right,
    Middle,
    Back,
    Forward,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GamepadId(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum GamepadButton {
    South,
    East,
    North,
    West,
    LeftBumper,
    RightBumper,
    LeftTrigger,
    RightTrigger,
    Select,
    Start,
    Mode,
    LeftThumb,
    RightThumb,
    DPadUp,
    DPadDown,
    DPadLeft,
    DPadRight,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum GamepadAxis {
    LeftStickX,
    LeftStickY,
    RightStickX,
    RightStickY,
    LeftTrigger,
    RightTrigger,
    DPadX,
    DPadY,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DeadzoneConfig {
    pub inner: f32,
    pub outer: f32,
}

impl Default for DeadzoneConfig {
    fn default() -> Self {
        Self {
            inner: 0.15,
            outer: 0.95,
        }
    }
}

impl DeadzoneConfig {
    #[must_use]
    pub fn new(inner: f32, outer: f32) -> Self {
        let safe_inner = if inner.is_finite() {
            inner.clamp(0.0, 0.99)
        } else {
            0.0
        };
        let safe_outer = if outer.is_finite() {
            outer.clamp(safe_inner + 0.01, 1.0)
        } else {
            1.0
        };
        Self {
            inner: safe_inner,
            outer: safe_outer,
        }
    }

    #[must_use]
    pub const fn none() -> Self {
        Self {
            inner: 0.0,
            outer: 1.0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct AnalogDeadzoneConfig {
    pub inner_deadzone: f32,
    pub outer_deadzone: f32,
    pub response_exponent: f32,
}

impl Default for AnalogDeadzoneConfig {
    fn default() -> Self {
        Self {
            inner_deadzone: 0.15,
            outer_deadzone: 0.95,
            response_exponent: 1.0,
        }
    }
}

impl From<DeadzoneConfig> for AnalogDeadzoneConfig {
    fn from(cfg: DeadzoneConfig) -> Self {
        Self::new(cfg.inner, cfg.outer, 1.0)
    }
}

impl AnalogDeadzoneConfig {
    #[must_use]
    pub fn new(inner_deadzone: f32, outer_deadzone: f32, response_exponent: f32) -> Self {
        let safe_inner = if inner_deadzone.is_finite() {
            inner_deadzone.clamp(0.0, 0.99)
        } else {
            0.0
        };
        let safe_outer = if outer_deadzone.is_finite() {
            outer_deadzone.clamp(safe_inner + 0.01, 1.0)
        } else {
            1.0
        };
        let safe_exponent = if response_exponent.is_finite() && response_exponent > 0.0 {
            response_exponent.clamp(0.1, 10.0)
        } else {
            1.0
        };
        Self {
            inner_deadzone: safe_inner,
            outer_deadzone: safe_outer,
            response_exponent: safe_exponent,
        }
    }

    #[must_use]
    pub fn remap_stick(&self, raw: Vec2) -> Vec2 {
        if !raw.x.is_finite() || !raw.y.is_finite() {
            return Vec2::ZERO;
        }
        let len = raw.length();
        if !len.is_finite() || len <= f32::EPSILON {
            return Vec2::ZERO;
        }
        let cfg = Self::new(
            self.inner_deadzone,
            self.outer_deadzone,
            self.response_exponent,
        );
        if len <= cfg.inner_deadzone {
            return Vec2::ZERO;
        }
        let span = cfg.outer_deadzone - cfg.inner_deadzone;
        let linear = if span <= f32::EPSILON {
            1.0
        } else {
            ((len - cfg.inner_deadzone) / span).clamp(0.0, 1.0)
        };
        let curved = linear.powf(cfg.response_exponent).clamp(0.0, 1.0);
        if !curved.is_finite() {
            return Vec2::ZERO;
        }
        let dir = raw / len;
        let mut out = Vec2::new(canonical_f32(dir.x * curved), canonical_f32(dir.y * curved));
        let out_len_sq = out.length_squared();
        if !out_len_sq.is_finite() {
            return Vec2::ZERO;
        }
        if out_len_sq > 1.0 {
            let out_len = out_len_sq.sqrt();
            out = Vec2::new(
                canonical_f32(out.x / out_len),
                canonical_f32(out.y / out_len),
            );
        }
        out
    }
}

#[must_use]
pub fn canonical_f32(value: f32) -> f32 {
    if !value.is_finite() || value == 0.0 {
        0.0
    } else {
        value
    }
}

#[must_use]
pub fn apply_axis1d_deadzone(raw: f32, deadzone: DeadzoneConfig) -> f32 {
    if !raw.is_finite() {
        return 0.0;
    }
    let abs_val = raw.abs();
    let cfg = DeadzoneConfig::new(deadzone.inner, deadzone.outer);
    if abs_val <= cfg.inner {
        return 0.0;
    }
    let span = cfg.outer - cfg.inner;
    let scaled = if span <= f32::EPSILON {
        1.0
    } else {
        ((abs_val - cfg.inner) / span).clamp(0.0, 1.0)
    };
    canonical_f32(scaled.copysign(raw))
}

#[must_use]
pub fn apply_radial_deadzone_and_normalize(raw: Vec2, deadzone: DeadzoneConfig) -> Vec2 {
    if !raw.x.is_finite() || !raw.y.is_finite() {
        return Vec2::ZERO;
    }
    let len = raw.length();
    let cfg = DeadzoneConfig::new(deadzone.inner, deadzone.outer);
    if len <= cfg.inner || len <= f32::EPSILON {
        return Vec2::ZERO;
    }
    let span = cfg.outer - cfg.inner;
    let scaled_mag = if span <= f32::EPSILON {
        1.0
    } else {
        ((len - cfg.inner) / span).clamp(0.0, 1.0)
    };
    let dir = raw / len;
    Vec2::new(
        canonical_f32(dir.x * scaled_mag),
        canonical_f32(dir.y * scaled_mag),
    )
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DigitalState {
    pub pressed: bool,
    pub just_pressed: bool,
    pub just_released: bool,
}

impl DigitalState {
    #[must_use]
    pub const fn without_edges(self) -> Self {
        Self {
            pressed: self.pressed,
            just_pressed: false,
            just_released: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ActionValue {
    Digital(DigitalState),
    Axis1D(f32),
    Axis2D(Vec2),
}

impl ActionValue {
    #[must_use]
    pub fn canonical(self) -> Self {
        match self {
            Self::Digital(d) => Self::Digital(d),
            Self::Axis1D(v) => Self::Axis1D(canonical_f32(v)),
            Self::Axis2D(v) => Self::Axis2D(Vec2::new(canonical_f32(v.x), canonical_f32(v.y))),
        }
    }

    #[must_use]
    pub fn without_edges(self) -> Self {
        match self {
            Self::Digital(d) => Self::Digital(d.without_edges()),
            Self::Axis1D(v) => Self::Axis1D(canonical_f32(v)),
            Self::Axis2D(v) => Self::Axis2D(Vec2::new(canonical_f32(v.x), canonical_f32(v.y))),
        }
    }

    #[must_use]
    pub fn bit_eq(&self, other: &Self) -> bool {
        match (self.canonical(), other.canonical()) {
            (Self::Digital(a), Self::Digital(b)) => a == b,
            (Self::Axis1D(a), Self::Axis1D(b)) => a.to_bits() == b.to_bits(),
            (Self::Axis2D(a), Self::Axis2D(b)) => {
                a.x.to_bits() == b.x.to_bits() && a.y.to_bits() == b.y.to_bits()
            }
            _ => false,
        }
    }

    pub fn write_hash(&self, hasher: &mut DeterministicHasher) {
        match self.canonical() {
            Self::Digital(d) => {
                let bits = u8::from(d.pressed)
                    | (u8::from(d.just_pressed) << 1)
                    | (u8::from(d.just_released) << 2);
                hasher.write_bytes(&[0, bits]);
            }
            Self::Axis1D(v) => {
                hasher.write_bytes(&[1]);
                hasher.write_f32(v);
            }
            Self::Axis2D(v) => {
                hasher.write_bytes(&[2]);
                hasher.write_vec2(v);
            }
        }
    }

    pub fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        match self.canonical() {
            Self::Digital(d) => {
                let bits = u8::from(d.pressed)
                    | (u8::from(d.just_pressed) << 1)
                    | (u8::from(d.just_released) << 2);
                hasher.write_bytes(&[0, bits]);
            }
            Self::Axis1D(v) => {
                hasher.write_bytes(&[1]);
                hasher.write_f32(v);
            }
            Self::Axis2D(v) => {
                hasher.write_bytes(&[2]);
                hasher.write_vec2(v);
            }
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct ActionSnapshot {
    pub tick: u64,
    pub active_source: InputSourceKind,
    pub actions: BTreeMap<ActionId, ActionValue>,
}

impl ActionSnapshot {
    #[must_use]
    pub fn new(tick: u64, active_source: InputSourceKind) -> Self {
        Self {
            tick,
            active_source,
            actions: BTreeMap::new(),
        }
    }

    pub fn set(&mut self, action: ActionId, value: ActionValue) {
        self.actions.insert(action, value.canonical());
    }

    #[must_use]
    pub fn get(&self, action: ActionId) -> Option<&ActionValue> {
        self.actions.get(&action)
    }

    #[must_use]
    pub fn digital(&self, action: ActionId) -> DigitalState {
        match self.actions.get(&action) {
            Some(ActionValue::Digital(state)) => *state,
            _ => DigitalState::default(),
        }
    }

    #[must_use]
    pub fn is_pressed(&self, action: ActionId) -> bool {
        self.digital(action).pressed
    }

    #[must_use]
    pub fn just_pressed(&self, action: ActionId) -> bool {
        self.digital(action).just_pressed
    }

    #[must_use]
    pub fn just_released(&self, action: ActionId) -> bool {
        self.digital(action).just_released
    }

    #[must_use]
    pub fn axis_1d(&self, action: ActionId) -> f32 {
        match self.actions.get(&action) {
            Some(ActionValue::Axis1D(v)) => canonical_f32(*v),
            _ => 0.0,
        }
    }

    #[must_use]
    pub fn axis_2d(&self, action: ActionId) -> Vec2 {
        match self.actions.get(&action) {
            Some(ActionValue::Axis2D(v)) => Vec2::new(canonical_f32(v.x), canonical_f32(v.y)),
            _ => Vec2::ZERO,
        }
    }

    #[must_use]
    pub fn canonical_hash(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        hasher.write_u64(self.tick);
        hasher.write_bytes(&[self.active_source.to_u8()]);
        hasher.write_u64(self.actions.len() as u64);
        for (id, value) in &self.actions {
            hasher.write_u32(id.0);
            value.write_hash(&mut hasher);
        }
        hasher.finish()
    }

    pub fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.tick);
        hasher.write_bytes(&[self.active_source.to_u8()]);
        hasher.write_u64(self.actions.len() as u64);
        for (id, value) in &self.actions {
            hasher.write_u32(id.0);
            value.write_blake3(hasher);
        }
    }
}
