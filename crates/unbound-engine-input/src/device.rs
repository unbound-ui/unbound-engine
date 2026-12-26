use std::collections::{BTreeMap, BTreeSet};

use unbound_engine_core::{Blake3Hasher, DeterministicHasher, Vec2};

use crate::types::{GamepadAxis, GamepadButton, GamepadId, InputSourceKind, KeyCode, MouseButton};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum GamepadFamily {
    Xbox,
    PlayStation,
    Nintendo,
    #[default]
    Generic,
}

impl GamepadFamily {
    pub const VENDOR_MICROSOFT: u16 = 0x045E;
    pub const VENDOR_SONY: u16 = 0x054C;
    pub const VENDOR_NINTENDO: u16 = 0x057E;

    #[must_use]
    pub fn detect(vendor_id: Option<u16>, _product_id: Option<u16>, name: &str) -> Self {
        if let Some(vid) = vendor_id {
            match vid {
                Self::VENDOR_MICROSOFT => return Self::Xbox,
                Self::VENDOR_SONY => return Self::PlayStation,
                Self::VENDOR_NINTENDO => return Self::Nintendo,
                _ => {}
            }
        }

        let lower = name.to_ascii_lowercase();
        if lower.contains("playstation")
            || lower.contains("dualshock")
            || lower.contains("dualsense")
            || lower.contains("sony")
            || lower.contains("ps5")
            || lower.contains("ps4")
            || lower.contains("ps3")
        {
            return Self::PlayStation;
        }
        if lower.contains("nintendo")
            || lower.contains("switch")
            || lower.contains("joy-con")
            || lower.contains("joycon")
            || lower.contains("pro controller")
            || lower.contains("wii")
        {
            return Self::Nintendo;
        }
        if lower.contains("xbox")
            || lower.contains("xinput")
            || lower.contains("x-box")
            || lower.contains("microsoft")
        {
            return Self::Xbox;
        }

        Self::Generic
    }

    #[must_use]
    pub const fn to_u8(self) -> u8 {
        match self {
            Self::Xbox => 0,
            Self::PlayStation => 1,
            Self::Nintendo => 2,
            Self::Generic => 3,
        }
    }

    #[must_use]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::Xbox),
            1 => Some(Self::PlayStation),
            2 => Some(Self::Nintendo),
            3 => Some(Self::Generic),
            _ => None,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Xbox => "xbox",
            Self::PlayStation => "playstation",
            Self::Nintendo => "nintendo",
            Self::Generic => "generic",
        }
    }

    #[must_use]
    pub const fn button_prompt_label(self, button: GamepadButton) -> &'static str {
        match (self, button) {
            (Self::Xbox, GamepadButton::South) => "A",
            (Self::Xbox, GamepadButton::East) => "B",
            (Self::Xbox, GamepadButton::West) => "X",
            (Self::Xbox, GamepadButton::North) => "Y",
            (Self::Xbox, GamepadButton::LeftBumper) => "LB",
            (Self::Xbox, GamepadButton::RightBumper) => "RB",
            (Self::Xbox, GamepadButton::LeftTrigger) => "LT",
            (Self::Xbox, GamepadButton::RightTrigger) => "RT",
            (Self::Xbox, GamepadButton::Select) => "View",
            (Self::Xbox, GamepadButton::Start) => "Menu",
            (Self::Xbox, GamepadButton::Mode) => "Xbox",
            (Self::Xbox, GamepadButton::LeftThumb) => "LS",
            (Self::Xbox, GamepadButton::RightThumb) => "RS",

            (Self::PlayStation, GamepadButton::South) => "Cross",
            (Self::PlayStation, GamepadButton::East) => "Circle",
            (Self::PlayStation, GamepadButton::West) => "Square",
            (Self::PlayStation, GamepadButton::North) => "Triangle",
            (Self::PlayStation, GamepadButton::LeftBumper) => "L1",
            (Self::PlayStation, GamepadButton::RightBumper) => "R1",
            (Self::PlayStation, GamepadButton::LeftTrigger) => "L2",
            (Self::PlayStation, GamepadButton::RightTrigger) => "R2",
            (Self::PlayStation, GamepadButton::Select) => "Create",
            (Self::PlayStation, GamepadButton::Start) => "Options",
            (Self::PlayStation, GamepadButton::Mode) => "PS",
            (Self::PlayStation, GamepadButton::LeftThumb) => "L3",
            (Self::PlayStation, GamepadButton::RightThumb) => "R3",

            (Self::Nintendo, GamepadButton::South) => "B",
            (Self::Nintendo, GamepadButton::East) => "A",
            (Self::Nintendo, GamepadButton::West) => "Y",
            (Self::Nintendo, GamepadButton::North) => "X",
            (Self::Nintendo, GamepadButton::LeftBumper) => "L",
            (Self::Nintendo, GamepadButton::RightBumper) => "R",
            (Self::Nintendo, GamepadButton::LeftTrigger) => "ZL",
            (Self::Nintendo, GamepadButton::RightTrigger) => "ZR",
            (Self::Nintendo, GamepadButton::Select) => "Minus",
            (Self::Nintendo, GamepadButton::Start) => "Plus",
            (Self::Nintendo, GamepadButton::Mode) => "Home",
            (Self::Nintendo, GamepadButton::LeftThumb) => "L-Stick",
            (Self::Nintendo, GamepadButton::RightThumb) => "R-Stick",

            (Self::Generic, GamepadButton::South) => "South",
            (Self::Generic, GamepadButton::East) => "East",
            (Self::Generic, GamepadButton::West) => "West",
            (Self::Generic, GamepadButton::North) => "North",
            (Self::Generic, GamepadButton::LeftBumper) => "L1",
            (Self::Generic, GamepadButton::RightBumper) => "R1",
            (Self::Generic, GamepadButton::LeftTrigger) => "L2",
            (Self::Generic, GamepadButton::RightTrigger) => "R2",
            (Self::Generic, GamepadButton::Select) => "Select",
            (Self::Generic, GamepadButton::Start) => "Start",
            (Self::Generic, GamepadButton::Mode) => "Mode",
            (Self::Generic, GamepadButton::LeftThumb) => "L3",
            (Self::Generic, GamepadButton::RightThumb) => "R3",

            (_, GamepadButton::DPadUp) => "D-Pad Up",
            (_, GamepadButton::DPadDown) => "D-Pad Down",
            (_, GamepadButton::DPadLeft) => "D-Pad Left",
            (_, GamepadButton::DPadRight) => "D-Pad Right",
        }
    }

    #[must_use]
    pub const fn axis_prompt_label(self, axis: GamepadAxis) -> &'static str {
        match (self, axis) {
            (Self::Xbox, GamepadAxis::LeftTrigger) => "LT",
            (Self::Xbox, GamepadAxis::RightTrigger) => "RT",
            (Self::PlayStation | Self::Generic, GamepadAxis::LeftTrigger) => "L2",
            (Self::PlayStation | Self::Generic, GamepadAxis::RightTrigger) => "R2",
            (Self::Nintendo, GamepadAxis::LeftTrigger) => "ZL",
            (Self::Nintendo, GamepadAxis::RightTrigger) => "ZR",
            (_, GamepadAxis::LeftStickX | GamepadAxis::LeftStickY) => "Left Stick",
            (_, GamepadAxis::RightStickX | GamepadAxis::RightStickY) => "Right Stick",
            (_, GamepadAxis::DPadX | GamepadAxis::DPadY) => "D-Pad",
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PromptGlyphStyle {
    #[default]
    KeyboardMouse,
    Gamepad(GamepadFamily),
}

impl PromptGlyphStyle {
    #[must_use]
    pub const fn from_device(device: ActiveInputDevice) -> Self {
        match device {
            ActiveInputDevice::KeyboardMouse => Self::KeyboardMouse,
            ActiveInputDevice::Gamepad { family, .. } => Self::Gamepad(family),
        }
    }

    #[must_use]
    pub const fn key_prompt_label(key: KeyCode) -> &'static str {
        match key {
            KeyCode::KeyA => "A",
            KeyCode::KeyB => "B",
            KeyCode::KeyC => "C",
            KeyCode::KeyD => "D",
            KeyCode::KeyE => "E",
            KeyCode::KeyF => "F",
            KeyCode::KeyG => "G",
            KeyCode::KeyH => "H",
            KeyCode::KeyI => "I",
            KeyCode::KeyJ => "J",
            KeyCode::KeyK => "K",
            KeyCode::KeyL => "L",
            KeyCode::KeyM => "M",
            KeyCode::KeyN => "N",
            KeyCode::KeyO => "O",
            KeyCode::KeyP => "P",
            KeyCode::KeyQ => "Q",
            KeyCode::KeyR => "R",
            KeyCode::KeyS => "S",
            KeyCode::KeyT => "T",
            KeyCode::KeyU => "U",
            KeyCode::KeyV => "V",
            KeyCode::KeyW => "W",
            KeyCode::KeyX => "X",
            KeyCode::KeyY => "Y",
            KeyCode::KeyZ => "Z",
            KeyCode::Digit0 => "0",
            KeyCode::Digit1 => "1",
            KeyCode::Digit2 => "2",
            KeyCode::Digit3 => "3",
            KeyCode::Digit4 => "4",
            KeyCode::Digit5 => "5",
            KeyCode::Digit6 => "6",
            KeyCode::Digit7 => "7",
            KeyCode::Digit8 => "8",
            KeyCode::Digit9 => "9",
            KeyCode::Space => "Space",
            KeyCode::Enter => "Enter",
            KeyCode::Escape => "Esc",
            KeyCode::Tab => "Tab",
            KeyCode::Backspace => "Backspace",
            KeyCode::ShiftLeft | KeyCode::ShiftRight => "Shift",
            KeyCode::ControlLeft | KeyCode::ControlRight => "Ctrl",
            KeyCode::AltLeft | KeyCode::AltRight => "Alt",
            KeyCode::ArrowUp => "Up",
            KeyCode::ArrowDown => "Down",
            KeyCode::ArrowLeft => "Left",
            KeyCode::ArrowRight => "Right",
            KeyCode::F1 => "F1",
            KeyCode::F2 => "F2",
            KeyCode::F3 => "F3",
            KeyCode::F4 => "F4",
            KeyCode::F5 => "F5",
            KeyCode::F6 => "F6",
            KeyCode::F7 => "F7",
            KeyCode::F8 => "F8",
            KeyCode::F9 => "F9",
            KeyCode::F10 => "F10",
            KeyCode::F11 => "F11",
            KeyCode::F12 => "F12",
        }
    }

    #[must_use]
    pub const fn mouse_prompt_label(button: MouseButton) -> &'static str {
        match button {
            MouseButton::Left => "LMB",
            MouseButton::Right => "RMB",
            MouseButton::Middle => "MMB",
            MouseButton::Back => "Mouse4",
            MouseButton::Forward => "Mouse5",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GamepadInfo {
    pub id: GamepadId,
    pub name: String,
    pub vendor_id: Option<u16>,
    pub product_id: Option<u16>,
    pub family: GamepadFamily,
    pub connected: bool,
}

impl GamepadInfo {
    #[must_use]
    pub fn new(
        id: GamepadId,
        name: impl Into<String>,
        vendor_id: Option<u16>,
        product_id: Option<u16>,
    ) -> Self {
        let name = name.into();
        let family = GamepadFamily::detect(vendor_id, product_id, &name);
        Self {
            id,
            name,
            vendor_id,
            product_id,
            family,
            connected: true,
        }
    }

    #[must_use]
    pub fn with_family(id: GamepadId, name: impl Into<String>, family: GamepadFamily) -> Self {
        Self {
            id,
            name: name.into(),
            vendor_id: None,
            product_id: None,
            family,
            connected: true,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ActiveInputDevice {
    #[default]
    KeyboardMouse,
    Gamepad {
        id: GamepadId,
        family: GamepadFamily,
    },
}

impl ActiveInputDevice {
    #[must_use]
    pub const fn source_kind(self) -> InputSourceKind {
        match self {
            Self::KeyboardMouse => InputSourceKind::KeyboardMouse,
            Self::Gamepad { .. } => InputSourceKind::Gamepad,
        }
    }

    #[must_use]
    pub const fn is_keyboard_mouse(self) -> bool {
        matches!(self, Self::KeyboardMouse)
    }

    #[must_use]
    pub const fn is_gamepad(self) -> bool {
        matches!(self, Self::Gamepad { .. })
    }

    #[must_use]
    pub const fn gamepad_id(self) -> Option<GamepadId> {
        match self {
            Self::KeyboardMouse => None,
            Self::Gamepad { id, .. } => Some(id),
        }
    }

    #[must_use]
    pub const fn gamepad_family(self) -> Option<GamepadFamily> {
        match self {
            Self::KeyboardMouse => None,
            Self::Gamepad { family, .. } => Some(family),
        }
    }

    #[must_use]
    pub const fn glyph_style(self) -> PromptGlyphStyle {
        PromptGlyphStyle::from_device(self)
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DeviceSwitchConfig {
    pub gamepad_axis_threshold: f32,
    pub mouse_delta_threshold: f32,
    pub min_switch_interval_ticks: u64,
}

impl Default for DeviceSwitchConfig {
    fn default() -> Self {
        Self {
            gamepad_axis_threshold: 0.25,
            mouse_delta_threshold: 4.0,
            min_switch_interval_ticks: 0,
        }
    }
}

impl DeviceSwitchConfig {
    #[must_use]
    pub fn new(
        gamepad_axis_threshold: f32,
        mouse_delta_threshold: f32,
        min_switch_interval_ticks: u64,
    ) -> Self {
        Self {
            gamepad_axis_threshold: if gamepad_axis_threshold.is_finite() {
                gamepad_axis_threshold.clamp(0.01, 1.0)
            } else {
                0.25
            },
            mouse_delta_threshold: if mouse_delta_threshold.is_finite() {
                mouse_delta_threshold.max(0.0)
            } else {
                4.0
            },
            min_switch_interval_ticks,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GamepadLifecycleEvent {
    Connected {
        tick: u64,
        id: GamepadId,
        family: GamepadFamily,
    },
    Disconnected {
        tick: u64,
        id: GamepadId,
        family: GamepadFamily,
        cleared_buttons: u32,
        cleared_axes: u32,
    },
    Reconnected {
        tick: u64,
        id: GamepadId,
        family: GamepadFamily,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActiveDeviceChangedEvent {
    pub tick: u64,
    pub previous: ActiveInputDevice,
    pub current: ActiveInputDevice,
}

#[derive(Debug, Clone, Default)]
pub struct InputDeviceTracker {
    config: DeviceSwitchConfig,
    active_device: ActiveInputDevice,
    last_switch_tick: Option<u64>,
    gamepads: BTreeMap<GamepadId, GamepadInfo>,
    disconnected_history: BTreeSet<GamepadId>,
    lifecycle_events: Vec<GamepadLifecycleEvent>,
    device_change_events: Vec<ActiveDeviceChangedEvent>,
    touched: bool,
}

impl InputDeviceTracker {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn with_config(config: DeviceSwitchConfig) -> Self {
        Self {
            config: DeviceSwitchConfig::new(
                config.gamepad_axis_threshold,
                config.mouse_delta_threshold,
                config.min_switch_interval_ticks,
            ),
            touched: true,
            ..Self::default()
        }
    }

    #[must_use]
    pub const fn config(&self) -> DeviceSwitchConfig {
        self.config
    }

    pub fn set_config(&mut self, config: DeviceSwitchConfig) {
        self.config = DeviceSwitchConfig::new(
            config.gamepad_axis_threshold,
            config.mouse_delta_threshold,
            config.min_switch_interval_ticks,
        );
        self.touched = true;
    }

    #[must_use]
    pub const fn is_pristine(&self) -> bool {
        !self.touched
    }

    #[must_use]
    pub const fn active_device(&self) -> ActiveInputDevice {
        self.active_device
    }

    #[must_use]
    pub const fn prompt_glyph_style(&self) -> PromptGlyphStyle {
        self.active_device.glyph_style()
    }

    pub fn register_gamepad_info(&mut self, info: GamepadInfo) {
        let id = info.id;
        let family = info.family;
        match self.gamepads.get_mut(&id) {
            Some(existing) => {
                existing.name = info.name;
                existing.vendor_id = info.vendor_id;
                existing.product_id = info.product_id;
                existing.family = family;
            }
            None => {
                self.gamepads.insert(id, info);
            }
        }
        if self.is_gamepad_connected(id)
            && let ActiveInputDevice::Gamepad {
                id: active_id,
                family: active_family,
            } = self.active_device
            && active_id == id
            && active_family != family
        {
            self.active_device = ActiveInputDevice::Gamepad { id, family };
        }
        self.touched = true;
    }

    #[must_use]
    pub fn gamepad_info(&self, id: GamepadId) -> Option<&GamepadInfo> {
        self.gamepads.get(&id)
    }

    #[must_use]
    pub fn is_gamepad_connected(&self, id: GamepadId) -> bool {
        self.gamepads.get(&id).is_some_and(|info| info.connected)
    }

    #[must_use]
    pub fn connected_gamepad_ids(&self) -> Vec<GamepadId> {
        self.gamepads
            .values()
            .filter(|info| info.connected)
            .map(|info| info.id)
            .collect()
    }

    #[must_use]
    pub fn connected_gamepad_count(&self) -> usize {
        self.gamepads.values().filter(|info| info.connected).count()
    }

    #[must_use]
    pub fn lifecycle_events(&self) -> &[GamepadLifecycleEvent] {
        &self.lifecycle_events
    }

    pub fn drain_lifecycle_events(&mut self) -> Vec<GamepadLifecycleEvent> {
        std::mem::take(&mut self.lifecycle_events)
    }

    #[must_use]
    pub fn device_change_events(&self) -> &[ActiveDeviceChangedEvent] {
        &self.device_change_events
    }

    pub fn drain_device_change_events(&mut self) -> Vec<ActiveDeviceChangedEvent> {
        std::mem::take(&mut self.device_change_events)
    }

    pub fn begin_tick(&mut self) {
        self.lifecycle_events.clear();
        self.device_change_events.clear();
    }

    pub fn on_gamepad_connected(&mut self, tick: u64, id: GamepadId) {
        self.touched = true;
        let was_previously_disconnected = self.disconnected_history.remove(&id);
        match self.gamepads.get_mut(&id) {
            Some(existing) => {
                existing.connected = true;
            }
            None => {
                self.gamepads.insert(
                    id,
                    GamepadInfo::with_family(
                        id,
                        format!("Gamepad {}", id.0),
                        GamepadFamily::Generic,
                    ),
                );
            }
        }
        let family = self
            .gamepads
            .get(&id)
            .map_or(GamepadFamily::Generic, |info| info.family);

        let ev = if was_previously_disconnected {
            GamepadLifecycleEvent::Reconnected { tick, id, family }
        } else {
            GamepadLifecycleEvent::Connected { tick, id, family }
        };
        self.lifecycle_events.push(ev);

        self.try_switch_device(tick, ActiveInputDevice::Gamepad { id, family }, true);
    }

    pub fn on_gamepad_disconnected(
        &mut self,
        tick: u64,
        id: GamepadId,
        cleared_buttons: u32,
        cleared_axes: u32,
    ) {
        self.touched = true;
        self.disconnected_history.insert(id);
        let family = match self.gamepads.get_mut(&id) {
            Some(existing) => {
                existing.connected = false;
                existing.family
            }
            None => {
                let mut info = GamepadInfo::with_family(
                    id,
                    format!("Gamepad {}", id.0),
                    GamepadFamily::Generic,
                );
                info.connected = false;
                self.gamepads.insert(id, info);
                GamepadFamily::Generic
            }
        };

        self.lifecycle_events
            .push(GamepadLifecycleEvent::Disconnected {
                tick,
                id,
                family,
                cleared_buttons,
                cleared_axes,
            });

        if self.active_device.gamepad_id() == Some(id) {
            let fallback = self.gamepads.values().find(|info| info.connected).map_or(
                ActiveInputDevice::KeyboardMouse,
                |info| ActiveInputDevice::Gamepad {
                    id: info.id,
                    family: info.family,
                },
            );
            self.try_switch_device(tick, fallback, true);
        }
    }

    pub fn observe_keyboard_or_mouse_discrete(&mut self, tick: u64) {
        self.try_switch_device(tick, ActiveInputDevice::KeyboardMouse, false);
    }

    pub fn observe_mouse_delta(&mut self, tick: u64, delta: Vec2) {
        if !delta.x.is_finite() || !delta.y.is_finite() {
            return;
        }
        if delta.length() >= self.config.mouse_delta_threshold {
            self.try_switch_device(tick, ActiveInputDevice::KeyboardMouse, false);
        }
    }

    pub fn observe_gamepad_button(&mut self, tick: u64, id: GamepadId) {
        let family = self.ensure_gamepad_connected(id);
        self.try_switch_device(tick, ActiveInputDevice::Gamepad { id, family }, false);
    }

    pub fn observe_gamepad_axis(&mut self, tick: u64, id: GamepadId, value: f32) {
        if !value.is_finite() {
            return;
        }
        if value.abs() >= self.config.gamepad_axis_threshold {
            let family = self.ensure_gamepad_connected(id);
            self.try_switch_device(tick, ActiveInputDevice::Gamepad { id, family }, false);
        }
    }

    pub fn reset_for_pie(&mut self) {
        self.active_device = ActiveInputDevice::KeyboardMouse;
        self.last_switch_tick = None;
        self.lifecycle_events.clear();
        self.device_change_events.clear();
        self.gamepads.clear();
        self.disconnected_history.clear();
        self.touched = false;
    }

    #[must_use]
    pub fn state_hash_u64(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        self.write_active_device_det(&mut hasher, self.active_device);
        hasher.write_u64(self.last_switch_tick.unwrap_or(u64::MAX));
        hasher.write_u64(self.gamepads.len() as u64);
        for info in self.gamepads.values() {
            hasher.write_u32(info.id.0);
            hasher.write_bytes(&[info.family.to_u8(), u8::from(info.connected)]);
            hasher.write_bytes(info.name.as_bytes());
        }
        hasher.write_u64(self.lifecycle_events.len() as u64);
        for ev in &self.lifecycle_events {
            self.write_lifecycle_event_det(&mut hasher, *ev);
        }
        hasher.finish()
    }

    pub fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        self.write_active_device_blake3(hasher, self.active_device);
        hasher.write_u64(self.last_switch_tick.unwrap_or(u64::MAX));
        hasher.write_u64(self.gamepads.len() as u64);
        for info in self.gamepads.values() {
            hasher.write_u32(info.id.0);
            hasher.write_bytes(&[info.family.to_u8(), u8::from(info.connected)]);
            hasher.write_bytes(info.name.as_bytes());
        }
        hasher.write_u64(self.lifecycle_events.len() as u64);
        for ev in &self.lifecycle_events {
            self.write_lifecycle_event_blake3(hasher, *ev);
        }
    }

    fn ensure_gamepad_connected(&mut self, id: GamepadId) -> GamepadFamily {
        let entry = self.gamepads.entry(id).or_insert_with(|| {
            GamepadInfo::with_family(id, format!("Gamepad {}", id.0), GamepadFamily::Generic)
        });
        entry.connected = true;
        entry.family
    }

    fn try_switch_device(&mut self, tick: u64, target: ActiveInputDevice, bypass_cooldown: bool) {
        if self.active_device == target {
            return;
        }
        if !bypass_cooldown
            && self.config.min_switch_interval_ticks > 0
            && let Some(prev_tick) = self.last_switch_tick
            && tick.saturating_sub(prev_tick) < self.config.min_switch_interval_ticks
        {
            return;
        }
        let previous = self.active_device;
        self.active_device = target;
        self.last_switch_tick = Some(tick);
        self.device_change_events.push(ActiveDeviceChangedEvent {
            tick,
            previous,
            current: target,
        });
    }

    fn write_active_device_det(&self, hasher: &mut DeterministicHasher, dev: ActiveInputDevice) {
        match dev {
            ActiveInputDevice::KeyboardMouse => hasher.write_bytes(&[0]),
            ActiveInputDevice::Gamepad { id, family } => {
                hasher.write_bytes(&[1, family.to_u8()]);
                hasher.write_u32(id.0);
            }
        }
    }

    fn write_active_device_blake3(&self, hasher: &mut Blake3Hasher, dev: ActiveInputDevice) {
        match dev {
            ActiveInputDevice::KeyboardMouse => hasher.write_bytes(&[0]),
            ActiveInputDevice::Gamepad { id, family } => {
                hasher.write_bytes(&[1, family.to_u8()]);
                hasher.write_u32(id.0);
            }
        }
    }

    fn write_lifecycle_event_det(
        &self,
        hasher: &mut DeterministicHasher,
        ev: GamepadLifecycleEvent,
    ) {
        match ev {
            GamepadLifecycleEvent::Connected { tick, id, family } => {
                hasher.write_bytes(&[0, family.to_u8()]);
                hasher.write_u64(tick);
                hasher.write_u32(id.0);
            }
            GamepadLifecycleEvent::Disconnected {
                tick,
                id,
                family,
                cleared_buttons,
                cleared_axes,
            } => {
                hasher.write_bytes(&[1, family.to_u8()]);
                hasher.write_u64(tick);
                hasher.write_u32(id.0);
                hasher.write_u32(cleared_buttons);
                hasher.write_u32(cleared_axes);
            }
            GamepadLifecycleEvent::Reconnected { tick, id, family } => {
                hasher.write_bytes(&[2, family.to_u8()]);
                hasher.write_u64(tick);
                hasher.write_u32(id.0);
            }
        }
    }

    fn write_lifecycle_event_blake3(&self, hasher: &mut Blake3Hasher, ev: GamepadLifecycleEvent) {
        match ev {
            GamepadLifecycleEvent::Connected { tick, id, family } => {
                hasher.write_bytes(&[0, family.to_u8()]);
                hasher.write_u64(tick);
                hasher.write_u32(id.0);
            }
            GamepadLifecycleEvent::Disconnected {
                tick,
                id,
                family,
                cleared_buttons,
                cleared_axes,
            } => {
                hasher.write_bytes(&[1, family.to_u8()]);
                hasher.write_u64(tick);
                hasher.write_u32(id.0);
                hasher.write_u32(cleared_buttons);
                hasher.write_u32(cleared_axes);
            }
            GamepadLifecycleEvent::Reconnected { tick, id, family } => {
                hasher.write_bytes(&[2, family.to_u8()]);
                hasher.write_u64(tick);
                hasher.write_u32(id.0);
            }
        }
    }
}

fn encode_active_device(dev: ActiveInputDevice, w: &mut crate::time_machine::BinWriter) {
    match dev {
        ActiveInputDevice::KeyboardMouse => w.write_u8(0),
        ActiveInputDevice::Gamepad { id, family } => {
            w.write_u8(1);
            w.write_u32(id.0);
            w.write_u8(family.to_u8());
        }
    }
}

fn decode_active_device(
    r: &mut crate::time_machine::BinReader<'_>,
) -> Result<ActiveInputDevice, String> {
    match r.read_u8()? {
        0 => Ok(ActiveInputDevice::KeyboardMouse),
        1 => {
            let id = GamepadId(r.read_u32()?);
            let raw_fam = r.read_u8()?;
            let family = GamepadFamily::from_u8(raw_fam)
                .ok_or_else(|| format!("invalid GamepadFamily tag {raw_fam}"))?;
            Ok(ActiveInputDevice::Gamepad { id, family })
        }
        other => Err(format!("invalid ActiveInputDevice tag {other}")),
    }
}

impl InputDeviceTracker {
    pub(crate) fn encode_snapshot(&self, w: &mut crate::time_machine::BinWriter) {
        w.write_f32(self.config.gamepad_axis_threshold);
        w.write_f32(self.config.mouse_delta_threshold);
        w.write_u64(self.config.min_switch_interval_ticks);
        encode_active_device(self.active_device, w);
        w.write_opt_u64(self.last_switch_tick);

        w.write_usize(self.gamepads.len());
        for (&gid, info) in &self.gamepads {
            w.write_u32(gid.0);
            w.write_str(&info.name);
            w.write_opt_u16(info.vendor_id);
            w.write_opt_u16(info.product_id);
            w.write_u8(info.family.to_u8());
            w.write_bool(info.connected);
        }

        w.write_usize(self.disconnected_history.len());
        for &gid in &self.disconnected_history {
            w.write_u32(gid.0);
        }

        w.write_usize(self.lifecycle_events.len());
        for &ev in &self.lifecycle_events {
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

        w.write_usize(self.device_change_events.len());
        for &ev in &self.device_change_events {
            w.write_u64(ev.tick);
            encode_active_device(ev.previous, w);
            encode_active_device(ev.current, w);
        }

        w.write_bool(self.touched);
    }

    pub(crate) fn decode_snapshot(
        r: &mut crate::time_machine::BinReader<'_>,
    ) -> Result<Self, String> {
        let config = DeviceSwitchConfig {
            gamepad_axis_threshold: r.read_f32()?,
            mouse_delta_threshold: r.read_f32()?,
            min_switch_interval_ticks: r.read_u64()?,
        };
        let active_device = decode_active_device(r)?;
        let last_switch_tick = r.read_opt_u64()?;

        let gp_len = r.read_len()?;
        let mut gamepads = BTreeMap::new();
        for _ in 0..gp_len {
            let id = GamepadId(r.read_u32()?);
            let name = r.read_string()?;
            let vendor_id = r.read_opt_u16()?;
            let product_id = r.read_opt_u16()?;
            let raw_fam = r.read_u8()?;
            let family = GamepadFamily::from_u8(raw_fam)
                .ok_or_else(|| format!("invalid GamepadFamily tag {raw_fam}"))?;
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

        let disc_len = r.read_len()?;
        let mut disconnected_history = BTreeSet::new();
        for _ in 0..disc_len {
            disconnected_history.insert(GamepadId(r.read_u32()?));
        }

        let lc_len = r.read_len()?;
        let mut lifecycle_events = Vec::with_capacity(lc_len);
        for _ in 0..lc_len {
            let ev = match r.read_u8()? {
                0 => {
                    let tick = r.read_u64()?;
                    let id = GamepadId(r.read_u32()?);
                    let raw_fam = r.read_u8()?;
                    let family = GamepadFamily::from_u8(raw_fam)
                        .ok_or_else(|| format!("invalid GamepadFamily tag {raw_fam}"))?;
                    GamepadLifecycleEvent::Connected { tick, id, family }
                }
                1 => {
                    let tick = r.read_u64()?;
                    let id = GamepadId(r.read_u32()?);
                    let raw_fam = r.read_u8()?;
                    let family = GamepadFamily::from_u8(raw_fam)
                        .ok_or_else(|| format!("invalid GamepadFamily tag {raw_fam}"))?;
                    let cleared_buttons = r.read_u32()?;
                    let cleared_axes = r.read_u32()?;
                    GamepadLifecycleEvent::Disconnected {
                        tick,
                        id,
                        family,
                        cleared_buttons,
                        cleared_axes,
                    }
                }
                2 => {
                    let tick = r.read_u64()?;
                    let id = GamepadId(r.read_u32()?);
                    let raw_fam = r.read_u8()?;
                    let family = GamepadFamily::from_u8(raw_fam)
                        .ok_or_else(|| format!("invalid GamepadFamily tag {raw_fam}"))?;
                    GamepadLifecycleEvent::Reconnected { tick, id, family }
                }
                other => return Err(format!("invalid GamepadLifecycleEvent tag {other}")),
            };
            lifecycle_events.push(ev);
        }

        let chg_len = r.read_len()?;
        let mut device_change_events = Vec::with_capacity(chg_len);
        for _ in 0..chg_len {
            device_change_events.push(ActiveDeviceChangedEvent {
                tick: r.read_u64()?,
                previous: decode_active_device(r)?,
                current: decode_active_device(r)?,
            });
        }

        let touched = r.read_bool()?;
        Ok(Self {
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
}
