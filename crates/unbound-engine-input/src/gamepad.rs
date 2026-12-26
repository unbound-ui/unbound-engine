use std::collections::BTreeMap;

use crate::device::GamepadInfo;
use crate::error::InputError;
use crate::queue::RawInputEvent;
use crate::types::GamepadId;

#[cfg(feature = "gamepad")]
use crate::types::{GamepadAxis, GamepadButton};

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RumbleSpec {
    pub strong_magnitude: f32,
    pub weak_magnitude: f32,
    pub duration_ms: u32,
}

impl RumbleSpec {
    #[must_use]
    pub fn new(strong_magnitude: f32, weak_magnitude: f32, duration_ms: u32) -> Self {
        Self {
            strong_magnitude: if strong_magnitude.is_finite() {
                strong_magnitude.clamp(0.0, 1.0)
            } else {
                0.0
            },
            weak_magnitude: if weak_magnitude.is_finite() {
                weak_magnitude.clamp(0.0, 1.0)
            } else {
                0.0
            },
            duration_ms,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RumbleHandle(pub u64);

pub trait GamepadBackend {
    fn poll_events(&mut self, out: &mut Vec<RawInputEvent>) -> usize;

    fn play_rumble(
        &mut self,
        gamepad: GamepadId,
        spec: RumbleSpec,
    ) -> Result<RumbleHandle, InputError>;

    fn stop_rumble(&mut self, handle: RumbleHandle);

    fn stop_all_rumbles(&mut self);

    fn active_rumble_count(&self) -> usize;

    fn backend_name(&self) -> &'static str;

    fn default_filters_disabled(&self) -> bool;

    fn gamepad_info(&self, _id: GamepadId) -> Option<GamepadInfo> {
        None
    }

    fn visit_gamepad_info(&self, id: GamepadId, visitor: &mut dyn FnMut(&GamepadInfo)) {
        if let Some(info) = self.gamepad_info(id) {
            visitor(&info);
        }
    }

    fn connected_gamepads(&self) -> Vec<GamepadInfo> {
        Vec::new()
    }

    fn visit_connected_gamepads(&self, visitor: &mut dyn FnMut(&GamepadInfo)) {
        for info in self.connected_gamepads() {
            visitor(&info);
        }
    }

    fn on_gamepad_disconnected(&mut self, _id: GamepadId) {}
}

#[derive(Debug, Default)]
pub struct NullGamepadBackend {
    injected: Vec<RawInputEvent>,
    gamepads: BTreeMap<GamepadId, GamepadInfo>,
    active_rumbles: BTreeMap<RumbleHandle, (GamepadId, RumbleSpec)>,
    rumble_history: Vec<(GamepadId, RumbleSpec)>,
    next_handle: u64,
}

impl NullGamepadBackend {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn inject_event(&mut self, event: RawInputEvent) {
        self.injected.push(event);
    }

    pub fn connect_gamepad(&mut self, mut info: GamepadInfo) {
        let id = info.id;
        info.connected = true;
        self.gamepads.insert(id, info);
        self.injected.push(RawInputEvent::GamepadConnected { id });
    }

    pub fn disconnect_gamepad(&mut self, id: GamepadId) {
        if let Some(info) = self.gamepads.get_mut(&id) {
            info.connected = false;
        }
        self.on_gamepad_disconnected(id);
        self.injected
            .push(RawInputEvent::GamepadDisconnected { id });
    }

    pub fn set_gamepad_info(&mut self, info: GamepadInfo) {
        self.gamepads.insert(info.id, info);
    }

    #[must_use]
    pub fn rumble_history(&self) -> &[(GamepadId, RumbleSpec)] {
        &self.rumble_history
    }
}

impl GamepadBackend for NullGamepadBackend {
    fn poll_events(&mut self, out: &mut Vec<RawInputEvent>) -> usize {
        let count = self.injected.len();
        out.append(&mut self.injected);
        count
    }

    fn play_rumble(
        &mut self,
        gamepad: GamepadId,
        spec: RumbleSpec,
    ) -> Result<RumbleHandle, InputError> {
        if self
            .gamepads
            .get(&gamepad)
            .is_some_and(|info| !info.connected)
        {
            return Err(InputError::RumbleFailed(format!(
                "gamepad {} is disconnected",
                gamepad.0
            )));
        }
        self.next_handle = self.next_handle.saturating_add(1);
        let handle = RumbleHandle(self.next_handle);
        self.active_rumbles.insert(handle, (gamepad, spec));
        self.rumble_history.push((gamepad, spec));
        Ok(handle)
    }

    fn stop_rumble(&mut self, handle: RumbleHandle) {
        self.active_rumbles.remove(&handle);
    }

    fn stop_all_rumbles(&mut self) {
        self.active_rumbles.clear();
    }

    fn active_rumble_count(&self) -> usize {
        self.active_rumbles.len()
    }

    fn backend_name(&self) -> &'static str {
        "null"
    }

    fn default_filters_disabled(&self) -> bool {
        true
    }

    fn gamepad_info(&self, id: GamepadId) -> Option<GamepadInfo> {
        self.gamepads.get(&id).cloned()
    }

    fn visit_gamepad_info(&self, id: GamepadId, visitor: &mut dyn FnMut(&GamepadInfo)) {
        if let Some(info) = self.gamepads.get(&id) {
            visitor(info);
        }
    }

    fn connected_gamepads(&self) -> Vec<GamepadInfo> {
        self.gamepads
            .values()
            .filter(|info| info.connected)
            .cloned()
            .collect()
    }

    fn visit_connected_gamepads(&self, visitor: &mut dyn FnMut(&GamepadInfo)) {
        for info in self.gamepads.values() {
            if info.connected {
                visitor(info);
            }
        }
    }

    fn on_gamepad_disconnected(&mut self, id: GamepadId) {
        self.active_rumbles.retain(|_, (gid, _)| *gid != id);
    }
}

#[cfg(feature = "gamepad")]
pub struct GilrsBackend {
    gilrs: gilrs::Gilrs,
    gamepad_infos: BTreeMap<GamepadId, GamepadInfo>,
    active_rumbles: BTreeMap<RumbleHandle, (GamepadId, gilrs::ff::Effect)>,
    next_handle: u64,
    default_filters_disabled: bool,
}

#[cfg(feature = "gamepad")]
impl GilrsBackend {
    pub const WITH_DEFAULT_FILTERS: bool = false;

    pub fn new() -> Result<Self, InputError> {
        let gilrs = gilrs::GilrsBuilder::new()
            .with_default_filters(Self::WITH_DEFAULT_FILTERS)
            .build()
            .map_err(|err| InputError::BackendInit(err.to_string()))?;
        let mut gamepad_infos = BTreeMap::new();
        for (gid, gp) in gilrs.gamepads() {
            let id = GamepadId(usize::from(gid) as u32);
            let mut info = GamepadInfo::new(id, gp.name(), gp.vendor_id(), gp.product_id());
            info.connected = gp.is_connected();
            gamepad_infos.insert(id, info);
        }
        Ok(Self {
            gilrs,
            gamepad_infos,
            active_rumbles: BTreeMap::new(),
            next_handle: 0,
            default_filters_disabled: !Self::WITH_DEFAULT_FILTERS,
        })
    }

    #[must_use]
    pub fn try_new_or_null() -> Box<dyn GamepadBackend> {
        match Self::new() {
            Ok(backend) => Box::new(backend),
            Err(_) => Box::new(NullGamepadBackend::new()),
        }
    }
}

#[cfg(feature = "gamepad")]
impl GamepadBackend for GilrsBackend {
    fn poll_events(&mut self, out: &mut Vec<RawInputEvent>) -> usize {
        let start_len = out.len();
        while let Some(ev) = self.gilrs.next_event() {
            let id = GamepadId(usize::from(ev.id) as u32);
            match ev.event {
                gilrs::EventType::Connected => {
                    let gp = self.gilrs.gamepad(ev.id);
                    let info = GamepadInfo::new(id, gp.name(), gp.vendor_id(), gp.product_id());
                    self.gamepad_infos.insert(id, info);
                    out.push(RawInputEvent::GamepadConnected { id });
                }
                gilrs::EventType::Disconnected => {
                    if let Some(info) = self.gamepad_infos.get_mut(&id) {
                        info.connected = false;
                    }
                    self.on_gamepad_disconnected(id);
                    out.push(RawInputEvent::GamepadDisconnected { id });
                }
                gilrs::EventType::ButtonPressed(button, _) => {
                    if let Some(mapped) = map_gilrs_button(button) {
                        out.push(RawInputEvent::GamepadButton {
                            id,
                            button: mapped,
                            pressed: true,
                        });
                    }
                }
                gilrs::EventType::ButtonReleased(button, _) => {
                    if let Some(mapped) = map_gilrs_button(button) {
                        out.push(RawInputEvent::GamepadButton {
                            id,
                            button: mapped,
                            pressed: false,
                        });
                    }
                }
                gilrs::EventType::AxisChanged(axis, value, _) => {
                    if let Some(mapped) = map_gilrs_axis(axis) {
                        out.push(RawInputEvent::GamepadAxis {
                            id,
                            axis: mapped,
                            value,
                        });
                    }
                }
                gilrs::EventType::ForceFeedbackEffectCompleted => {}
                _ => {}
            }
        }
        out.len().saturating_sub(start_len)
    }

    fn play_rumble(
        &mut self,
        gamepad: GamepadId,
        spec: RumbleSpec,
    ) -> Result<RumbleHandle, InputError> {
        let Some((gid, _)) = self
            .gilrs
            .gamepads()
            .find(|(id, _)| usize::from(*id) as u32 == gamepad.0)
        else {
            return Err(InputError::RumbleFailed(format!(
                "gamepad {} not connected",
                gamepad.0
            )));
        };

        let duration = gilrs::ff::Ticks::from_ms(spec.duration_ms);
        let strong_mag = (spec.strong_magnitude.clamp(0.0, 1.0) * f32::from(u16::MAX)) as u16;
        let weak_mag = (spec.weak_magnitude.clamp(0.0, 1.0) * f32::from(u16::MAX)) as u16;

        let strong = gilrs::ff::BaseEffect {
            kind: gilrs::ff::BaseEffectType::Strong {
                magnitude: strong_mag,
            },
            scheduling: gilrs::ff::Replay {
                play_for: duration,
                ..Default::default()
            },
            ..Default::default()
        };
        let weak = gilrs::ff::BaseEffect {
            kind: gilrs::ff::BaseEffectType::Weak {
                magnitude: weak_mag,
            },
            scheduling: gilrs::ff::Replay {
                play_for: duration,
                ..Default::default()
            },
            ..Default::default()
        };

        let effect = gilrs::ff::EffectBuilder::new()
            .add_effect(strong)
            .add_effect(weak)
            .repeat(gilrs::ff::Repeat::For(duration))
            .gamepads(&[gid])
            .finish(&mut self.gilrs)
            .map_err(|err| InputError::RumbleFailed(err.to_string()))?;

        effect
            .play()
            .map_err(|err| InputError::RumbleFailed(err.to_string()))?;

        self.next_handle = self.next_handle.saturating_add(1);
        let handle = RumbleHandle(self.next_handle);
        self.active_rumbles.insert(handle, (gamepad, effect));
        Ok(handle)
    }

    fn stop_rumble(&mut self, handle: RumbleHandle) {
        if let Some((_, effect)) = self.active_rumbles.remove(&handle) {
            let _ = effect.stop();
        }
    }

    fn stop_all_rumbles(&mut self) {
        for (_, effect) in std::mem::take(&mut self.active_rumbles).into_values() {
            let _ = effect.stop();
        }
    }

    fn active_rumble_count(&self) -> usize {
        self.active_rumbles.len()
    }

    fn backend_name(&self) -> &'static str {
        "gilrs"
    }

    fn default_filters_disabled(&self) -> bool {
        self.default_filters_disabled
    }

    fn gamepad_info(&self, id: GamepadId) -> Option<GamepadInfo> {
        self.gamepad_infos.get(&id).cloned()
    }

    fn visit_gamepad_info(&self, id: GamepadId, visitor: &mut dyn FnMut(&GamepadInfo)) {
        if let Some(info) = self.gamepad_infos.get(&id) {
            visitor(info);
        }
    }

    fn connected_gamepads(&self) -> Vec<GamepadInfo> {
        self.gamepad_infos
            .values()
            .filter(|info| info.connected)
            .cloned()
            .collect()
    }

    fn visit_connected_gamepads(&self, visitor: &mut dyn FnMut(&GamepadInfo)) {
        for info in self.gamepad_infos.values() {
            if info.connected {
                visitor(info);
            }
        }
    }

    fn on_gamepad_disconnected(&mut self, id: GamepadId) {
        self.active_rumbles.retain(|_, (gid, effect)| {
            if *gid == id {
                let _ = effect.stop();
                false
            } else {
                true
            }
        });
    }
}

#[cfg(feature = "gamepad")]
fn map_gilrs_button(button: gilrs::Button) -> Option<GamepadButton> {
    match button {
        gilrs::Button::South => Some(GamepadButton::South),
        gilrs::Button::East => Some(GamepadButton::East),
        gilrs::Button::North => Some(GamepadButton::North),
        gilrs::Button::West => Some(GamepadButton::West),
        gilrs::Button::LeftTrigger => Some(GamepadButton::LeftBumper),
        gilrs::Button::RightTrigger => Some(GamepadButton::RightBumper),
        gilrs::Button::LeftTrigger2 => Some(GamepadButton::LeftTrigger),
        gilrs::Button::RightTrigger2 => Some(GamepadButton::RightTrigger),
        gilrs::Button::Select => Some(GamepadButton::Select),
        gilrs::Button::Start => Some(GamepadButton::Start),
        gilrs::Button::Mode => Some(GamepadButton::Mode),
        gilrs::Button::LeftThumb => Some(GamepadButton::LeftThumb),
        gilrs::Button::RightThumb => Some(GamepadButton::RightThumb),
        gilrs::Button::DPadUp => Some(GamepadButton::DPadUp),
        gilrs::Button::DPadDown => Some(GamepadButton::DPadDown),
        gilrs::Button::DPadLeft => Some(GamepadButton::DPadLeft),
        gilrs::Button::DPadRight => Some(GamepadButton::DPadRight),
        _ => None,
    }
}

#[cfg(feature = "gamepad")]
fn map_gilrs_axis(axis: gilrs::Axis) -> Option<GamepadAxis> {
    match axis {
        gilrs::Axis::LeftStickX => Some(GamepadAxis::LeftStickX),
        gilrs::Axis::LeftStickY => Some(GamepadAxis::LeftStickY),
        gilrs::Axis::RightStickX => Some(GamepadAxis::RightStickX),
        gilrs::Axis::RightStickY => Some(GamepadAxis::RightStickY),
        gilrs::Axis::LeftZ => Some(GamepadAxis::LeftTrigger),
        gilrs::Axis::RightZ => Some(GamepadAxis::RightTrigger),
        gilrs::Axis::DPadX => Some(GamepadAxis::DPadX),
        gilrs::Axis::DPadY => Some(GamepadAxis::DPadY),
        _ => None,
    }
}
