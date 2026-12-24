//! Gamepad hardware backend abstraction, headless `NullGamepadBackend`, and optional `gilrs 0.11.2`.

use std::collections::BTreeMap;

use crate::error::InputError;
use crate::queue::RawInputEvent;
use crate::types::GamepadId;

#[cfg(feature = "gamepad")]
use crate::types::{GamepadAxis, GamepadButton};

/// Force-feedback rumble specification.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RumbleSpec {
    /// Low-frequency (heavy) motor intensity in `[0.0, 1.0]`.
    pub strong_magnitude: f32,
    /// High-frequency (light) motor intensity in `[0.0, 1.0]`.
    pub weak_magnitude: f32,
    /// Effect duration in milliseconds.
    pub duration_ms: u32,
}

impl RumbleSpec {
    /// Creates a clamped rumble specification.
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

/// Opaque handle to an active rumble effect kept alive by the backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RumbleHandle(pub u64);

/// Abstraction over hardware gamepad polling and force-feedback lifetime management.
pub trait GamepadBackend {
    /// Drains all queued gamepad events into `out` and returns the number of events pushed.
    fn poll_events(&mut self, out: &mut Vec<RawInputEvent>) -> usize;

    /// Plays a force-feedback rumble effect and retains its handle until stopped or completed.
    fn play_rumble(
        &mut self,
        gamepad: GamepadId,
        spec: RumbleSpec,
    ) -> Result<RumbleHandle, InputError>;

    /// Stops and drops a specific active rumble effect.
    fn stop_rumble(&mut self, handle: RumbleHandle);

    /// Stops and drops all active rumble effects (used on PIE exit/reset).
    fn stop_all_rumbles(&mut self);

    /// Returns the number of currently retained active rumble handles.
    fn active_rumble_count(&self) -> usize;

    /// Human-readable backend identifier.
    fn backend_name(&self) -> &'static str;

    /// Reports whether default hardware filters are explicitly disabled so engine deadzones apply.
    fn default_filters_disabled(&self) -> bool;
}

/// 100% pure Rust headless gamepad backend for deterministic tests and CI environments.
#[derive(Debug, Default)]
pub struct NullGamepadBackend {
    injected: Vec<RawInputEvent>,
    active_rumbles: BTreeMap<RumbleHandle, (GamepadId, RumbleSpec)>,
    next_handle: u64,
}

impl NullGamepadBackend {
    /// Creates a new headless `NullGamepadBackend`.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Injects a synthetic `RawInputEvent` that will be drained on the next `poll_events` call.
    pub fn inject_event(&mut self, event: RawInputEvent) {
        self.injected.push(event);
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
        self.next_handle = self.next_handle.saturating_add(1);
        let handle = RumbleHandle(self.next_handle);
        self.active_rumbles.insert(handle, (gamepad, spec));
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
}

/// Optional `gilrs 0.11.2` hardware gamepad backend isolated behind the `gamepad` feature.
#[cfg(feature = "gamepad")]
pub struct GilrsBackend {
    gilrs: gilrs::Gilrs,
    active_rumbles: BTreeMap<RumbleHandle, gilrs::ff::Effect>,
    next_handle: u64,
    default_filters_disabled: bool,
}

#[cfg(feature = "gamepad")]
impl GilrsBackend {
    /// Constant verifying `GilrsBuilder::with_default_filters(false)` is always applied.
    pub const WITH_DEFAULT_FILTERS: bool = false;

    /// Initializes `gilrs` with default filters explicitly disabled (`with_default_filters(false)`).
    pub fn new() -> Result<Self, InputError> {
        let gilrs = gilrs::GilrsBuilder::new()
            .with_default_filters(Self::WITH_DEFAULT_FILTERS)
            .build()
            .map_err(|err| InputError::BackendInit(err.to_string()))?;
        Ok(Self {
            gilrs,
            active_rumbles: BTreeMap::new(),
            next_handle: 0,
            default_filters_disabled: !Self::WITH_DEFAULT_FILTERS,
        })
    }

    /// Initializes `GilrsBackend` when hardware is available, otherwise falls back to
    /// `NullGamepadBackend` for headless CI and test environments.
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
                    out.push(RawInputEvent::GamepadConnected { id });
                }
                gilrs::EventType::Disconnected => {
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
        self.active_rumbles.insert(handle, effect);
        Ok(handle)
    }

    fn stop_rumble(&mut self, handle: RumbleHandle) {
        if let Some(effect) = self.active_rumbles.remove(&handle) {
            let _ = effect.stop();
        }
    }

    fn stop_all_rumbles(&mut self) {
        let handles: Vec<RumbleHandle> = self.active_rumbles.keys().copied().collect();
        for handle in handles {
            self.stop_rumble(handle);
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
