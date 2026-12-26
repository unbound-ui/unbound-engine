use unbound_app::{AppKey, FocusScope, PointerButton, ScopeId, ViewBuilder};
use unbound_engine_core::{DeterministicHasher, TimeMachineError, Vec2};
use unbound_widgets::{
    HitTest, ViewportId, ViewportOverlayRegion, ViewportPointerAction, ViewportPointerOutcome,
    ViewportWheelOutcome,
};

use crate::stack::{UiInputSourceKind, UiScreenStack};
use crate::time_machine::{BinReader, BinWriter};

const MAX_SWALLOWED_KEYS: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SwallowKey {
    Key(u64),
    Pointer(u8),
    GamepadButton(u16),
    LogicalAction(u64),
}

impl SwallowKey {
    #[must_use]
    pub const fn from_pointer_button(button: PointerButton) -> Self {
        let code = match button {
            PointerButton::Left => 0,
            PointerButton::Right => 1,
            PointerButton::Middle => 2,
            PointerButton::Back => 3,
            PointerButton::Forward => 4,
        };
        Self::Pointer(code)
    }

    #[must_use]
    pub fn from_app_key(key: AppKey) -> Self {
        let code = match key {
            AppKey::Character(ch) => 0x0001_0000_0000_0000u64 | u64::from(ch as u32),
            AppKey::Enter => 1,
            AppKey::Escape => 2,
            AppKey::Space => 3,
            AppKey::Tab => 4,
            AppKey::Backspace => 5,
            AppKey::Delete => 6,
            AppKey::Up => 7,
            AppKey::Down => 8,
            AppKey::Left => 9,
            AppKey::Right => 10,
            AppKey::Home => 11,
            AppKey::End => 12,
            AppKey::PageUp => 13,
            AppKey::PageDown => 14,
            _ => 0xFFFF_0000_0000_0000u64,
        };
        Self::Key(code)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum InputRouteTarget {
    Ui { node_id: Option<u64> },
    Game,
    Swallowed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct HudRootContainer {
    pub node_id: u64,
    pub hit_test: HitTest,
}

impl Default for HudRootContainer {
    fn default() -> Self {
        Self::new(0)
    }
}

impl HudRootContainer {
    #[must_use]
    pub const fn new(node_id: u64) -> Self {
        Self {
            node_id,
            hit_test: HitTest::Ignore,
        }
    }

    #[must_use]
    pub const fn with_hit_test(mut self, hit_test: HitTest) -> Self {
        self.hit_test = hit_test;
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct UiInputArbiterSnapshot {
    hud_root: HudRootContainer,
}

impl UiInputArbiterSnapshot {
    #[must_use]
    pub const fn hud_root(&self) -> HudRootContainer {
        self.hud_root
    }
}

#[derive(Debug, Clone)]
pub struct UiInputArbiter {
    hud_root: HudRootContainer,
    swallowed_until_released: Vec<SwallowKey>,
}

impl Default for UiInputArbiter {
    fn default() -> Self {
        Self::new()
    }
}

impl UiInputArbiter {
    #[must_use]
    pub fn new() -> Self {
        Self {
            hud_root: HudRootContainer::default(),
            swallowed_until_released: Vec::new(),
        }
    }

    #[must_use]
    pub const fn hud_root(&self) -> HudRootContainer {
        self.hud_root
    }

    pub fn set_hud_root(&mut self, hud_root: HudRootContainer) {
        self.hud_root = hud_root;
    }

    pub fn swallow_until_released(&mut self, key: SwallowKey) {
        if let Err(idx) = self.swallowed_until_released.binary_search(&key) {
            self.swallowed_until_released.insert(idx, key);
        }
    }

    #[must_use]
    pub fn is_swallowed(&self, key: SwallowKey) -> bool {
        self.swallowed_until_released.binary_search(&key).is_ok()
    }

    #[must_use]
    pub fn swallowed_count(&self) -> usize {
        self.swallowed_until_released.len()
    }

    pub fn clear_swallowed(&mut self) {
        self.swallowed_until_released.clear();
    }

    #[must_use]
    pub const fn capture_pie_snapshot(&self) -> UiInputArbiterSnapshot {
        UiInputArbiterSnapshot {
            hud_root: self.hud_root,
        }
    }

    pub fn reset_pie_state(&mut self) {
        self.clear_swallowed();
    }

    pub fn restore_pie_snapshot(&mut self, snapshot: &UiInputArbiterSnapshot) {
        self.hud_root = snapshot.hud_root;
        self.clear_swallowed();
    }

    #[must_use]
    pub fn state_hash(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        hasher.write_u64(self.hud_root.node_id);
        hasher.write_u64(u64::from(self.hud_root.hit_test == HitTest::Hit));
        hasher.write_u64(self.swallowed_until_released.len() as u64);
        for key in &self.swallowed_until_released {
            match *key {
                SwallowKey::Key(code) => {
                    hasher.write_u64(1);
                    hasher.write_u64(code);
                }
                SwallowKey::Pointer(code) => {
                    hasher.write_u64(2);
                    hasher.write_u64(u64::from(code));
                }
                SwallowKey::GamepadButton(code) => {
                    hasher.write_u64(3);
                    hasher.write_u64(u64::from(code));
                }
                SwallowKey::LogicalAction(code) => {
                    hasher.write_u64(4);
                    hasher.write_u64(code);
                }
            }
        }
        hasher.finish()
    }

    pub(crate) fn encode_binary(&self, writer: &mut BinWriter) {
        writer.write_u64(self.hud_root.node_id);
        writer.write_u8(match self.hud_root.hit_test {
            HitTest::Ignore => 0,
            HitTest::Hit => 1,
        });
        writer.write_len(self.swallowed_until_released.len());
        for key in &self.swallowed_until_released {
            match *key {
                SwallowKey::Key(code) => {
                    writer.write_u8(1);
                    writer.write_u64(code);
                }
                SwallowKey::Pointer(code) => {
                    writer.write_u8(2);
                    writer.write_u8(code);
                }
                SwallowKey::GamepadButton(code) => {
                    writer.write_u8(3);
                    writer.write_u16(code);
                }
                SwallowKey::LogicalAction(code) => {
                    writer.write_u8(4);
                    writer.write_u64(code);
                }
            }
        }
    }

    pub(crate) fn decode_binary(reader: &mut BinReader<'_>) -> Result<Self, TimeMachineError> {
        let node_id = reader.read_u64()?;
        let hit_test = match reader.read_u8()? {
            0 => HitTest::Ignore,
            1 => HitTest::Hit,
            other => return Err(reader.err(format!("invalid HitTest tag: {other}"))),
        };
        let count = reader.read_len(MAX_SWALLOWED_KEYS, "swallowed_keys")?;
        let mut swallowed_until_released = Vec::with_capacity(count);
        for _ in 0..count {
            let key = match reader.read_u8()? {
                1 => SwallowKey::Key(reader.read_u64()?),
                2 => SwallowKey::Pointer(reader.read_u8()?),
                3 => SwallowKey::GamepadButton(reader.read_u16()?),
                4 => SwallowKey::LogicalAction(reader.read_u64()?),
                other => return Err(reader.err(format!("invalid SwallowKey tag: {other}"))),
            };
            swallowed_until_released.push(key);
        }
        swallowed_until_released.sort_unstable();
        swallowed_until_released.dedup();
        Ok(Self {
            hud_root: HudRootContainer { node_id, hit_test },
            swallowed_until_released,
        })
    }

    pub fn route_pointer(
        &mut self,
        pos: Vec2,
        button: Option<PointerButton>,
        pressed: bool,
        stack: &UiScreenStack,
        overlays: &[ViewportOverlayRegion],
    ) -> InputRouteTarget {
        if let Some(btn) = button {
            let key = SwallowKey::from_pointer_button(btn);
            if let Ok(idx) = self.swallowed_until_released.binary_search(&key) {
                if !pressed {
                    self.swallowed_until_released.remove(idx);
                }
                return InputRouteTarget::Swallowed;
            }
        }

        if let Some(hit_node) = pick_topmost_overlay(pos, overlays) {
            return InputRouteTarget::Ui {
                node_id: Some(hit_node),
            };
        }

        if stack.active_input_config().block_pointer_to_game
            || self.hud_root.hit_test == HitTest::Hit
        {
            return InputRouteTarget::Ui { node_id: None };
        }

        InputRouteTarget::Game
    }

    pub fn route_digital(
        &mut self,
        key: SwallowKey,
        pressed: bool,
        is_gamepad: bool,
        stack: &UiScreenStack,
    ) -> InputRouteTarget {
        if let Ok(idx) = self.swallowed_until_released.binary_search(&key) {
            if !pressed {
                self.swallowed_until_released.remove(idx);
            }
            return InputRouteTarget::Swallowed;
        }

        let cfg = stack.active_input_config();
        let blocked = if is_gamepad {
            cfg.block_gamepad_to_game
        } else {
            cfg.block_keyboard_to_game
        };
        if blocked {
            InputRouteTarget::Ui { node_id: None }
        } else {
            InputRouteTarget::Game
        }
    }

    pub fn route_pointer_and_sync(
        &mut self,
        pos: Vec2,
        button: Option<PointerButton>,
        pressed: bool,
        stack: &mut UiScreenStack,
        overlays: &[ViewportOverlayRegion],
    ) -> InputRouteTarget {
        let target = self.route_pointer(pos, button, pressed, stack, overlays);
        if matches!(target, InputRouteTarget::Ui { .. }) && (button.is_some() && pressed) {
            stack.set_input_source(UiInputSourceKind::Mouse);
        }
        target
    }

    pub fn route_digital_and_sync(
        &mut self,
        key: SwallowKey,
        pressed: bool,
        is_gamepad: bool,
        stack: &mut UiScreenStack,
    ) -> InputRouteTarget {
        let target = self.route_digital(key, pressed, is_gamepad, stack);
        if matches!(target, InputRouteTarget::Ui { .. }) && pressed {
            let source = if is_gamepad {
                UiInputSourceKind::Gamepad
            } else {
                UiInputSourceKind::Keyboard
            };
            stack.set_input_source(source);
        }
        target
    }

    #[must_use]
    pub fn resolve_input_source(
        &self,
        current: UiInputSourceKind,
        signals: FrameInputSignals,
    ) -> UiInputSourceKind {
        let current_discrete_active = (signals.keyboard_discrete
            && matches!(
                current,
                UiInputSourceKind::Keyboard | UiInputSourceKind::KeyboardMouse
            ))
            || (signals.gamepad_discrete && current.is_gamepad())
            || (signals.pointer_button_pressed && current == UiInputSourceKind::Mouse)
            || (signals.touch_active && current == UiInputSourceKind::Touch);
        if current_discrete_active {
            return current;
        }
        let discrete_sources = [
            (signals.keyboard_discrete, UiInputSourceKind::Keyboard),
            (signals.gamepad_discrete, UiInputSourceKind::Gamepad),
            (signals.pointer_button_pressed, UiInputSourceKind::Mouse),
            (signals.touch_active, UiInputSourceKind::Touch),
        ];
        for (active, kind) in discrete_sources {
            if active {
                return kind;
            }
        }
        if signals.gamepad_axis_active {
            return if current.is_gamepad() {
                current
            } else {
                UiInputSourceKind::Gamepad
            };
        }
        if signals.pointer_moved {
            return UiInputSourceKind::Mouse;
        }
        current
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct FrameInputSignals {
    pub keyboard_discrete: bool,
    pub gamepad_discrete: bool,
    pub pointer_button_pressed: bool,
    pub gamepad_axis_active: bool,
    pub pointer_moved: bool,
    pub touch_active: bool,
}

fn pick_topmost_overlay(pos: Vec2, overlays: &[ViewportOverlayRegion]) -> Option<u64> {
    if !pos.is_finite() {
        return None;
    }
    let mut best: Option<(u32, u64)> = None;
    for region in overlays {
        if region.hit_test == HitTest::Ignore {
            continue;
        }
        let min_x = region.rect.origin.x;
        let min_y = region.rect.origin.y;
        let width = region.rect.size.x;
        let height = region.rect.size.y;
        if !min_x.is_finite()
            || !min_y.is_finite()
            || !width.is_finite()
            || !height.is_finite()
            || width <= 0.0
            || height <= 0.0
        {
            continue;
        }
        let max_x = min_x + width;
        let max_y = min_y + height;
        if !max_x.is_finite() || !max_y.is_finite() {
            continue;
        }
        if pos.x >= min_x && pos.x <= max_x && pos.y >= min_y && pos.y <= max_y {
            let candidate = (region.z, region.node_id);
            if best.is_none_or(|cur| candidate > cur) {
                best = Some(candidate);
            }
        }
    }
    best.map(|(_, node_id)| node_id)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ViewportPassthroughScope {
    scope_id: ScopeId,
    enabled: bool,
    viewport_focused: bool,
    pointer_in_viewport: bool,
}

impl ViewportPassthroughScope {
    const SCOPE_ID_DOMAIN_TAG: u64 = 0x5049_4500_0000_0000;

    #[must_use]
    pub const fn new(scope_id: ScopeId) -> Self {
        Self {
            scope_id,
            enabled: false,
            viewport_focused: false,
            pointer_in_viewport: false,
        }
    }

    #[must_use]
    pub const fn from_viewport_id(viewport_id: ViewportId) -> Self {
        let raw = Self::SCOPE_ID_DOMAIN_TAG ^ viewport_id.raw();
        let non_zero = if raw == 0 { 1 } else { raw };
        Self::new(ScopeId::from_raw(non_zero))
    }

    #[must_use]
    pub const fn scope_id(&self) -> ScopeId {
        self.scope_id
    }

    #[must_use]
    pub const fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub fn set_enabled(&mut self, enabled: bool) {
        self.enabled = enabled;
        if !enabled {
            self.viewport_focused = false;
            self.pointer_in_viewport = false;
        }
    }

    #[must_use]
    pub const fn is_viewport_focused(&self) -> bool {
        self.viewport_focused
    }

    pub fn set_viewport_focused(&mut self, focused: bool) {
        self.viewport_focused = focused;
    }

    #[must_use]
    pub const fn is_pointer_in_viewport(&self) -> bool {
        self.pointer_in_viewport
    }

    pub fn set_pointer_in_viewport(&mut self, in_viewport: bool) {
        self.pointer_in_viewport = in_viewport;
    }

    #[must_use]
    pub const fn is_passthrough_active(&self) -> bool {
        self.enabled && (self.viewport_focused || self.pointer_in_viewport)
    }

    pub fn sync_from_pointer_outcome(
        &mut self,
        action: ViewportPointerAction,
        outcome: ViewportPointerOutcome,
    ) -> bool {
        match outcome {
            ViewportPointerOutcome::DeliveredToViewport => {
                self.pointer_in_viewport = true;
                if matches!(action, ViewportPointerAction::Press) {
                    self.viewport_focused = true;
                }
            }
            ViewportPointerOutcome::SwallowedByOverlay { .. } | ViewportPointerOutcome::Ignored => {
                self.pointer_in_viewport = false;
                if matches!(
                    action,
                    ViewportPointerAction::Press | ViewportPointerAction::Cancel
                ) {
                    self.viewport_focused = false;
                }
            }
        }
        self.is_passthrough_active()
    }

    pub fn sync_from_wheel_outcome(&mut self, outcome: ViewportWheelOutcome) -> bool {
        self.pointer_in_viewport =
            matches!(outcome, ViewportWheelOutcome::DeliveredToViewport { .. });
        self.is_passthrough_active()
    }

    #[must_use]
    pub const fn focus_scope(&self) -> FocusScope {
        FocusScope::new(self.scope_id).with_input_passthrough(self.enabled)
    }

    pub fn mount_view_scope(
        &self,
        view: &mut ViewBuilder<'_>,
        build: impl FnOnce(&mut ViewBuilder<'_>),
    ) {
        if self.enabled {
            view.input_passthrough_scope(self.scope_id, build);
        } else {
            view.focus_scope(FocusScope::new(self.scope_id), build);
        }
    }

    pub fn reset_pie_state(&mut self) {
        self.enabled = false;
        self.viewport_focused = false;
        self.pointer_in_viewport = false;
    }
}
