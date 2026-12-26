//! Hit-test pass-through arbitration and `swallowed_until_released` input leak prevention.
//!
//! Ensures transparent HUD root containers default to [`HitTest::Ignore`] so clicks pass through
//! to the 3D viewport, while interactive HUD controls (`HitTest::Hit`) and blocking modals capture
//! input and swallow dismissal keys until physically released.

use std::collections::BTreeSet;

use unbound_app::{AppKey, FocusScope, PointerButton, ScopeId, ViewBuilder};
use unbound_engine_core::{DeterministicHasher, Vec2};
use unbound_widgets::{
    HitTest, ViewportId, ViewportOverlayRegion, ViewportPointerAction, ViewportPointerOutcome,
    ViewportWheelOutcome,
};

use crate::stack::{UiInputSourceKind, UiScreenStack};

/// Deterministic key/button token tracked by `swallowed_until_released`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SwallowKey {
    /// Keyboard key represented by a deterministic discriminant tag.
    Key(u64),
    /// Mouse / pointer button.
    Pointer(u8),
    /// Gamepad button index.
    GamepadButton(u16),
    /// Abstract logical action identifier.
    LogicalAction(u64),
}

impl SwallowKey {
    /// Constructs a [`SwallowKey`] from an `unbound-app` [`PointerButton`].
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

    /// Constructs a deterministic [`SwallowKey`] from an `unbound-app` [`AppKey`].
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

/// Routing verdict produced by [`UiInputArbiter`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum InputRouteTarget {
    /// Consumed by UI (optionally identifying the hit overlay node ID).
    Ui { node_id: Option<u64> },
    /// Passed through to the 3D viewport / gameplay layer.
    Game,
    /// Suppressed because the key or button is locked under `swallowed_until_released`.
    Swallowed,
}

/// Transparent HUD root container contract.
///
/// Defaults to [`HitTest::Ignore`] so non-interactive HUD background space never steals clicks
/// from the 3D scene.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct HudRootContainer {
    /// Root container node identifier.
    pub node_id: u64,
    /// Hit-testing policy (defaults to [`HitTest::Ignore`]).
    pub hit_test: HitTest,
}

impl Default for HudRootContainer {
    fn default() -> Self {
        Self::new(0)
    }
}

impl HudRootContainer {
    /// Creates a transparent HUD root container defaulting to [`HitTest::Ignore`].
    #[must_use]
    pub const fn new(node_id: u64) -> Self {
        Self {
            node_id,
            hit_test: HitTest::Ignore,
        }
    }

    /// Overrides the hit-testing policy of the HUD root container.
    #[must_use]
    pub const fn with_hit_test(mut self, hit_test: HitTest) -> Self {
        self.hit_test = hit_test;
        self
    }
}

/// Captured PIE snapshot of [`UiInputArbiter`].
///
/// Restoring this snapshot restores the HUD root contract and unconditionally clears
/// `swallowed_until_released` so no locked key can leak across PIE exit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct UiInputArbiterSnapshot {
    hud_root: HudRootContainer,
}

impl UiInputArbiterSnapshot {
    /// Returns the captured HUD root container contract.
    #[must_use]
    pub const fn hud_root(&self) -> HudRootContainer {
        self.hud_root
    }
}

/// Deterministic UI vs. gameplay input pass-through arbiter with `swallowed_until_released`.
#[derive(Debug, Clone)]
pub struct UiInputArbiter {
    hud_root: HudRootContainer,
    swallowed_until_released: BTreeSet<SwallowKey>,
}

impl Default for UiInputArbiter {
    fn default() -> Self {
        Self::new()
    }
}

impl UiInputArbiter {
    /// Creates a [`UiInputArbiter`] with a transparent [`HitTest::Ignore`] HUD root.
    #[must_use]
    pub fn new() -> Self {
        Self {
            hud_root: HudRootContainer::default(),
            swallowed_until_released: BTreeSet::new(),
        }
    }

    /// Returns the configured HUD root container contract.
    #[must_use]
    pub const fn hud_root(&self) -> HudRootContainer {
        self.hud_root
    }

    /// Replaces the HUD root container contract.
    pub fn set_hud_root(&mut self, hud_root: HudRootContainer) {
        self.hud_root = hud_root;
    }

    /// Marks `key` as swallowed until its physical release event is observed.
    ///
    /// Call this when a key or button dismisses a menu/modal so the same press cannot leak
    /// into gameplay on the current or subsequent frames.
    pub fn swallow_until_released(&mut self, key: SwallowKey) {
        self.swallowed_until_released.insert(key);
    }

    /// Returns `true` if `key` is currently locked by `swallowed_until_released`.
    #[must_use]
    pub fn is_swallowed(&self, key: SwallowKey) -> bool {
        self.swallowed_until_released.contains(&key)
    }

    /// Returns the number of keys currently swallowed.
    #[must_use]
    pub fn swallowed_count(&self) -> usize {
        self.swallowed_until_released.len()
    }

    /// Clears all swallowed key locks (e.g. on PIE reset or window focus loss).
    pub fn clear_swallowed(&mut self) {
        self.swallowed_until_released.clear();
    }

    /// Captures a deterministic PIE snapshot of the arbiter configuration.
    #[must_use]
    pub const fn capture_pie_snapshot(&self) -> UiInputArbiterSnapshot {
        UiInputArbiterSnapshot {
            hud_root: self.hud_root,
        }
    }

    /// Clears all transient `swallowed_until_released` locks for PIE enter/exit.
    pub fn reset_pie_state(&mut self) {
        self.clear_swallowed();
    }

    /// Restores the HUD root contract from a PIE snapshot and unconditionally clears
    /// `swallowed_until_released` so no held-key lock survives PIE exit.
    pub fn restore_pie_snapshot(&mut self, snapshot: &UiInputArbiterSnapshot) {
        self.hud_root = snapshot.hud_root;
        self.clear_swallowed();
    }

    /// Computes a deterministic 64-bit state hash for headless replay and PIE verification.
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

    /// Arbitrates a pointer event at `pos` against overlay hit regions and the UI stack.
    ///
    /// Regions with [`HitTest::Ignore`] are transparent and skipped. Interactive regions with
    /// [`HitTest::Hit`] are tested in descending `(z, node_id)` order.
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
            if self.swallowed_until_released.contains(&key) {
                if !pressed {
                    self.swallowed_until_released.remove(&key);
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

    /// Arbitrates a digital keyboard, gamepad, or logical action press/release event.
    pub fn route_digital(
        &mut self,
        key: SwallowKey,
        pressed: bool,
        is_gamepad: bool,
        stack: &UiScreenStack,
    ) -> InputRouteTarget {
        if self.swallowed_until_released.contains(&key) {
            if !pressed {
                self.swallowed_until_released.remove(&key);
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

    /// 仲裁指针事件并在事件被 UI 消费且未被吞噬时同步 `stack` 的活跃输入源为 [`UiInputSourceKind::Mouse`]。
    ///
    /// 优先级契约：`Swallowed` > 顶层交互 HUD 区域 (`HitTest::Hit`) > 阻断模态层 (`block_pointer_to_game`) > `Game`。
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

    /// 仲裁数字键/手柄按键事件并在按键按下且未被吞噬、被 UI 消费时同步 `stack` 的活跃输入源。
    ///
    /// 优先级契约：`Swallowed` > 阻断模态层 (`block_keyboard_to_game` / `block_gamepad_to_game`) > `Game`。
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

    /// 在单帧同时存在键鼠、手柄或触摸信号时，按确定性优先级与滞回策略裁决活跃 [`UiInputSourceKind`]。
    ///
    /// 优先级契约：
    /// 1. 显式离散按键/点击（键盘、手柄按键、鼠标点击、触摸）优先于连续摇杆与被动指针移动；
    ///    若当前活跃输入源本身也在本帧触发了离散输入，则保持当前源不闪烁（滞回），
    ///    否则按 `Keyboard > Gamepad > Mouse > Touch` 确定性决胜。
    /// 2. 活跃手柄摇杆（超过死区）优先于被动指针微动，防止手柄导航时鼠标误碰隐藏焦点框。
    /// 3. 仅存在被动指针移动时切回 `Mouse`；无任何信号时维持 `current`。
    #[must_use]
    pub fn resolve_input_source(
        &self,
        current: UiInputSourceKind,
        signals: FrameInputSignals,
    ) -> UiInputSourceKind {
        let discrete_sources = [
            (signals.keyboard_discrete, UiInputSourceKind::Keyboard),
            (signals.gamepad_discrete, UiInputSourceKind::Gamepad),
            (signals.pointer_button_pressed, UiInputSourceKind::Mouse),
            (signals.touch_active, UiInputSourceKind::Touch),
        ];
        if discrete_sources
            .iter()
            .any(|&(active, kind)| active && kind == current)
        {
            return current;
        }
        for (active, kind) in discrete_sources {
            if active {
                return kind;
            }
        }
        if signals.gamepad_axis_active {
            return UiInputSourceKind::Gamepad;
        }
        if signals.pointer_moved {
            return UiInputSourceKind::Mouse;
        }
        current
    }
}

/// 单帧多设备输入活跃信号，供 [`UiInputArbiter::resolve_input_source`] 做确定性优先级裁决。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct FrameInputSignals {
    /// 本帧是否触发了键盘离散按键。
    pub keyboard_discrete: bool,
    /// 本帧是否触发了手柄离散按键。
    pub gamepad_discrete: bool,
    /// 本帧是否触发了鼠标/指针按键按下。
    pub pointer_button_pressed: bool,
    /// 本帧手柄摇杆是否超过有效死区。
    pub gamepad_axis_active: bool,
    /// 本帧是否发生被动鼠标指针移动。
    pub pointer_moved: bool,
    /// 本帧是否存在直接触摸输入。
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

/// 嵌入 `DesktopApp` 窗口（如内置编辑器）中的游戏 / PIE 视口局部输入直通域控制器。
///
/// 通过绑定 `unbound-app` 的 [`FocusScope::with_input_passthrough`] 与
/// [`ViewBuilder::input_passthrough_scope`]，并与 `ViewportInputArbiter` 的指针/滚轮仲裁结果协同，
/// 在不修改整窗 `HostCapabilities`（整窗始终维持 `HostProfile::DesktopApp`）的前提下，
/// 使焦点或指针落入 PIE 游戏视口时局部套用 `BareSurface` 输入直通规则，离开视口即无损恢复桌面交互。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ViewportPassthroughScope {
    scope_id: ScopeId,
    enabled: bool,
    viewport_focused: bool,
    pointer_in_viewport: bool,
}

impl ViewportPassthroughScope {
    /// 视口局部输入直通作用域派生域分离掩码，避免与普通焦点节点 ID 冲突。
    const SCOPE_ID_DOMAIN_TAG: u64 = 0x5049_4500_0000_0000;

    /// 使用显式 [`ScopeId`] 构造默认处于未激活态的视口局部输入直通域控制器。
    #[must_use]
    pub const fn new(scope_id: ScopeId) -> Self {
        Self {
            scope_id,
            enabled: false,
            viewport_focused: false,
            pointer_in_viewport: false,
        }
    }

    /// 由强类型 [`ViewportId`] 确定性派生对应的视口局部输入直通域控制器。
    #[must_use]
    pub const fn from_viewport_id(viewport_id: ViewportId) -> Self {
        let raw = Self::SCOPE_ID_DOMAIN_TAG ^ viewport_id.raw();
        let non_zero = if raw == 0 { 1 } else { raw };
        Self::new(ScopeId::from_raw(non_zero))
    }

    /// 返回该视口绑定的稳定 [`ScopeId`]。
    #[must_use]
    pub const fn scope_id(&self) -> ScopeId {
        self.scope_id
    }

    /// 返回当前是否已启用 PIE 局部输入直通域标记。
    #[must_use]
    pub const fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// 切换局部输入直通域标记；关闭时同步清空瞬态视口焦点与指针命中状态，避免跨 PIE 泄漏。
    pub fn set_enabled(&mut self, enabled: bool) {
        self.enabled = enabled;
        if !enabled {
            self.viewport_focused = false;
            self.pointer_in_viewport = false;
        }
    }

    /// 返回键盘焦点当前是否位于视口内。
    #[must_use]
    pub const fn is_viewport_focused(&self) -> bool {
        self.viewport_focused
    }

    /// 更新视口键盘焦点状态。
    pub fn set_viewport_focused(&mut self, focused: bool) {
        self.viewport_focused = focused;
    }

    /// 返回指针当前是否命中视口且未被遮挡覆盖层拦截。
    #[must_use]
    pub const fn is_pointer_in_viewport(&self) -> bool {
        self.pointer_in_viewport
    }

    /// 更新指针是否在视口内的状态。
    pub fn set_pointer_in_viewport(&mut self, in_viewport: bool) {
        self.pointer_in_viewport = in_viewport;
    }

    /// 返回当前是否正在对视口生效 `BareSurface` 局部输入直通规则。
    #[must_use]
    pub const fn is_passthrough_active(&self) -> bool {
        self.enabled && (self.viewport_focused || self.pointer_in_viewport)
    }

    /// 消费 `ViewportInputArbiter::route_pointer` 的仲裁结果，同步视口指针与焦点直通态。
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

    /// 消费 `ViewportInputArbiter::route_wheel` 的仲裁结果，同步视口指针直通态。
    pub fn sync_from_wheel_outcome(&mut self, outcome: ViewportWheelOutcome) -> bool {
        self.pointer_in_viewport =
            matches!(outcome, ViewportWheelOutcome::DeliveredToViewport { .. });
        self.is_passthrough_active()
    }

    /// 构造与当前状态一致的 `unbound-app` [`FocusScope`] 声明。
    #[must_use]
    pub const fn focus_scope(&self) -> FocusScope {
        FocusScope::new(self.scope_id).with_input_passthrough(self.enabled)
    }

    /// 将视口 UI 子树挂载到 [`ViewBuilder`]：启用直通时使用 `input_passthrough_scope`，
    /// 关闭时回落为普通 `focus_scope`，始终不修改外层窗口的 `HostCapabilities`。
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

    /// 退出 PIE 或重置运行时状态时彻底清空直通开关与焦点/指针瞬态状态。
    pub fn reset_pie_state(&mut self) {
        self.enabled = false;
        self.viewport_focused = false;
        self.pointer_in_viewport = false;
    }
}
