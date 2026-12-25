//! Declarative Screen / Popup / Modal UI stack with nested focus traps,
//! deterministic focus restoration, input-mode fallback, and input-source tracking.

use unbound_app::{FocusCause, FocusId, FocusTrapLevel, FocusVisualPolicy, ScopeId};
use unbound_engine_core::DeterministicHasher;

/// High-level input routing mode derived from the top of the UI screen stack.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum UiInputMode {
    /// Gameplay receives all input; no interactive modal or menu owns focus.
    #[default]
    Game,
    /// Gameplay and interactive UI overlays share input (subject to hit-test arbitration).
    GameAndUi,
    /// UI exclusively consumes input; gameplay input is blocked.
    UiOnly,
}

/// Active input device family driving UI focus rings, cursor visibility, and prompt icons.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum UiInputSourceKind {
    /// Keyboard navigation (shows focus ring, keyboard prompts).
    #[default]
    Keyboard,
    /// Mouse / pointer interaction (hides focus ring under auto policy).
    Mouse,
    /// Gamepad navigation (shows focus ring, gamepad glyph prompts).
    Gamepad,
    /// Direct touch input (hides focus ring under auto policy).
    Touch,
}

impl UiInputSourceKind {
    /// Returns `true` when focus rings should be visible under [`FocusVisualPolicy::Auto`].
    #[must_use]
    pub const fn shows_focus_ring(self) -> bool {
        matches!(self, Self::Keyboard | Self::Gamepad)
    }

    /// Returns `true` when the active input source is a gamepad.
    #[must_use]
    pub const fn is_gamepad(self) -> bool {
        matches!(self, Self::Gamepad)
    }

    /// Returns `true` when the active input source is pointer- or touch-based.
    #[must_use]
    pub const fn is_pointer(self) -> bool {
        matches!(self, Self::Mouse | Self::Touch)
    }

    /// Converts this source kind into the corresponding `unbound-ui` [`FocusCause`].
    #[must_use]
    pub const fn to_focus_cause(self) -> FocusCause {
        match self {
            Self::Keyboard => FocusCause::Keyboard,
            Self::Gamepad => FocusCause::Gamepad,
            Self::Mouse | Self::Touch => FocusCause::Pointer,
        }
    }
}

/// Semantic layer category inside [`UiScreenStack`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ScreenLayerKind {
    /// Full-screen or primary menu layer (e.g., title screen, pause menu, inventory).
    Screen,
    /// Lightweight contextual popup or popover (typically light-dismissible).
    Popup,
    /// Blocking modal dialog that traps focus and blocks underlying layers.
    Modal,
}

/// Stable deterministic identifier for a UI screen layer.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ScreenId(pub u64);

impl ScreenId {
    /// Creates a [`ScreenId`] from a raw `u64`.
    #[must_use]
    pub const fn new(raw: u64) -> Self {
        Self(raw)
    }

    /// Deterministically derives a [`ScreenId`] from a stable screen name.
    #[must_use]
    pub fn from_name(name: &str) -> Self {
        let mut hasher = DeterministicHasher::new();
        hasher.write_bytes(name.as_bytes());
        Self(hasher.finish())
    }

    /// Returns the underlying `u64` value.
    #[must_use]
    pub const fn raw(self) -> u64 {
        self.0
    }
}

/// Per-layer input blocking and gameplay pause declaration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct InputConfig {
    /// Resulting input mode while this layer is active.
    pub input_mode: UiInputMode,
    /// Whether pointer events not consumed by a widget are still blocked from gameplay.
    pub block_pointer_to_game: bool,
    /// Whether keyboard events are blocked from gameplay.
    pub block_keyboard_to_game: bool,
    /// Whether gamepad events are blocked from gameplay.
    pub block_gamepad_to_game: bool,
    /// Whether this layer requests pausing scaled simulation time (`time_scale = 0`).
    pub pauses_simulation: bool,
    /// Whether `Cancel` or outside click may dismiss this layer automatically.
    pub light_dismiss: bool,
}

impl Default for InputConfig {
    fn default() -> Self {
        Self::game()
    }
}

impl InputConfig {
    /// Pure gameplay mode: no UI input blocking.
    #[must_use]
    pub const fn game() -> Self {
        Self {
            input_mode: UiInputMode::Game,
            block_pointer_to_game: false,
            block_keyboard_to_game: false,
            block_gamepad_to_game: false,
            pauses_simulation: false,
            light_dismiss: false,
        }
    }

    /// Hybrid HUD / overlay mode: interactive UI controls capture hits while empty areas pass through.
    #[must_use]
    pub const fn game_and_ui() -> Self {
        Self {
            input_mode: UiInputMode::GameAndUi,
            block_pointer_to_game: false,
            block_keyboard_to_game: false,
            block_gamepad_to_game: false,
            pauses_simulation: false,
            light_dismiss: false,
        }
    }

    /// Light-dismissible popup configuration: traps UI navigation and allows quick dismissal.
    #[must_use]
    pub const fn popup() -> Self {
        Self {
            input_mode: UiInputMode::UiOnly,
            block_pointer_to_game: true,
            block_keyboard_to_game: true,
            block_gamepad_to_game: true,
            pauses_simulation: false,
            light_dismiss: true,
        }
    }

    /// Fullscreen menu screen configuration: blocks gameplay input and pauses simulation.
    #[must_use]
    pub const fn screen_menu(pauses_simulation: bool) -> Self {
        Self {
            input_mode: UiInputMode::UiOnly,
            block_pointer_to_game: true,
            block_keyboard_to_game: true,
            block_gamepad_to_game: true,
            pauses_simulation,
            light_dismiss: false,
        }
    }

    /// Blocking modal dialog configuration: strictly traps focus and blocks all gameplay input.
    #[must_use]
    pub const fn modal(pauses_simulation: bool) -> Self {
        Self {
            input_mode: UiInputMode::UiOnly,
            block_pointer_to_game: true,
            block_keyboard_to_game: true,
            block_gamepad_to_game: true,
            pauses_simulation,
            light_dismiss: false,
        }
    }
}

/// Focus trap contract attached to a screen, popup, or modal layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FocusTrapSpec {
    /// Scope owned by the layer.
    pub scope: ScopeId,
    /// Upstream `unbound-ui` trap enforcement level (`Modal` or `LightDismiss`).
    pub level: FocusTrapLevel,
    /// Preferred initial focus target when the layer becomes active.
    pub desired_focus_target: Option<FocusId>,
}

impl FocusTrapSpec {
    /// Constructs a modal focus trap specification.
    #[must_use]
    pub const fn modal(scope: ScopeId, desired_focus_target: Option<FocusId>) -> Self {
        Self {
            scope,
            level: FocusTrapLevel::Modal,
            desired_focus_target,
        }
    }

    /// Constructs a light-dismiss focus trap specification.
    #[must_use]
    pub const fn light_dismiss(scope: ScopeId, desired_focus_target: Option<FocusId>) -> Self {
        Self {
            scope,
            level: FocusTrapLevel::LightDismiss,
            desired_focus_target,
        }
    }
}

/// Declarative descriptor for a single layer pushed onto [`UiScreenStack`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScreenDescriptor {
    /// Unique identifier for this layer.
    pub id: ScreenId,
    /// Layer category (`Screen`, `Popup`, or `Modal`).
    pub kind: ScreenLayerKind,
    /// Input routing and blocking policy for this layer.
    pub input_config: InputConfig,
    /// Focus trap and desired focus target declaration.
    pub focus_trap: FocusTrapSpec,
    /// Ordered focusable targets owned by this layer's scope.
    pub focusable_targets: Vec<FocusId>,
}

impl ScreenDescriptor {
    /// Creates a new declarative [`ScreenDescriptor`].
    #[must_use]
    pub fn new(
        id: ScreenId,
        kind: ScreenLayerKind,
        input_config: InputConfig,
        focus_trap: FocusTrapSpec,
        focusable_targets: Vec<FocusId>,
    ) -> Self {
        Self {
            id,
            kind,
            input_config,
            focus_trap,
            focusable_targets,
        }
    }

    /// Convenience builder for a `Screen` layer.
    #[must_use]
    pub fn screen(
        id: ScreenId,
        scope: ScopeId,
        pauses_simulation: bool,
        desired_focus_target: Option<FocusId>,
        focusable_targets: Vec<FocusId>,
    ) -> Self {
        Self::new(
            id,
            ScreenLayerKind::Screen,
            InputConfig::screen_menu(pauses_simulation),
            FocusTrapSpec::modal(scope, desired_focus_target),
            focusable_targets,
        )
    }

    /// Convenience builder for a `Popup` layer with `LightDismiss` trap semantics.
    #[must_use]
    pub fn popup(
        id: ScreenId,
        scope: ScopeId,
        desired_focus_target: Option<FocusId>,
        focusable_targets: Vec<FocusId>,
    ) -> Self {
        Self::new(
            id,
            ScreenLayerKind::Popup,
            InputConfig::popup(),
            FocusTrapSpec::light_dismiss(scope, desired_focus_target),
            focusable_targets,
        )
    }

    /// Convenience builder for a blocking `Modal` layer with `Modal` trap semantics.
    #[must_use]
    pub fn modal(
        id: ScreenId,
        scope: ScopeId,
        pauses_simulation: bool,
        desired_focus_target: Option<FocusId>,
        focusable_targets: Vec<FocusId>,
    ) -> Self {
        Self::new(
            id,
            ScreenLayerKind::Modal,
            InputConfig::modal(pauses_simulation),
            FocusTrapSpec::modal(scope, desired_focus_target),
            focusable_targets,
        )
    }

    /// Returns the preferred focus target declared by this layer, falling back
    /// to its first registered focusable target if the explicit target is absent
    /// or not present in `focusable_targets`.
    #[must_use]
    pub fn desired_focus_target(&self) -> Option<FocusId> {
        if let Some(target) = self.focus_trap.desired_focus_target
            && (self.focusable_targets.is_empty() || self.focusable_targets.contains(&target))
        {
            return Some(target);
        }
        self.focusable_targets.first().copied()
    }

    /// Returns `true` when `target` is permitted inside this layer's focus scope.
    #[must_use]
    pub fn contains_focus_target(&self, target: FocusId) -> bool {
        if self.focusable_targets.is_empty() {
            self.focus_trap.desired_focus_target == Some(target)
        } else {
            self.focusable_targets.contains(&target)
        }
    }
}

/// Saved focus restoration snapshot captured before pushing a higher layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ReturnFocusRecord {
    prior_focus: Option<FocusId>,
    prior_visual_active: bool,
}

#[derive(Debug, Clone)]
struct StackEntry {
    descriptor: ScreenDescriptor,
    return_focus: ReturnFocusRecord,
}

/// Captured PIE snapshot of [`UiScreenStack`] including layers, focus traps, active focus,
/// input source, and visual policy.
#[derive(Debug, Clone)]
pub struct UiScreenStackSnapshot {
    entries: Vec<StackEntry>,
    active_focus: Option<FocusId>,
    input_source: UiInputSourceKind,
    visual_policy: FocusVisualPolicy,
    focus_ring_visible: bool,
}

impl UiScreenStackSnapshot {
    /// Returns the number of layers captured in this snapshot.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` when the captured screen stack was empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns the active focus target captured in this snapshot, if any.
    #[must_use]
    pub const fn active_focus(&self) -> Option<FocusId> {
        self.active_focus
    }
}

/// Declarative Screen / Popup / Modal UI stack manager.
///
/// Guarantees:
/// - Nested `FocusTrap` enforcement: focus cannot escape the top layer's scope.
/// - Deterministic focus restoration when popping nested layers.
/// - Automatic fallback to [`UiInputMode::Game`] with cleared focus whenever the stack becomes empty,
///   preventing UI soft-locks.
#[derive(Debug, Clone)]
pub struct UiScreenStack {
    entries: Vec<StackEntry>,
    active_focus: Option<FocusId>,
    input_source: UiInputSourceKind,
    visual_policy: FocusVisualPolicy,
    focus_ring_visible: bool,
}

impl Default for UiScreenStack {
    fn default() -> Self {
        Self::new()
    }
}

impl UiScreenStack {
    /// Creates an empty [`UiScreenStack`] in [`UiInputMode::Game`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
            active_focus: None,
            input_source: UiInputSourceKind::Keyboard,
            visual_policy: FocusVisualPolicy::Auto,
            focus_ring_visible: false,
        }
    }

    /// Configures the [`FocusVisualPolicy`] governing focus ring visibility.
    pub fn set_visual_policy(&mut self, policy: FocusVisualPolicy) {
        self.visual_policy = policy;
        self.refresh_focus_ring();
    }

    /// Returns the number of active layers on the stack.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` when no Screen, Popup, or Modal is active.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns the active nested `FocusTrap` depth (one per active layer).
    #[must_use]
    pub fn trap_depth(&self) -> usize {
        self.entries.len()
    }

    /// Returns the top layer descriptor, if any.
    #[must_use]
    pub fn top(&self) -> Option<&ScreenDescriptor> {
        self.entries.last().map(|entry| &entry.descriptor)
    }

    /// Returns `true` if a layer with `id` is currently present anywhere on the stack.
    #[must_use]
    pub fn contains_screen(&self, id: ScreenId) -> bool {
        self.entries.iter().any(|entry| entry.descriptor.id == id)
    }

    /// Returns the active [`FocusTrapSpec`] from the topmost layer, if any.
    #[must_use]
    pub fn active_focus_trap(&self) -> Option<FocusTrapSpec> {
        self.top().map(|desc| desc.focus_trap)
    }

    /// Returns the effective [`InputConfig`], automatically falling back to [`InputConfig::game`]
    /// when the stack is empty.
    #[must_use]
    pub fn active_input_config(&self) -> InputConfig {
        self.top()
            .map_or_else(InputConfig::game, |desc| desc.input_config)
    }

    /// Returns the effective [`UiInputMode`], automatically falling back to [`UiInputMode::Game`]
    /// when the stack is empty.
    #[must_use]
    pub fn active_input_mode(&self) -> UiInputMode {
        self.active_input_config().input_mode
    }

    /// Returns `true` if any active layer on the stack requests pausing scaled simulation.
    #[must_use]
    pub fn simulation_paused(&self) -> bool {
        self.entries
            .iter()
            .any(|entry| entry.descriptor.input_config.pauses_simulation)
    }

    /// Returns the currently focused UI node inside the active layer, if any.
    #[must_use]
    pub const fn active_focus(&self) -> Option<FocusId> {
        self.active_focus
    }

    /// Returns the active [`UiInputSourceKind`].
    #[must_use]
    pub const fn input_source(&self) -> UiInputSourceKind {
        self.input_source
    }

    /// Switches the active [`UiInputSourceKind`] and updates focus ring visibility accordingly.
    pub fn set_input_source(&mut self, source: UiInputSourceKind) {
        self.input_source = source;
        self.refresh_focus_ring();
    }

    /// Returns `true` when the focus ring should currently be rendered.
    #[must_use]
    pub const fn focus_ring_visible(&self) -> bool {
        self.focus_ring_visible && self.active_focus.is_some()
    }

    /// Pushes a new Screen, Popup, or Modal onto the stack.
    ///
    /// Re-entrancy guard:
    /// - If `descriptor.id` is already the topmost layer, updates its descriptor in place without
    ///   duplicating the stack entry or clobbering its saved `return_focus`, preserving the active
    ///   focus when it remains valid inside the updated layer.
    /// - If `descriptor.id` exists deeper in the stack, removes the stale lower entry (re-linking
    ///   the return-focus chain) and promotes the updated descriptor to the top.
    ///
    /// Captures the prior focus for deterministic restoration and returns the active [`FocusId`].
    pub fn push(&mut self, descriptor: ScreenDescriptor) -> Option<FocusId> {
        if let Some(existing_idx) = self
            .entries
            .iter()
            .rposition(|entry| entry.descriptor.id == descriptor.id)
        {
            if existing_idx + 1 == self.entries.len() {
                let entry = &mut self.entries[existing_idx];
                entry.descriptor = descriptor;
                let keep_current = self
                    .active_focus
                    .is_some_and(|cur| entry.descriptor.contains_focus_target(cur));
                if !keep_current {
                    self.active_focus = entry.descriptor.desired_focus_target();
                }
                self.refresh_focus_ring();
                return self.active_focus;
            }
            let removed = self.entries.remove(existing_idx);
            if let Some(above) = self.entries.get_mut(existing_idx) {
                above.return_focus = removed.return_focus;
            }
        }

        let return_focus = ReturnFocusRecord {
            prior_focus: self.active_focus,
            prior_visual_active: self.focus_ring_visible,
        };
        let next_focus = descriptor.desired_focus_target();
        self.entries.push(StackEntry {
            descriptor,
            return_focus,
        });
        self.active_focus = next_focus;
        self.refresh_focus_ring();
        self.active_focus
    }

    /// Pops the topmost layer from the stack.
    ///
    /// Restores the saved focus onto the newly exposed layer (falling back to that layer's
    /// `desired_focus_target()` if the saved target is no longer valid). When the stack is or
    /// becomes empty, clears focus and falls back deterministically to [`UiInputMode::Game`].
    pub fn pop(&mut self) -> Option<ScreenDescriptor> {
        let Some(popped) = self.entries.pop() else {
            self.active_focus = None;
            self.focus_ring_visible = false;
            return None;
        };
        self.restore_focus_after_pop(popped.return_focus);
        Some(popped.descriptor)
    }

    /// Removes a specific layer by [`ScreenId`].
    ///
    /// If the removed layer was topmost, restores focus to the underlying layer or falls back
    /// to [`UiInputMode::Game`] when empty. If the removed layer was below the top, transfers its
    /// saved `return_focus` to the layer directly above it so nested focus restoration remains
    /// intact when higher layers pop.
    pub fn pop_by_id(&mut self, id: ScreenId) -> Option<ScreenDescriptor> {
        let idx = self
            .entries
            .iter()
            .rposition(|entry| entry.descriptor.id == id)?;
        let was_top = idx + 1 == self.entries.len();
        let removed = self.entries.remove(idx);
        if was_top {
            self.restore_focus_after_pop(removed.return_focus);
        } else if let Some(above) = self.entries.get_mut(idx) {
            above.return_focus = removed.return_focus;
        } else if self.entries.is_empty() {
            self.active_focus = None;
            self.focus_ring_visible = false;
        }
        Some(removed.descriptor)
    }

    /// Pops all contiguous topmost layers marked as `light_dismiss` (or [`FocusTrapLevel::LightDismiss`]).
    ///
    /// Returns the number of dismissed layers.
    pub fn dismiss_light_popups(&mut self) -> usize {
        let mut dismissed = 0usize;
        while let Some(top) = self.top() {
            if top.input_config.light_dismiss
                || top.focus_trap.level == FocusTrapLevel::LightDismiss
            {
                let _ = self.pop();
                dismissed += 1;
            } else {
                break;
            }
        }
        dismissed
    }

    /// Clears all layers from the stack and resets focus and input mode to [`UiInputMode::Game`].
    pub fn clear(&mut self) {
        self.entries.clear();
        self.active_focus = None;
        self.focus_ring_visible = false;
    }

    /// Captures a deterministic PIE snapshot of the current stack, focus traps, and focus state.
    #[must_use]
    pub fn capture_pie_snapshot(&self) -> UiScreenStackSnapshot {
        UiScreenStackSnapshot {
            entries: self.entries.clone(),
            active_focus: self.active_focus,
            input_source: self.input_source,
            visual_policy: self.visual_policy,
            focus_ring_visible: self.focus_ring_visible,
        }
    }

    /// Zeroes all active screens, popups, nested focus traps, and focus state for PIE enter/exit.
    pub fn reset_pie_state(&mut self) {
        self.clear();
    }

    /// Restores the screen stack, nested focus traps, and focus state from a PIE snapshot.
    pub fn restore_pie_snapshot(&mut self, snapshot: &UiScreenStackSnapshot) {
        self.entries.clone_from(&snapshot.entries);
        self.active_focus = snapshot.active_focus;
        self.input_source = snapshot.input_source;
        self.visual_policy = snapshot.visual_policy;
        self.focus_ring_visible = snapshot.focus_ring_visible;
    }

    /// Requests moving focus to `target`, strictly enforcing the topmost active `FocusTrap`.
    ///
    /// Returns `true` if `target` belongs to the active layer's scope and was accepted.
    pub fn set_focus(&mut self, target: FocusId, cause: FocusCause) -> bool {
        let Some(top) = self.top() else {
            return false;
        };
        if !top.contains_focus_target(target) {
            return false;
        }
        self.active_focus = Some(target);
        match cause {
            FocusCause::Keyboard => self.input_source = UiInputSourceKind::Keyboard,
            FocusCause::Gamepad => self.input_source = UiInputSourceKind::Gamepad,
            FocusCause::Pointer => self.input_source = UiInputSourceKind::Mouse,
            FocusCause::Programmatic | FocusCause::Restoration { .. } | FocusCause::Fallback => {}
        }
        self.refresh_focus_ring();
        true
    }

    /// 检查当前焦点 ID 是否仍有效且位于栈顶 `FocusTrap` 作用域内。
    #[must_use]
    pub fn is_focus_valid(&self) -> bool {
        let Some(top) = self.top() else {
            return false;
        };
        self.active_focus
            .is_some_and(|cur| top.contains_focus_target(cur))
    }

    /// 自动修复失效或缺失的焦点 ID，严格限定在栈顶 `FocusTrap` 内。
    ///
    /// 若栈空则清空焦点并隐藏焦点框；若当前焦点已失效，则回退至栈顶的 `desired_focus_target()`。
    pub fn recover_focus(&mut self) -> Option<FocusId> {
        self.recover_focus_filtered(|_| true)
    }

    /// 结合外部可用性谓词（如跳过禁用或隐藏节点）自动修复失效焦点 ID。
    ///
    /// 恢复优先级：当前焦点（若仍在栈顶作用域且可用）-> 栈顶 `desired_focus_target()`
    /// -> 栈顶 `focusable_targets` 中首个可用节点 -> `None`。绝不越出栈顶 `FocusTrap`。
    pub fn recover_focus_filtered(
        &mut self,
        is_eligible: impl Fn(FocusId) -> bool,
    ) -> Option<FocusId> {
        let Some(top) = self.top() else {
            self.active_focus = None;
            self.focus_ring_visible = false;
            return None;
        };

        if let Some(cur) = self.active_focus
            && top.contains_focus_target(cur)
            && is_eligible(cur)
        {
            self.refresh_focus_ring();
            return Some(cur);
        }

        let recovered = top
            .desired_focus_target()
            .filter(|&id| top.contains_focus_target(id) && is_eligible(id))
            .or_else(|| {
                top.focusable_targets
                    .iter()
                    .copied()
                    .find(|&id| is_eligible(id))
            });
        self.active_focus = recovered;
        self.refresh_focus_ring();
        recovered
    }

    /// 动态更新指定层的可聚焦节点列表与期望焦点；若该层为栈顶且当前焦点失效，自动恢复焦点。
    pub fn update_screen_focusables(
        &mut self,
        id: ScreenId,
        focusable_targets: Vec<FocusId>,
        desired_focus_target: Option<FocusId>,
    ) -> bool {
        let Some(idx) = self
            .entries
            .iter()
            .rposition(|entry| entry.descriptor.id == id)
        else {
            return false;
        };
        let is_top = idx + 1 == self.entries.len();
        {
            let entry = &mut self.entries[idx];
            entry.descriptor.focusable_targets = focusable_targets;
            entry.descriptor.focus_trap.desired_focus_target = desired_focus_target;
        }
        if is_top {
            let _ = self.recover_focus();
        }
        true
    }

    /// Cycles focus forward or backward strictly within the topmost active `FocusTrap`.
    ///
    /// Wraps deterministically across `focusable_targets` and never leaks into underlying layers.
    pub fn cycle_focus(&mut self, forward: bool) -> Option<FocusId> {
        self.cycle_focus_filtered(forward, |_| true)
    }

    /// 在栈顶 `FocusTrap` 内按 Tab / Shift+Tab 方向循环切换焦点，并自动跳过禁用或隐藏节点。
    ///
    /// 若当前焦点已失效或被禁用，则确定性恢复至首个（前向）或末个（反向）可用目标；
    /// 若栈顶不存在任何可用目标，则清空 `active_focus` 并返回 `None`，绝不泄露至下层界面。
    pub fn cycle_focus_filtered(
        &mut self,
        forward: bool,
        is_eligible: impl Fn(FocusId) -> bool,
    ) -> Option<FocusId> {
        let top = self.top()?;
        if top.focusable_targets.is_empty() {
            if let Some(cur) = self.active_focus
                && top.contains_focus_target(cur)
                && is_eligible(cur)
            {
                self.refresh_focus_ring();
                return Some(cur);
            }
            if let Some(desired) = top.focus_trap.desired_focus_target
                && is_eligible(desired)
            {
                self.active_focus = Some(desired);
                self.refresh_focus_ring();
                return Some(desired);
            }
            self.active_focus = None;
            self.focus_ring_visible = false;
            return None;
        }

        let len = top.focusable_targets.len();
        let cur_idx = self
            .active_focus
            .and_then(|cur| top.focusable_targets.iter().position(|&id| id == cur));

        let next = match cur_idx {
            Some(start) => {
                let mut found = None;
                for step in 1..=len {
                    let idx = if forward {
                        (start + step) % len
                    } else {
                        (start + len - (step % len)) % len
                    };
                    let candidate = top.focusable_targets[idx];
                    if is_eligible(candidate) {
                        found = Some(candidate);
                        break;
                    }
                }
                found
            }
            None => {
                if forward {
                    top.focusable_targets
                        .iter()
                        .copied()
                        .find(|&id| is_eligible(id))
                } else {
                    top.focusable_targets
                        .iter()
                        .rev()
                        .copied()
                        .find(|&id| is_eligible(id))
                }
            }
        };

        self.active_focus = next;
        self.refresh_focus_ring();
        next
    }

    /// Computes a deterministic 64-bit state hash for headless replay and PIE verification.
    #[must_use]
    pub fn state_hash(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        hasher.write_u64(self.entries.len() as u64);
        for entry in &self.entries {
            hasher.write_u64(entry.descriptor.id.raw());
            hasher.write_u64(entry.descriptor.focus_trap.scope.raw());
            hasher.write_u64(entry.return_focus.prior_focus.map_or(0, FocusId::raw));
            hasher.write_u64(u64::from(entry.return_focus.prior_visual_active));
        }
        hasher.write_u64(self.active_focus.map_or(0, FocusId::raw));
        hasher.write_u64(match self.input_source {
            UiInputSourceKind::Keyboard => 1,
            UiInputSourceKind::Mouse => 2,
            UiInputSourceKind::Gamepad => 3,
            UiInputSourceKind::Touch => 4,
        });
        hasher.write_u64(match self.visual_policy {
            FocusVisualPolicy::Auto => 1,
            FocusVisualPolicy::Always => 2,
            FocusVisualPolicy::Never => 3,
        });
        hasher.write_u64(u64::from(self.focus_ring_visible()));
        hasher.finish()
    }

    fn restore_focus_after_pop(&mut self, record: ReturnFocusRecord) {
        let Some(top) = self.top() else {
            // Stack is empty: clear UI focus and fall back cleanly to Game mode.
            self.active_focus = None;
            self.focus_ring_visible = false;
            return;
        };
        if let Some(prior) = record.prior_focus
            && top.contains_focus_target(prior)
        {
            self.active_focus = Some(prior);
            self.focus_ring_visible = match self.visual_policy {
                FocusVisualPolicy::Always => true,
                FocusVisualPolicy::Never => false,
                FocusVisualPolicy::Auto => {
                    record.prior_visual_active || self.input_source.shows_focus_ring()
                }
            };
            return;
        }
        self.active_focus = top.desired_focus_target();
        self.refresh_focus_ring();
    }

    fn refresh_focus_ring(&mut self) {
        if self.active_focus.is_none() {
            self.focus_ring_visible = false;
            return;
        }
        self.focus_ring_visible = match self.visual_policy {
            FocusVisualPolicy::Always => true,
            FocusVisualPolicy::Never => false,
            FocusVisualPolicy::Auto => self.input_source.shows_focus_ring(),
        };
    }
}
