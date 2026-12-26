use unbound_app::{FocusCause, FocusId, FocusTrapLevel, FocusVisualPolicy, ScopeId};
use unbound_engine_core::DeterministicHasher;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum UiInputMode {
    #[default]
    Game,
    GameAndUi,
    UiOnly,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum UiInputSourceKind {
    #[default]
    Keyboard,
    Mouse,
    Gamepad,
    Touch,
}

impl UiInputSourceKind {
    #[must_use]
    pub const fn shows_focus_ring(self) -> bool {
        matches!(self, Self::Keyboard | Self::Gamepad)
    }

    #[must_use]
    pub const fn is_gamepad(self) -> bool {
        matches!(self, Self::Gamepad)
    }

    #[must_use]
    pub const fn is_pointer(self) -> bool {
        matches!(self, Self::Mouse | Self::Touch)
    }

    #[must_use]
    pub const fn to_focus_cause(self) -> FocusCause {
        match self {
            Self::Keyboard => FocusCause::Keyboard,
            Self::Gamepad => FocusCause::Gamepad,
            Self::Mouse | Self::Touch => FocusCause::Pointer,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ScreenLayerKind {
    Screen,
    Popup,
    Modal,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ScreenId(pub u64);

impl ScreenId {
    #[must_use]
    pub const fn new(raw: u64) -> Self {
        Self(raw)
    }

    #[must_use]
    pub fn from_name(name: &str) -> Self {
        let mut hasher = DeterministicHasher::new();
        hasher.write_bytes(name.as_bytes());
        Self(hasher.finish())
    }

    #[must_use]
    pub const fn raw(self) -> u64 {
        self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct InputConfig {
    pub input_mode: UiInputMode,
    pub block_pointer_to_game: bool,
    pub block_keyboard_to_game: bool,
    pub block_gamepad_to_game: bool,
    pub pauses_simulation: bool,
    pub light_dismiss: bool,
}

impl Default for InputConfig {
    fn default() -> Self {
        Self::game()
    }
}

impl InputConfig {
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FocusTrapSpec {
    pub scope: ScopeId,
    pub level: FocusTrapLevel,
    pub desired_focus_target: Option<FocusId>,
}

impl FocusTrapSpec {
    #[must_use]
    pub const fn modal(scope: ScopeId, desired_focus_target: Option<FocusId>) -> Self {
        Self {
            scope,
            level: FocusTrapLevel::Modal,
            desired_focus_target,
        }
    }

    #[must_use]
    pub const fn light_dismiss(scope: ScopeId, desired_focus_target: Option<FocusId>) -> Self {
        Self {
            scope,
            level: FocusTrapLevel::LightDismiss,
            desired_focus_target,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScreenDescriptor {
    pub id: ScreenId,
    pub kind: ScreenLayerKind,
    pub input_config: InputConfig,
    pub focus_trap: FocusTrapSpec,
    pub focusable_targets: Vec<FocusId>,
}

impl ScreenDescriptor {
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

    #[must_use]
    pub fn desired_focus_target(&self) -> Option<FocusId> {
        if let Some(target) = self.focus_trap.desired_focus_target
            && (self.focusable_targets.is_empty() || self.focusable_targets.contains(&target))
        {
            return Some(target);
        }
        self.focusable_targets.first().copied()
    }

    #[must_use]
    pub fn contains_focus_target(&self, target: FocusId) -> bool {
        if self.focusable_targets.is_empty() {
            self.focus_trap.desired_focus_target == Some(target)
        } else {
            self.focusable_targets.contains(&target)
        }
    }
}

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

#[derive(Debug, Clone)]
pub struct UiScreenStackSnapshot {
    entries: Vec<StackEntry>,
    active_focus: Option<FocusId>,
    input_source: UiInputSourceKind,
    visual_policy: FocusVisualPolicy,
    focus_ring_visible: bool,
}

impl UiScreenStackSnapshot {
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    #[must_use]
    pub const fn active_focus(&self) -> Option<FocusId> {
        self.active_focus
    }
}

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

    pub fn set_visual_policy(&mut self, policy: FocusVisualPolicy) {
        self.visual_policy = policy;
        self.refresh_focus_ring();
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    #[must_use]
    pub fn trap_depth(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub fn top(&self) -> Option<&ScreenDescriptor> {
        self.entries.last().map(|entry| &entry.descriptor)
    }

    #[must_use]
    pub fn contains_screen(&self, id: ScreenId) -> bool {
        self.entries.iter().any(|entry| entry.descriptor.id == id)
    }

    #[must_use]
    pub fn active_focus_trap(&self) -> Option<FocusTrapSpec> {
        self.top().map(|desc| desc.focus_trap)
    }

    #[must_use]
    pub fn active_input_config(&self) -> InputConfig {
        self.top()
            .map_or_else(InputConfig::game, |desc| desc.input_config)
    }

    #[must_use]
    pub fn active_input_mode(&self) -> UiInputMode {
        self.active_input_config().input_mode
    }

    #[must_use]
    pub fn simulation_paused(&self) -> bool {
        self.entries
            .iter()
            .any(|entry| entry.descriptor.input_config.pauses_simulation)
    }

    #[must_use]
    pub const fn active_focus(&self) -> Option<FocusId> {
        self.active_focus
    }

    #[must_use]
    pub const fn input_source(&self) -> UiInputSourceKind {
        self.input_source
    }

    pub fn set_input_source(&mut self, source: UiInputSourceKind) {
        self.input_source = source;
        self.refresh_focus_ring();
    }

    #[must_use]
    pub const fn focus_ring_visible(&self) -> bool {
        self.focus_ring_visible && self.active_focus.is_some()
    }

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

    pub fn pop(&mut self) -> Option<ScreenDescriptor> {
        let Some(popped) = self.entries.pop() else {
            self.active_focus = None;
            self.focus_ring_visible = false;
            return None;
        };
        self.restore_focus_after_pop(popped.return_focus);
        Some(popped.descriptor)
    }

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

    pub fn clear(&mut self) {
        self.entries.clear();
        self.active_focus = None;
        self.focus_ring_visible = false;
    }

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

    pub fn reset_pie_state(&mut self) {
        self.clear();
    }

    pub fn restore_pie_snapshot(&mut self, snapshot: &UiScreenStackSnapshot) {
        self.entries.clone_from(&snapshot.entries);
        self.active_focus = snapshot.active_focus;
        self.input_source = snapshot.input_source;
        self.visual_policy = snapshot.visual_policy;
        self.focus_ring_visible = snapshot.focus_ring_visible;
    }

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

    #[must_use]
    pub fn is_focus_valid(&self) -> bool {
        let Some(top) = self.top() else {
            return false;
        };
        self.active_focus
            .is_some_and(|cur| top.contains_focus_target(cur))
    }

    pub fn recover_focus(&mut self) -> Option<FocusId> {
        self.recover_focus_filtered(|_| true)
    }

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

    pub fn cycle_focus(&mut self, forward: bool) -> Option<FocusId> {
        self.cycle_focus_filtered(forward, |_| true)
    }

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
