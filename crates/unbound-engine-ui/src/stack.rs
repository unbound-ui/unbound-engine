use unbound_app::{FocusCause, FocusId, FocusTrapLevel, FocusVisualPolicy, ScopeId};
use unbound_engine_core::{DeterministicHasher, TimeMachineError};

use crate::time_machine::{BinReader, BinWriter};

const MAX_STACK_ENTRIES: usize = 1024;
const MAX_FOCUSABLE_TARGETS: usize = 65_536;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum UiInputMode {
    #[default]
    Game,
    GameAndUi,
    UiOnly,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum UiInputSourceKind {
    #[default]
    Keyboard,
    Mouse,
    KeyboardMouse,
    Gamepad,
    Xbox,
    PlayStation,
    Nintendo,
    GenericGamepad,
    Touch,
}

impl UiInputSourceKind {
    #[must_use]
    pub const fn shows_focus_ring(self) -> bool {
        matches!(
            self,
            Self::Keyboard
                | Self::KeyboardMouse
                | Self::Gamepad
                | Self::Xbox
                | Self::PlayStation
                | Self::Nintendo
                | Self::GenericGamepad
        )
    }

    #[must_use]
    pub const fn is_gamepad(self) -> bool {
        matches!(
            self,
            Self::Gamepad | Self::Xbox | Self::PlayStation | Self::Nintendo | Self::GenericGamepad
        )
    }

    #[must_use]
    pub const fn is_pointer(self) -> bool {
        matches!(self, Self::Mouse | Self::Touch)
    }

    #[must_use]
    pub const fn is_keyboard_mouse(self) -> bool {
        matches!(self, Self::Keyboard | Self::Mouse | Self::KeyboardMouse)
    }

    #[must_use]
    pub const fn is_touch(self) -> bool {
        matches!(self, Self::Touch)
    }

    #[must_use]
    pub const fn to_focus_cause(self) -> FocusCause {
        match self {
            Self::Keyboard | Self::KeyboardMouse => FocusCause::Keyboard,
            Self::Gamepad
            | Self::Xbox
            | Self::PlayStation
            | Self::Nintendo
            | Self::GenericGamepad => FocusCause::Gamepad,
            Self::Mouse | Self::Touch => FocusCause::Pointer,
        }
    }

    #[must_use]
    pub const fn canonical_prompt_source(self) -> Self {
        match self {
            Self::Keyboard | Self::Mouse | Self::KeyboardMouse => Self::KeyboardMouse,
            Self::Gamepad | Self::GenericGamepad => Self::GenericGamepad,
            Self::Xbox => Self::Xbox,
            Self::PlayStation => Self::PlayStation,
            Self::Nintendo => Self::Nintendo,
            Self::Touch => Self::Touch,
        }
    }

    #[must_use]
    pub const fn as_tag(self) -> &'static str {
        match self {
            Self::Keyboard => "keyboard",
            Self::Mouse => "mouse",
            Self::KeyboardMouse => "keyboard_mouse",
            Self::Gamepad => "gamepad",
            Self::Xbox => "xbox",
            Self::PlayStation => "playstation",
            Self::Nintendo => "nintendo",
            Self::GenericGamepad => "generic_gamepad",
            Self::Touch => "touch",
        }
    }

    #[must_use]
    pub const fn state_hash_discriminant(self) -> u64 {
        match self {
            Self::Keyboard => 1,
            Self::Mouse => 2,
            Self::Gamepad => 3,
            Self::Touch => 4,
            Self::KeyboardMouse => 5,
            Self::Xbox => 6,
            Self::PlayStation => 7,
            Self::Nintendo => 8,
            Self::GenericGamepad => 9,
        }
    }

    pub(crate) const fn from_discriminant(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::Keyboard),
            2 => Some(Self::Mouse),
            3 => Some(Self::Gamepad),
            4 => Some(Self::Touch),
            5 => Some(Self::KeyboardMouse),
            6 => Some(Self::Xbox),
            7 => Some(Self::PlayStation),
            8 => Some(Self::Nintendo),
            9 => Some(Self::GenericGamepad),
            _ => None,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct UiFocusStateSnapshot {
    pub trap_depth: usize,
    pub top_screen: Option<ScreenId>,
    pub active_scope: Option<ScopeId>,
    pub trap_level: Option<FocusTrapLevel>,
    pub active_focus: Option<FocusId>,
    pub input_source: UiInputSourceKind,
    pub focus_ring_visible: bool,
    pub focus_valid: bool,
    pub state_hash: u64,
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
        self.push_filtered(descriptor, |_| true)
    }

    pub fn push_filtered(
        &mut self,
        descriptor: ScreenDescriptor,
        is_eligible: impl Fn(FocusId) -> bool,
    ) -> Option<FocusId> {
        if let Some(existing_idx) = self
            .entries
            .iter()
            .rposition(|entry| entry.descriptor.id == descriptor.id)
        {
            if existing_idx + 1 == self.entries.len() {
                let entry = &mut self.entries[existing_idx];
                entry.descriptor = descriptor;
                let keep_current = self.active_focus.is_some_and(|cur| {
                    entry.descriptor.contains_focus_target(cur) && is_eligible(cur)
                });
                if !keep_current {
                    self.active_focus = pick_eligible_target(&entry.descriptor, &is_eligible);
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
        let next_focus = pick_eligible_target(&descriptor, &is_eligible);
        self.entries.push(StackEntry {
            descriptor,
            return_focus,
        });
        self.active_focus = next_focus;
        self.refresh_focus_ring();
        self.active_focus
    }

    pub fn pop(&mut self) -> Option<ScreenDescriptor> {
        self.pop_filtered(|_| true)
    }

    pub fn pop_filtered(
        &mut self,
        is_eligible: impl Fn(FocusId) -> bool,
    ) -> Option<ScreenDescriptor> {
        let Some(popped) = self.entries.pop() else {
            self.active_focus = None;
            self.focus_ring_visible = false;
            return None;
        };
        self.restore_focus_after_pop_filtered(popped.return_focus, &is_eligible);
        Some(popped.descriptor)
    }

    pub fn pop_by_id(&mut self, id: ScreenId) -> Option<ScreenDescriptor> {
        self.pop_by_id_filtered(id, |_| true)
    }

    pub fn pop_by_id_filtered(
        &mut self,
        id: ScreenId,
        is_eligible: impl Fn(FocusId) -> bool,
    ) -> Option<ScreenDescriptor> {
        let idx = self
            .entries
            .iter()
            .rposition(|entry| entry.descriptor.id == id)?;
        let was_top = idx + 1 == self.entries.len();
        let removed = self.entries.remove(idx);
        if was_top {
            self.restore_focus_after_pop_filtered(removed.return_focus, &is_eligible);
        } else if let Some(above) = self.entries.get_mut(idx) {
            above.return_focus = removed.return_focus;
        } else if self.entries.is_empty() {
            self.active_focus = None;
            self.focus_ring_visible = false;
        }
        Some(removed.descriptor)
    }

    pub fn dismiss_light_popups(&mut self) -> usize {
        self.dismiss_light_popups_filtered(|_| true)
    }

    pub fn dismiss_light_popups_filtered(
        &mut self,
        is_eligible: impl Fn(FocusId) -> bool,
    ) -> usize {
        let mut dismissed = 0usize;
        while let Some(top) = self.top() {
            if top.input_config.light_dismiss
                || top.focus_trap.level == FocusTrapLevel::LightDismiss
            {
                let _ = self.pop_filtered(&is_eligible);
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
            FocusCause::Keyboard => {
                if !matches!(
                    self.input_source,
                    UiInputSourceKind::Keyboard | UiInputSourceKind::KeyboardMouse
                ) {
                    self.input_source = UiInputSourceKind::Keyboard;
                }
            }
            FocusCause::Gamepad => {
                if !self.input_source.is_gamepad() {
                    self.input_source = UiInputSourceKind::Gamepad;
                }
            }
            FocusCause::Pointer => {
                if !self.input_source.is_pointer() {
                    self.input_source = UiInputSourceKind::Mouse;
                }
            }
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
        self.update_screen_focusables_filtered(id, focusable_targets, desired_focus_target, |_| {
            true
        })
    }

    pub fn update_screen_focusables_filtered(
        &mut self,
        id: ScreenId,
        focusable_targets: Vec<FocusId>,
        desired_focus_target: Option<FocusId>,
        is_eligible: impl Fn(FocusId) -> bool,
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
            let _ = self.recover_focus_filtered(is_eligible);
        }
        true
    }

    pub fn update_screen_focusables_slice(
        &mut self,
        id: ScreenId,
        focusable_targets: &[FocusId],
        desired_focus_target: Option<FocusId>,
    ) -> bool {
        self.update_screen_focusables_slice_filtered(
            id,
            focusable_targets,
            desired_focus_target,
            |_| true,
        )
    }

    pub fn update_screen_focusables_slice_filtered(
        &mut self,
        id: ScreenId,
        focusable_targets: &[FocusId],
        desired_focus_target: Option<FocusId>,
        is_eligible: impl Fn(FocusId) -> bool,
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
            entry.descriptor.focusable_targets.clear();
            entry
                .descriptor
                .focusable_targets
                .extend_from_slice(focusable_targets);
            entry.descriptor.focus_trap.desired_focus_target = desired_focus_target;
        }
        if is_top {
            let _ = self.recover_focus_filtered(is_eligible);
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
    pub fn focus_state_snapshot(&self) -> UiFocusStateSnapshot {
        let top = self.top();
        UiFocusStateSnapshot {
            trap_depth: self.trap_depth(),
            top_screen: top.map(|d| d.id),
            active_scope: top.map(|d| d.focus_trap.scope),
            trap_level: top.map(|d| d.focus_trap.level),
            active_focus: self.active_focus,
            input_source: self.input_source,
            focus_ring_visible: self.focus_ring_visible(),
            focus_valid: self.is_focus_valid(),
            state_hash: self.state_hash(),
        }
    }

    #[must_use]
    pub fn state_hash(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        hasher.write_u64(self.entries.len() as u64);
        for entry in &self.entries {
            hasher.write_u64(entry.descriptor.id.raw());
            hasher.write_u64(match entry.descriptor.kind {
                ScreenLayerKind::Screen => 1,
                ScreenLayerKind::Popup => 2,
                ScreenLayerKind::Modal => 3,
            });
            hasher.write_u64(entry.descriptor.focus_trap.scope.raw());
            hasher.write_u64(match entry.descriptor.focus_trap.level {
                FocusTrapLevel::LightDismiss => 1,
                FocusTrapLevel::Modal => 2,
            });
            hasher.write_u64(
                entry
                    .descriptor
                    .focus_trap
                    .desired_focus_target
                    .map_or(0, FocusId::raw),
            );
            hasher.write_u64(entry.descriptor.focusable_targets.len() as u64);
            for target in &entry.descriptor.focusable_targets {
                hasher.write_u64(target.raw());
            }
            hasher.write_u64(entry.return_focus.prior_focus.map_or(0, FocusId::raw));
            hasher.write_u64(u64::from(entry.return_focus.prior_visual_active));
        }
        hasher.write_u64(self.active_focus.map_or(0, FocusId::raw));
        hasher.write_u64(self.input_source.state_hash_discriminant());
        hasher.write_u64(match self.visual_policy {
            FocusVisualPolicy::Auto => 1,
            FocusVisualPolicy::Always => 2,
            FocusVisualPolicy::Never => 3,
        });
        hasher.write_u64(u64::from(self.focus_ring_visible()));
        hasher.finish()
    }

    pub(crate) fn encode_binary(&self, writer: &mut BinWriter) {
        writer.write_len(self.entries.len());
        for entry in &self.entries {
            let desc = &entry.descriptor;
            writer.write_u64(desc.id.raw());
            writer.write_u8(match desc.kind {
                ScreenLayerKind::Screen => 1,
                ScreenLayerKind::Popup => 2,
                ScreenLayerKind::Modal => 3,
            });
            writer.write_u8(match desc.input_config.input_mode {
                UiInputMode::Game => 1,
                UiInputMode::GameAndUi => 2,
                UiInputMode::UiOnly => 3,
            });
            writer.write_bool(desc.input_config.block_pointer_to_game);
            writer.write_bool(desc.input_config.block_keyboard_to_game);
            writer.write_bool(desc.input_config.block_gamepad_to_game);
            writer.write_bool(desc.input_config.pauses_simulation);
            writer.write_bool(desc.input_config.light_dismiss);
            writer.write_u64(desc.focus_trap.scope.raw());
            writer.write_u8(match desc.focus_trap.level {
                FocusTrapLevel::LightDismiss => 1,
                FocusTrapLevel::Modal => 2,
            });
            writer.write_opt_u64(desc.focus_trap.desired_focus_target.map(FocusId::raw));
            writer.write_len(desc.focusable_targets.len());
            for target in &desc.focusable_targets {
                writer.write_u64(target.raw());
            }
            writer.write_opt_u64(entry.return_focus.prior_focus.map(FocusId::raw));
            writer.write_bool(entry.return_focus.prior_visual_active);
        }
        writer.write_opt_u64(self.active_focus.map(FocusId::raw));
        writer.write_u8(self.input_source.state_hash_discriminant() as u8);
        writer.write_u8(match self.visual_policy {
            FocusVisualPolicy::Auto => 1,
            FocusVisualPolicy::Always => 2,
            FocusVisualPolicy::Never => 3,
        });
        writer.write_bool(self.focus_ring_visible);
    }

    pub(crate) fn decode_binary(reader: &mut BinReader<'_>) -> Result<Self, TimeMachineError> {
        let entry_count = reader.read_len(MAX_STACK_ENTRIES, "stack_entries")?;
        let mut entries = Vec::with_capacity(entry_count);
        for _ in 0..entry_count {
            let id = ScreenId::new(reader.read_u64()?);
            let kind = match reader.read_u8()? {
                1 => ScreenLayerKind::Screen,
                2 => ScreenLayerKind::Popup,
                3 => ScreenLayerKind::Modal,
                other => return Err(reader.err(format!("invalid ScreenLayerKind tag: {other}"))),
            };
            let input_mode = match reader.read_u8()? {
                1 => UiInputMode::Game,
                2 => UiInputMode::GameAndUi,
                3 => UiInputMode::UiOnly,
                other => return Err(reader.err(format!("invalid UiInputMode tag: {other}"))),
            };
            let input_config = InputConfig {
                input_mode,
                block_pointer_to_game: reader.read_bool()?,
                block_keyboard_to_game: reader.read_bool()?,
                block_gamepad_to_game: reader.read_bool()?,
                pauses_simulation: reader.read_bool()?,
                light_dismiss: reader.read_bool()?,
            };
            let scope = ScopeId::from_raw(reader.read_u64()?);
            let level = match reader.read_u8()? {
                1 => FocusTrapLevel::LightDismiss,
                2 => FocusTrapLevel::Modal,
                other => return Err(reader.err(format!("invalid FocusTrapLevel tag: {other}"))),
            };
            let desired_focus_target = reader.read_opt_u64()?.map(FocusId::new);
            let target_count = reader.read_len(MAX_FOCUSABLE_TARGETS, "focusable_targets")?;
            let mut focusable_targets = Vec::with_capacity(target_count);
            for _ in 0..target_count {
                focusable_targets.push(FocusId::new(reader.read_u64()?));
            }
            let prior_focus = reader.read_opt_u64()?.map(FocusId::new);
            let prior_visual_active = reader.read_bool()?;
            entries.push(StackEntry {
                descriptor: ScreenDescriptor {
                    id,
                    kind,
                    input_config,
                    focus_trap: FocusTrapSpec {
                        scope,
                        level,
                        desired_focus_target,
                    },
                    focusable_targets,
                },
                return_focus: ReturnFocusRecord {
                    prior_focus,
                    prior_visual_active,
                },
            });
        }
        let active_focus = reader.read_opt_u64()?.map(FocusId::new);
        let raw_source = reader.read_u8()?;
        let input_source = UiInputSourceKind::from_discriminant(raw_source)
            .ok_or_else(|| reader.err(format!("invalid UiInputSourceKind tag: {raw_source}")))?;
        let visual_policy = match reader.read_u8()? {
            1 => FocusVisualPolicy::Auto,
            2 => FocusVisualPolicy::Always,
            3 => FocusVisualPolicy::Never,
            other => return Err(reader.err(format!("invalid FocusVisualPolicy tag: {other}"))),
        };
        let focus_ring_visible = reader.read_bool()?;
        Ok(Self {
            entries,
            active_focus,
            input_source,
            visual_policy,
            focus_ring_visible,
        })
    }

    fn restore_focus_after_pop_filtered(
        &mut self,
        record: ReturnFocusRecord,
        is_eligible: &impl Fn(FocusId) -> bool,
    ) {
        let Some(top) = self.top() else {
            self.active_focus = None;
            self.focus_ring_visible = false;
            return;
        };
        if let Some(prior) = record.prior_focus
            && top.contains_focus_target(prior)
            && is_eligible(prior)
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
        self.active_focus = pick_eligible_target(top, is_eligible);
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

fn pick_eligible_target(
    descriptor: &ScreenDescriptor,
    is_eligible: &impl Fn(FocusId) -> bool,
) -> Option<FocusId> {
    descriptor
        .desired_focus_target()
        .filter(|&id| descriptor.contains_focus_target(id) && is_eligible(id))
        .or_else(|| {
            descriptor
                .focusable_targets
                .iter()
                .copied()
                .find(|&id| is_eligible(id))
        })
}
