use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use unbound_engine_core::{Blake3Hasher, PieParticipant, hash_to_hex};

pub const UI_MODAL_FOCUS_TRAP_STACK_GUARD_STATE_HASH_DOMAIN: &[u8] =
    b"unbound.ui.modal_focus_trap_stack_guard.v1";

pub const UI_MODAL_FOCUS_TRAP_STACK_GUARD_PIE_PARTICIPANT_NAME: &str =
    "ui_modal_focus_trap_stack_guard";

pub const DEFAULT_MODAL_FOCUS_TRAP_MAX_STACK_DEPTH: usize = 16;
pub const MAX_MODAL_FOCUS_TRAP_STACK_DEPTH: usize = 64;

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ModalLayerId(pub u64);

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FocusWidgetId(pub u64);

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum ModalTrapPriority {
    Low = 0,
    Normal = 1,
    High = 2,
    Critical = 3,
}

impl ModalTrapPriority {
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum FocusStepDirection {
    Forward = 0,
    Backward = 1,
}

impl FocusStepDirection {
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum ModalFocusFallbackPolicy {
    FirstEligibleInScope = 0,
    NearestTabOrderInScope = 1,
    SafeFallbackThenFirst = 2,
}

impl ModalFocusFallbackPolicy {
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum ModalPreemptionPolicy {
    StrictTopPriority = 0,
    InsertBelowHigherPriority = 1,
    RejectWhenFullNoPreempt = 2,
}

impl ModalPreemptionPolicy {
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum EmptyTrapDeadlockPolicy {
    AllowEmptyTrapWithGuard = 0,
    AutoPopOnEmptyTrap = 1,
    RejectEmptyTrap = 2,
}

impl EmptyTrapDeadlockPolicy {
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ModalFocusTrapConfig {
    pub max_stack_depth: usize,
    pub fallback_policy: ModalFocusFallbackPolicy,
    pub preemption_policy: ModalPreemptionPolicy,
    pub empty_trap_deadlock_policy: EmptyTrapDeadlockPolicy,
}

impl Default for ModalFocusTrapConfig {
    fn default() -> Self {
        Self {
            max_stack_depth: DEFAULT_MODAL_FOCUS_TRAP_MAX_STACK_DEPTH,
            fallback_policy: ModalFocusFallbackPolicy::NearestTabOrderInScope,
            preemption_policy: ModalPreemptionPolicy::InsertBelowHigherPriority,
            empty_trap_deadlock_policy: EmptyTrapDeadlockPolicy::AutoPopOnEmptyTrap,
        }
    }
}

impl ModalFocusTrapConfig {
    pub fn validate(&self) -> Result<(), ModalFocusTrapError> {
        if self.max_stack_depth == 0 || self.max_stack_depth > MAX_MODAL_FOCUS_TRAP_STACK_DEPTH {
            return Err(ModalFocusTrapError::InvalidMaxStackDepth {
                provided: self.max_stack_depth,
                max_allowed: MAX_MODAL_FOCUS_TRAP_STACK_DEPTH,
            });
        }
        Ok(())
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ModalFocusTrapError {
    InvalidMaxStackDepth { provided: usize, max_allowed: usize },
    ZeroModalId,
    ZeroWidgetId,
    DuplicateModalId { modal_id: ModalLayerId },
    DuplicateWidgetId { widget_id: FocusWidgetId },
    ModalNotFound { modal_id: ModalLayerId },
    WidgetNotFound { widget_id: FocusWidgetId },
    EmptyFocusableSet { modal_id: ModalLayerId },
}

impl fmt::Display for ModalFocusTrapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::InvalidMaxStackDepth {
                provided,
                max_allowed,
            } => write!(
                f,
                "invalid max_stack_depth {provided}: must be in 1..={max_allowed}"
            ),
            Self::ZeroModalId => write!(f, "modal_id must be non-zero"),
            Self::ZeroWidgetId => write!(f, "widget_id must be non-zero"),
            Self::DuplicateModalId { modal_id } => {
                write!(f, "modal {} is already active on the stack", modal_id.0)
            }
            Self::DuplicateWidgetId { widget_id } => {
                write!(f, "duplicate widget_id {} in widget list", widget_id.0)
            }
            Self::ModalNotFound { modal_id } => {
                write!(f, "modal {} not found on the stack", modal_id.0)
            }
            Self::WidgetNotFound { widget_id } => {
                write!(f, "widget {} not found in target scope", widget_id.0)
            }
            Self::EmptyFocusableSet { modal_id } => {
                write!(
                    f,
                    "modal {} has no visible enabled focusable widgets",
                    modal_id.0
                )
            }
        }
    }
}

impl std::error::Error for ModalFocusTrapError {}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ModalFocusableWidget {
    pub id: FocusWidgetId,
    pub tab_order: u32,
    pub visible: bool,
    pub enabled: bool,
    pub focusable: bool,
}

impl ModalFocusableWidget {
    #[must_use]
    pub const fn new(id: FocusWidgetId, tab_order: u32) -> Self {
        Self {
            id,
            tab_order,
            visible: true,
            enabled: true,
            focusable: true,
        }
    }

    #[must_use]
    pub const fn with_state(mut self, visible: bool, enabled: bool, focusable: bool) -> Self {
        self.visible = visible;
        self.enabled = enabled;
        self.focusable = focusable;
        self
    }

    #[must_use]
    pub const fn is_focus_eligible(&self) -> bool {
        self.visible && self.enabled && self.focusable
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModalTrapRequest {
    pub modal_id: ModalLayerId,
    pub priority: ModalTrapPriority,
    pub widgets: Vec<ModalFocusableWidget>,
    pub initial_focus: Option<FocusWidgetId>,
    pub return_focus_override: Option<FocusWidgetId>,
    pub trap_scope_enforced: bool,
    pub allow_preemption: bool,
}

impl ModalTrapRequest {
    #[must_use]
    pub fn new(
        modal_id: ModalLayerId,
        priority: ModalTrapPriority,
        widgets: Vec<ModalFocusableWidget>,
    ) -> Self {
        Self {
            modal_id,
            priority,
            widgets,
            initial_focus: None,
            return_focus_override: None,
            trap_scope_enforced: true,
            allow_preemption: true,
        }
    }

    #[must_use]
    pub fn with_initial_focus(mut self, widget_id: FocusWidgetId) -> Self {
        self.initial_focus = Some(widget_id);
        self
    }

    #[must_use]
    pub fn with_return_focus_override(mut self, widget_id: FocusWidgetId) -> Self {
        self.return_focus_override = Some(widget_id);
        self
    }

    #[must_use]
    pub fn with_trap_scope_enforced(mut self, enforced: bool) -> Self {
        self.trap_scope_enforced = enforced;
        self
    }

    #[must_use]
    pub fn with_allow_preemption(mut self, allow: bool) -> Self {
        self.allow_preemption = allow;
        self
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModalTrapFrame {
    pub modal_id: ModalLayerId,
    pub priority: ModalTrapPriority,
    pub pushed_at_tick: u64,
    pub trap_scope_enforced: bool,
    pub allow_preemption: bool,
    pub active_focus: Option<FocusWidgetId>,
    pub return_focus: Option<FocusWidgetId>,
    pub widgets: BTreeMap<FocusWidgetId, ModalFocusableWidget>,
}

impl ModalTrapFrame {
    #[must_use]
    pub fn eligible_widgets(&self) -> Vec<FocusWidgetId> {
        sorted_eligible_widget_ids(&self.widgets)
    }

    #[must_use]
    pub fn has_eligible_widget(&self) -> bool {
        self.widgets
            .values()
            .any(ModalFocusableWidget::is_focus_eligible)
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ModalPushDecision {
    PushedTop {
        modal_id: ModalLayerId,
        active_focus: Option<FocusWidgetId>,
        preempted_modal_id: Option<ModalLayerId>,
    },
    InsertedBelowHigher {
        modal_id: ModalLayerId,
        stack_index: usize,
        preempted_modal_id: Option<ModalLayerId>,
    },
    RejectedByHigherPriority {
        modal_id: ModalLayerId,
        top_modal_id: ModalLayerId,
        top_priority: ModalTrapPriority,
    },
    RejectedCapacity {
        modal_id: ModalLayerId,
    },
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FocusRequestDecision {
    Focused {
        widget_id: FocusWidgetId,
        modal_id: Option<ModalLayerId>,
    },
    InterceptedOutOfTrap {
        requested: FocusWidgetId,
        active_modal_id: ModalLayerId,
        active_focus: Option<FocusWidgetId>,
    },
    RejectedIneligible {
        requested: FocusWidgetId,
        modal_id: Option<ModalLayerId>,
        active_focus: Option<FocusWidgetId>,
    },
    NoFocusableWidget {
        modal_id: Option<ModalLayerId>,
    },
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ModalFocusTrapEvent {
    ModalPushed {
        modal_id: ModalLayerId,
        priority: ModalTrapPriority,
        stack_index: usize,
        active_focus: Option<FocusWidgetId>,
        return_focus: Option<FocusWidgetId>,
    },
    ModalPreempted {
        evicted_modal_id: ModalLayerId,
        evicted_priority: ModalTrapPriority,
        by_modal_id: Option<ModalLayerId>,
    },
    ModalClosed {
        modal_id: ModalLayerId,
        was_top: bool,
        restored_focus: Option<FocusWidgetId>,
    },
    ReturnChainRewired {
        upper_modal_id: ModalLayerId,
        removed_modal_id: ModalLayerId,
        previous_return_focus: Option<FocusWidgetId>,
        new_return_focus: Option<FocusWidgetId>,
    },
    FocusChanged {
        modal_id: Option<ModalLayerId>,
        previous_focus: Option<FocusWidgetId>,
        new_focus: Option<FocusWidgetId>,
    },
    FocusIntercepted {
        active_modal_id: ModalLayerId,
        requested_widget_id: FocusWidgetId,
        active_focus: Option<FocusWidgetId>,
    },
    FocusFallbackApplied {
        modal_id: Option<ModalLayerId>,
        invalid_widget_id: FocusWidgetId,
        fallback_widget_id: Option<FocusWidgetId>,
    },
    DeadlockAutoPopped {
        modal_id: ModalLayerId,
        restored_focus: Option<FocusWidgetId>,
    },
}

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct ModalFocusTrapStats {
    pub total_pushed: u64,
    pub total_closed: u64,
    pub total_preempted: u64,
    pub total_rejected_priority: u64,
    pub total_rejected_capacity: u64,
    pub total_focus_intercepted: u64,
    pub total_focus_steps: u64,
    pub total_return_chain_rewired: u64,
    pub total_fallback_resolutions: u64,
    pub total_deadlock_auto_pops: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct UiModalFocusTrapStackGuardPieSnapshot {
    current_tick: u64,
    root_widgets: BTreeMap<FocusWidgetId, ModalFocusableWidget>,
    root_focus: Option<FocusWidgetId>,
    safe_fallback_focus: Option<FocusWidgetId>,
    stack: Vec<ModalTrapFrame>,
    stats: ModalFocusTrapStats,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UiModalFocusTrapStackGuard {
    config: ModalFocusTrapConfig,
    current_tick: u64,
    root_widgets: BTreeMap<FocusWidgetId, ModalFocusableWidget>,
    root_focus: Option<FocusWidgetId>,
    safe_fallback_focus: Option<FocusWidgetId>,
    stack: Vec<ModalTrapFrame>,
    stats: ModalFocusTrapStats,
    pie_snapshot: Option<UiModalFocusTrapStackGuardPieSnapshot>,
}

impl Default for UiModalFocusTrapStackGuard {
    fn default() -> Self {
        Self::with_defaults()
    }
}

impl UiModalFocusTrapStackGuard {
    pub fn new(config: ModalFocusTrapConfig) -> Result<Self, ModalFocusTrapError> {
        config.validate()?;
        Ok(Self {
            config,
            current_tick: 0,
            root_widgets: BTreeMap::new(),
            root_focus: None,
            safe_fallback_focus: None,
            stack: Vec::new(),
            stats: ModalFocusTrapStats::default(),
            pie_snapshot: None,
        })
    }

    #[must_use]
    pub fn with_defaults() -> Self {
        Self {
            config: ModalFocusTrapConfig::default(),
            current_tick: 0,
            root_widgets: BTreeMap::new(),
            root_focus: None,
            safe_fallback_focus: None,
            stack: Vec::new(),
            stats: ModalFocusTrapStats::default(),
            pie_snapshot: None,
        }
    }

    #[must_use]
    pub const fn config(&self) -> ModalFocusTrapConfig {
        self.config
    }

    #[must_use]
    pub const fn current_tick(&self) -> u64 {
        self.current_tick
    }

    pub fn tick(&mut self) -> u64 {
        self.advance_ticks(1)
    }

    pub fn advance_ticks(&mut self, delta_ticks: u64) -> u64 {
        self.current_tick = self.current_tick.saturating_add(delta_ticks);
        self.current_tick
    }

    #[must_use]
    pub fn stack_depth(&self) -> usize {
        self.stack.len()
    }

    #[must_use]
    pub fn is_stack_empty(&self) -> bool {
        self.stack.is_empty()
    }

    #[must_use]
    pub fn modal_stack(&self) -> &[ModalTrapFrame] {
        &self.stack
    }

    #[must_use]
    pub fn top_modal(&self) -> Option<&ModalTrapFrame> {
        self.stack.last()
    }

    #[must_use]
    pub fn get_modal(&self, modal_id: ModalLayerId) -> Option<&ModalTrapFrame> {
        self.stack.iter().find(|frame| frame.modal_id == modal_id)
    }

    #[must_use]
    pub fn active_modal_id(&self) -> Option<ModalLayerId> {
        self.stack.last().map(|frame| frame.modal_id)
    }

    #[must_use]
    pub fn active_focus(&self) -> Option<FocusWidgetId> {
        if let Some(top) = self.stack.last() {
            top.active_focus
        } else {
            self.root_focus
        }
    }

    #[must_use]
    pub const fn root_focus(&self) -> Option<FocusWidgetId> {
        self.root_focus
    }

    #[must_use]
    pub const fn safe_fallback_focus(&self) -> Option<FocusWidgetId> {
        self.safe_fallback_focus
    }

    #[must_use]
    pub const fn stats(&self) -> ModalFocusTrapStats {
        self.stats
    }

    #[must_use]
    pub fn is_empty_trap_guard_active(&self) -> bool {
        self.stack
            .last()
            .is_some_and(|frame| !frame.has_eligible_widget())
    }

    #[must_use]
    pub fn eligible_widgets_for_active_scope(&self) -> Vec<FocusWidgetId> {
        if let Some(top) = self.stack.last() {
            top.eligible_widgets()
        } else {
            sorted_eligible_widget_ids(&self.root_widgets)
        }
    }

    #[must_use]
    pub fn eligible_widgets_for_modal(&self, modal_id: ModalLayerId) -> Option<Vec<FocusWidgetId>> {
        self.get_modal(modal_id)
            .map(ModalTrapFrame::eligible_widgets)
    }

    pub fn set_safe_fallback_focus(
        &mut self,
        widget_id: Option<FocusWidgetId>,
    ) -> Result<(), ModalFocusTrapError> {
        if let Some(id) = widget_id
            && id.0 == 0
        {
            return Err(ModalFocusTrapError::ZeroWidgetId);
        }
        self.safe_fallback_focus = widget_id;
        Ok(())
    }

    pub fn set_root_widgets(
        &mut self,
        widgets: Vec<ModalFocusableWidget>,
        initial_focus: Option<FocusWidgetId>,
    ) -> Result<Vec<ModalFocusTrapEvent>, ModalFocusTrapError> {
        let map = build_widget_map(widgets)?;
        self.root_widgets = map;
        let previous = self.root_focus;
        let desired = initial_focus.or(self.root_focus);
        let mut events = Vec::new();
        let (resolved, fallback_applied) =
            self.resolve_focus_in_widgets(&self.root_widgets, desired, None);
        self.root_focus = resolved;
        if let Some(invalid_id) = fallback_applied {
            self.stats.total_fallback_resolutions =
                self.stats.total_fallback_resolutions.saturating_add(1);
            events.push(ModalFocusTrapEvent::FocusFallbackApplied {
                modal_id: None,
                invalid_widget_id: invalid_id,
                fallback_widget_id: resolved,
            });
        }
        if self.stack.is_empty() && previous != resolved {
            events.push(ModalFocusTrapEvent::FocusChanged {
                modal_id: None,
                previous_focus: previous,
                new_focus: resolved,
            });
        }
        Ok(events)
    }

    pub fn upsert_root_widget(
        &mut self,
        widget: ModalFocusableWidget,
    ) -> Result<Vec<ModalFocusTrapEvent>, ModalFocusTrapError> {
        if widget.id.0 == 0 {
            return Err(ModalFocusTrapError::ZeroWidgetId);
        }
        let previous_entry = self.root_widgets.insert(widget.id, widget);
        let mut events = Vec::new();
        if self.root_focus == Some(widget.id) && !widget.is_focus_eligible() {
            let previous = self.root_focus;
            let (resolved, _) = self.resolve_focus_in_widgets(
                &self.root_widgets,
                Some(widget.id),
                previous_entry.map(|w| w.tab_order),
            );
            self.root_focus = resolved;
            self.stats.total_fallback_resolutions =
                self.stats.total_fallback_resolutions.saturating_add(1);
            events.push(ModalFocusTrapEvent::FocusFallbackApplied {
                modal_id: None,
                invalid_widget_id: widget.id,
                fallback_widget_id: resolved,
            });
            if self.stack.is_empty() && previous != resolved {
                events.push(ModalFocusTrapEvent::FocusChanged {
                    modal_id: None,
                    previous_focus: previous,
                    new_focus: resolved,
                });
            }
        } else if self.root_focus.is_none() && widget.is_focus_eligible() && self.stack.is_empty() {
            self.root_focus = Some(widget.id);
            events.push(ModalFocusTrapEvent::FocusChanged {
                modal_id: None,
                previous_focus: None,
                new_focus: Some(widget.id),
            });
        }
        Ok(events)
    }

    pub fn remove_root_widget(
        &mut self,
        widget_id: FocusWidgetId,
    ) -> Result<Vec<ModalFocusTrapEvent>, ModalFocusTrapError> {
        let Some(removed) = self.root_widgets.remove(&widget_id) else {
            return Err(ModalFocusTrapError::WidgetNotFound { widget_id });
        };
        let mut events = Vec::new();
        if self.root_focus == Some(widget_id) {
            let (resolved, _) = self.resolve_focus_in_widgets(
                &self.root_widgets,
                Some(widget_id),
                Some(removed.tab_order),
            );
            self.root_focus = resolved;
            self.stats.total_fallback_resolutions =
                self.stats.total_fallback_resolutions.saturating_add(1);
            events.push(ModalFocusTrapEvent::FocusFallbackApplied {
                modal_id: None,
                invalid_widget_id: widget_id,
                fallback_widget_id: resolved,
            });
            if self.stack.is_empty() {
                events.push(ModalFocusTrapEvent::FocusChanged {
                    modal_id: None,
                    previous_focus: Some(widget_id),
                    new_focus: resolved,
                });
            }
        }
        Ok(events)
    }

    pub fn set_root_widget_state(
        &mut self,
        widget_id: FocusWidgetId,
        visible: bool,
        enabled: bool,
        focusable: bool,
    ) -> Result<Vec<ModalFocusTrapEvent>, ModalFocusTrapError> {
        let Some(&existing) = self.root_widgets.get(&widget_id) else {
            return Err(ModalFocusTrapError::WidgetNotFound { widget_id });
        };
        self.upsert_root_widget(existing.with_state(visible, enabled, focusable))
    }

    pub fn push_modal(
        &mut self,
        request: ModalTrapRequest,
    ) -> Result<(ModalPushDecision, Vec<ModalFocusTrapEvent>), ModalFocusTrapError> {
        if request.modal_id.0 == 0 {
            return Err(ModalFocusTrapError::ZeroModalId);
        }
        if self.stack.iter().any(|f| f.modal_id == request.modal_id) {
            return Err(ModalFocusTrapError::DuplicateModalId {
                modal_id: request.modal_id,
            });
        }
        let widget_map = build_widget_map(request.widgets)?;
        let has_eligible = widget_map
            .values()
            .any(ModalFocusableWidget::is_focus_eligible);
        if !has_eligible
            && self.config.empty_trap_deadlock_policy == EmptyTrapDeadlockPolicy::RejectEmptyTrap
        {
            return Err(ModalFocusTrapError::EmptyFocusableSet {
                modal_id: request.modal_id,
            });
        }

        if let Some(top) = self.stack.last()
            && request.priority < top.priority
            && self.config.preemption_policy == ModalPreemptionPolicy::StrictTopPriority
        {
            self.stats.total_rejected_priority =
                self.stats.total_rejected_priority.saturating_add(1);
            return Ok((
                ModalPushDecision::RejectedByHigherPriority {
                    modal_id: request.modal_id,
                    top_modal_id: top.modal_id,
                    top_priority: top.priority,
                },
                Vec::new(),
            ));
        }

        let mut events = Vec::new();
        let mut preempted_modal_id = None;

        if self.stack.len() >= self.config.max_stack_depth {
            let Some(victim_idx) = self.select_preemption_victim_index(request.priority) else {
                self.stats.total_rejected_capacity =
                    self.stats.total_rejected_capacity.saturating_add(1);
                return Ok((
                    ModalPushDecision::RejectedCapacity {
                        modal_id: request.modal_id,
                    },
                    Vec::new(),
                ));
            };

            let evicted =
                self.remove_stack_index_internal(victim_idx, Some(request.modal_id), &mut events);
            self.stats.total_preempted = self.stats.total_preempted.saturating_add(1);
            preempted_modal_id = Some(evicted.modal_id);
        }

        let insert_idx = match self.config.preemption_policy {
            ModalPreemptionPolicy::InsertBelowHigherPriority => {
                let mut pos = self.stack.len();
                while pos > 0 && self.stack[pos - 1].priority > request.priority {
                    pos -= 1;
                }
                pos
            }
            ModalPreemptionPolicy::StrictTopPriority
            | ModalPreemptionPolicy::RejectWhenFullNoPreempt => self.stack.len(),
        };

        let (initial_resolved, fallback_invalid) =
            self.resolve_focus_in_widgets(&widget_map, request.initial_focus, None);
        if let Some(invalid_id) = fallback_invalid {
            self.stats.total_fallback_resolutions =
                self.stats.total_fallback_resolutions.saturating_add(1);
            events.push(ModalFocusTrapEvent::FocusFallbackApplied {
                modal_id: Some(request.modal_id),
                invalid_widget_id: invalid_id,
                fallback_widget_id: initial_resolved,
            });
        }

        let is_top_push = insert_idx == self.stack.len();
        let captured_return_focus = if let Some(override_focus) = request.return_focus_override {
            Some(override_focus)
        } else if insert_idx == 0 {
            self.root_focus
        } else {
            self.stack[insert_idx - 1].active_focus
        };

        let previous_active_focus = self.active_focus();

        let frame = ModalTrapFrame {
            modal_id: request.modal_id,
            priority: request.priority,
            pushed_at_tick: self.current_tick,
            trap_scope_enforced: request.trap_scope_enforced,
            allow_preemption: request.allow_preemption,
            active_focus: initial_resolved,
            return_focus: captured_return_focus,
            widgets: widget_map,
        };

        self.stack.insert(insert_idx, frame);
        self.stats.total_pushed = self.stats.total_pushed.saturating_add(1);

        if !is_top_push {
            let upper_idx = insert_idx + 1;
            let upper_modal_id = self.stack[upper_idx].modal_id;
            let previous_return = self.stack[upper_idx].return_focus;
            let new_return = initial_resolved.or(captured_return_focus);
            self.stack[upper_idx].return_focus = new_return;
            self.stats.total_return_chain_rewired =
                self.stats.total_return_chain_rewired.saturating_add(1);
            events.push(ModalFocusTrapEvent::ReturnChainRewired {
                upper_modal_id,
                removed_modal_id: request.modal_id,
                previous_return_focus: previous_return,
                new_return_focus: new_return,
            });
        }

        events.push(ModalFocusTrapEvent::ModalPushed {
            modal_id: request.modal_id,
            priority: request.priority,
            stack_index: insert_idx,
            active_focus: initial_resolved,
            return_focus: captured_return_focus,
        });

        if is_top_push && previous_active_focus != initial_resolved {
            events.push(ModalFocusTrapEvent::FocusChanged {
                modal_id: Some(request.modal_id),
                previous_focus: previous_active_focus,
                new_focus: initial_resolved,
            });
        }

        let decision = if is_top_push {
            ModalPushDecision::PushedTop {
                modal_id: request.modal_id,
                active_focus: initial_resolved,
                preempted_modal_id,
            }
        } else {
            ModalPushDecision::InsertedBelowHigher {
                modal_id: request.modal_id,
                stack_index: insert_idx,
                preempted_modal_id,
            }
        };

        Ok((decision, events))
    }

    pub fn pop_modal(&mut self) -> Option<(ModalTrapFrame, Vec<ModalFocusTrapEvent>)> {
        let top_idx = self.stack.len().checked_sub(1)?;
        let mut events = Vec::new();
        let frame = self.close_stack_index_internal(top_idx, false, &mut events);
        Some((frame, events))
    }

    pub fn close_modal(
        &mut self,
        modal_id: ModalLayerId,
    ) -> Result<(ModalTrapFrame, Vec<ModalFocusTrapEvent>), ModalFocusTrapError> {
        let Some(idx) = self.stack.iter().position(|f| f.modal_id == modal_id) else {
            return Err(ModalFocusTrapError::ModalNotFound { modal_id });
        };
        let mut events = Vec::new();
        let frame = self.close_stack_index_internal(idx, false, &mut events);
        Ok((frame, events))
    }

    pub fn preempt_lower_priority(
        &mut self,
        min_priority: ModalTrapPriority,
    ) -> Vec<ModalFocusTrapEvent> {
        let mut events = Vec::new();
        loop {
            let Some(idx) = self
                .stack
                .iter()
                .position(|frame| frame.priority < min_priority && frame.allow_preemption)
            else {
                break;
            };
            let _ = self.remove_stack_index_internal(idx, None, &mut events);
            self.stats.total_preempted = self.stats.total_preempted.saturating_add(1);
        }
        events
    }

    pub fn recover_from_empty_trap(&mut self) -> Vec<ModalFocusTrapEvent> {
        let mut events = Vec::new();
        while let Some(top_idx) = self.stack.len().checked_sub(1) {
            if self.stack[top_idx].has_eligible_widget() {
                break;
            }
            let _ = self.close_stack_index_internal(top_idx, true, &mut events);
        }
        events
    }

    pub fn upsert_modal_widget(
        &mut self,
        modal_id: ModalLayerId,
        widget: ModalFocusableWidget,
    ) -> Result<Vec<ModalFocusTrapEvent>, ModalFocusTrapError> {
        if widget.id.0 == 0 {
            return Err(ModalFocusTrapError::ZeroWidgetId);
        }
        let Some(idx) = self.stack.iter().position(|f| f.modal_id == modal_id) else {
            return Err(ModalFocusTrapError::ModalNotFound { modal_id });
        };
        let previous_entry = self.stack[idx].widgets.insert(widget.id, widget);
        let mut events = Vec::new();
        self.reconcile_modal_after_widget_change(
            idx,
            widget.id,
            previous_entry.map(|w| w.tab_order),
            &mut events,
        );
        Ok(events)
    }

    pub fn remove_modal_widget(
        &mut self,
        modal_id: ModalLayerId,
        widget_id: FocusWidgetId,
    ) -> Result<Vec<ModalFocusTrapEvent>, ModalFocusTrapError> {
        let Some(idx) = self.stack.iter().position(|f| f.modal_id == modal_id) else {
            return Err(ModalFocusTrapError::ModalNotFound { modal_id });
        };
        let Some(removed) = self.stack[idx].widgets.remove(&widget_id) else {
            return Err(ModalFocusTrapError::WidgetNotFound { widget_id });
        };
        let mut events = Vec::new();
        self.reconcile_modal_after_widget_change(
            idx,
            widget_id,
            Some(removed.tab_order),
            &mut events,
        );
        Ok(events)
    }

    pub fn set_modal_widget_state(
        &mut self,
        modal_id: ModalLayerId,
        widget_id: FocusWidgetId,
        visible: bool,
        enabled: bool,
        focusable: bool,
    ) -> Result<Vec<ModalFocusTrapEvent>, ModalFocusTrapError> {
        let Some(idx) = self.stack.iter().position(|f| f.modal_id == modal_id) else {
            return Err(ModalFocusTrapError::ModalNotFound { modal_id });
        };
        let Some(&existing) = self.stack[idx].widgets.get(&widget_id) else {
            return Err(ModalFocusTrapError::WidgetNotFound { widget_id });
        };
        self.upsert_modal_widget(modal_id, existing.with_state(visible, enabled, focusable))
    }

    pub fn request_focus(
        &mut self,
        widget_id: FocusWidgetId,
    ) -> (FocusRequestDecision, Vec<ModalFocusTrapEvent>) {
        if let Some(top_idx) = self.stack.len().checked_sub(1) {
            let active_modal_id = self.stack[top_idx].modal_id;
            let active_focus = self.stack[top_idx].active_focus;
            let trap_enforced = self.stack[top_idx].trap_scope_enforced;

            if let Some(widget) = self.stack[top_idx].widgets.get(&widget_id).copied() {
                if widget.is_focus_eligible() {
                    self.stack[top_idx].active_focus = Some(widget_id);
                    let mut events = Vec::new();
                    if active_focus != Some(widget_id) {
                        events.push(ModalFocusTrapEvent::FocusChanged {
                            modal_id: Some(active_modal_id),
                            previous_focus: active_focus,
                            new_focus: Some(widget_id),
                        });
                    }
                    return (
                        FocusRequestDecision::Focused {
                            widget_id,
                            modal_id: Some(active_modal_id),
                        },
                        events,
                    );
                }
                return (
                    FocusRequestDecision::RejectedIneligible {
                        requested: widget_id,
                        modal_id: Some(active_modal_id),
                        active_focus,
                    },
                    Vec::new(),
                );
            }

            if trap_enforced {
                self.stats.total_focus_intercepted =
                    self.stats.total_focus_intercepted.saturating_add(1);
                let event = ModalFocusTrapEvent::FocusIntercepted {
                    active_modal_id,
                    requested_widget_id: widget_id,
                    active_focus,
                };
                return (
                    FocusRequestDecision::InterceptedOutOfTrap {
                        requested: widget_id,
                        active_modal_id,
                        active_focus,
                    },
                    vec![event],
                );
            }

            return (
                FocusRequestDecision::RejectedIneligible {
                    requested: widget_id,
                    modal_id: Some(active_modal_id),
                    active_focus,
                },
                Vec::new(),
            );
        }

        let previous = self.root_focus;
        if let Some(widget) = self.root_widgets.get(&widget_id).copied()
            && widget.is_focus_eligible()
        {
            self.root_focus = Some(widget_id);
            let mut events = Vec::new();
            if previous != Some(widget_id) {
                events.push(ModalFocusTrapEvent::FocusChanged {
                    modal_id: None,
                    previous_focus: previous,
                    new_focus: Some(widget_id),
                });
            }
            return (
                FocusRequestDecision::Focused {
                    widget_id,
                    modal_id: None,
                },
                events,
            );
        }

        (
            FocusRequestDecision::RejectedIneligible {
                requested: widget_id,
                modal_id: None,
                active_focus: previous,
            },
            Vec::new(),
        )
    }

    pub fn step_focus(
        &mut self,
        direction: FocusStepDirection,
    ) -> (FocusRequestDecision, Vec<ModalFocusTrapEvent>) {
        self.stats.total_focus_steps = self.stats.total_focus_steps.saturating_add(1);
        let active_modal_id = self.active_modal_id();
        let eligible = self.eligible_widgets_for_active_scope();

        if eligible.is_empty() {
            let previous = self.active_focus();
            if let Some(top) = self.stack.last_mut() {
                top.active_focus = None;
            } else {
                self.root_focus = None;
            }
            let mut events = Vec::new();
            if previous.is_some() {
                events.push(ModalFocusTrapEvent::FocusChanged {
                    modal_id: active_modal_id,
                    previous_focus: previous,
                    new_focus: None,
                });
            }
            return (
                FocusRequestDecision::NoFocusableWidget {
                    modal_id: active_modal_id,
                },
                events,
            );
        }

        let current = self.active_focus();
        let next_widget = match current.and_then(|id| eligible.iter().position(|&x| x == id)) {
            Some(pos) => match direction {
                FocusStepDirection::Forward => eligible[(pos + 1) % eligible.len()],
                FocusStepDirection::Backward => {
                    eligible[(pos + eligible.len() - 1) % eligible.len()]
                }
            },
            None => match direction {
                FocusStepDirection::Forward => eligible[0],
                FocusStepDirection::Backward => eligible[eligible.len() - 1],
            },
        };

        if let Some(top) = self.stack.last_mut() {
            top.active_focus = Some(next_widget);
        } else {
            self.root_focus = Some(next_widget);
        }

        let mut events = Vec::new();
        if current != Some(next_widget) {
            events.push(ModalFocusTrapEvent::FocusChanged {
                modal_id: active_modal_id,
                previous_focus: current,
                new_focus: Some(next_widget),
            });
        }

        (
            FocusRequestDecision::Focused {
                widget_id: next_widget,
                modal_id: active_modal_id,
            },
            events,
        )
    }

    pub fn reset_for_pie(&mut self) {
        self.current_tick = 0;
        self.root_widgets.clear();
        self.root_focus = None;
        self.safe_fallback_focus = None;
        self.stack.clear();
        self.stats = ModalFocusTrapStats::default();
    }

    #[must_use]
    pub fn state_digest(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(UI_MODAL_FOCUS_TRAP_STACK_GUARD_STATE_HASH_DOMAIN);

        hasher.write_u64(self.config.max_stack_depth as u64);
        hasher.write_u32(u32::from(self.config.fallback_policy.as_u8()));
        hasher.write_u32(u32::from(self.config.preemption_policy.as_u8()));
        hasher.write_u32(u32::from(self.config.empty_trap_deadlock_policy.as_u8()));

        hasher.write_u64(self.current_tick);
        write_opt_widget_id(&mut hasher, self.root_focus);
        write_opt_widget_id(&mut hasher, self.safe_fallback_focus);
        write_widget_map(&mut hasher, &self.root_widgets);

        hasher.write_u64(self.stack.len() as u64);
        for frame in &self.stack {
            hasher.write_u64(frame.modal_id.0);
            hasher.write_u32(u32::from(frame.priority.as_u8()));
            hasher.write_u64(frame.pushed_at_tick);
            hasher.write_u32(u32::from(frame.trap_scope_enforced));
            hasher.write_u32(u32::from(frame.allow_preemption));
            write_opt_widget_id(&mut hasher, frame.active_focus);
            write_opt_widget_id(&mut hasher, frame.return_focus);
            write_widget_map(&mut hasher, &frame.widgets);
        }

        hasher.write_u64(self.stats.total_pushed);
        hasher.write_u64(self.stats.total_closed);
        hasher.write_u64(self.stats.total_preempted);
        hasher.write_u64(self.stats.total_rejected_priority);
        hasher.write_u64(self.stats.total_rejected_capacity);
        hasher.write_u64(self.stats.total_focus_intercepted);
        hasher.write_u64(self.stats.total_focus_steps);
        hasher.write_u64(self.stats.total_return_chain_rewired);
        hasher.write_u64(self.stats.total_fallback_resolutions);
        hasher.write_u64(self.stats.total_deadlock_auto_pops);

        hasher.finalize()
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        self.state_digest()
    }

    #[must_use]
    pub fn state_hash_hex(&self) -> String {
        hash_to_hex(&self.state_digest())
    }

    fn select_preemption_victim_index(
        &self,
        incoming_priority: ModalTrapPriority,
    ) -> Option<usize> {
        if self.config.preemption_policy == ModalPreemptionPolicy::RejectWhenFullNoPreempt {
            return None;
        }
        self.stack
            .iter()
            .enumerate()
            .filter(|(_, frame)| frame.allow_preemption && frame.priority < incoming_priority)
            .min_by_key(|(_, frame)| (frame.priority, frame.pushed_at_tick, frame.modal_id))
            .map(|(idx, _)| idx)
    }

    fn remove_stack_index_internal(
        &mut self,
        idx: usize,
        by_modal_id: Option<ModalLayerId>,
        events: &mut Vec<ModalFocusTrapEvent>,
    ) -> ModalTrapFrame {
        let was_top = idx + 1 == self.stack.len();
        let evicted = self.stack.remove(idx);
        events.push(ModalFocusTrapEvent::ModalPreempted {
            evicted_modal_id: evicted.modal_id,
            evicted_priority: evicted.priority,
            by_modal_id,
        });

        if !was_top {
            self.rewire_upper_return_chain(idx, &evicted, events);
        } else {
            let _ = self.restore_focus_after_top_removed(
                evicted.active_focus,
                evicted.return_focus,
                events,
            );
        }
        evicted
    }

    fn close_stack_index_internal(
        &mut self,
        idx: usize,
        is_deadlock_auto_pop: bool,
        events: &mut Vec<ModalFocusTrapEvent>,
    ) -> ModalTrapFrame {
        let was_top = idx + 1 == self.stack.len();
        let closed = self.stack.remove(idx);
        self.stats.total_closed = self.stats.total_closed.saturating_add(1);

        let restored_focus = if was_top {
            self.restore_focus_after_top_removed(closed.active_focus, closed.return_focus, events)
        } else {
            self.rewire_upper_return_chain(idx, &closed, events);
            self.active_focus()
        };

        if is_deadlock_auto_pop {
            self.stats.total_deadlock_auto_pops =
                self.stats.total_deadlock_auto_pops.saturating_add(1);
            events.push(ModalFocusTrapEvent::DeadlockAutoPopped {
                modal_id: closed.modal_id,
                restored_focus,
            });
        } else {
            events.push(ModalFocusTrapEvent::ModalClosed {
                modal_id: closed.modal_id,
                was_top,
                restored_focus,
            });
        }

        closed
    }

    fn rewire_upper_return_chain(
        &mut self,
        upper_idx: usize,
        removed: &ModalTrapFrame,
        events: &mut Vec<ModalFocusTrapEvent>,
    ) {
        if upper_idx >= self.stack.len() {
            return;
        }
        let upper_modal_id = self.stack[upper_idx].modal_id;
        let previous_return = self.stack[upper_idx].return_focus;
        let inherited = removed.return_focus.or_else(|| {
            if upper_idx == 0 {
                self.root_focus
            } else {
                self.stack[upper_idx - 1].active_focus
            }
        });
        self.stack[upper_idx].return_focus = inherited;
        self.stats.total_return_chain_rewired =
            self.stats.total_return_chain_rewired.saturating_add(1);
        events.push(ModalFocusTrapEvent::ReturnChainRewired {
            upper_modal_id,
            removed_modal_id: removed.modal_id,
            previous_return_focus: previous_return,
            new_return_focus: inherited,
        });
    }

    fn restore_focus_after_top_removed(
        &mut self,
        previous_active_focus: Option<FocusWidgetId>,
        return_target: Option<FocusWidgetId>,
        events: &mut Vec<ModalFocusTrapEvent>,
    ) -> Option<FocusWidgetId> {
        if let Some(new_top_idx) = self.stack.len().checked_sub(1) {
            let new_top_id = self.stack[new_top_idx].modal_id;
            let desired = return_target.or(self.stack[new_top_idx].active_focus);
            let (resolved, fallback_invalid) =
                self.resolve_focus_in_widgets(&self.stack[new_top_idx].widgets, desired, None);
            self.stack[new_top_idx].active_focus = resolved;

            if let Some(invalid_id) = fallback_invalid {
                self.stats.total_fallback_resolutions =
                    self.stats.total_fallback_resolutions.saturating_add(1);
                events.push(ModalFocusTrapEvent::FocusFallbackApplied {
                    modal_id: Some(new_top_id),
                    invalid_widget_id: invalid_id,
                    fallback_widget_id: resolved,
                });
            }
            if previous_active_focus != resolved {
                events.push(ModalFocusTrapEvent::FocusChanged {
                    modal_id: Some(new_top_id),
                    previous_focus: previous_active_focus,
                    new_focus: resolved,
                });
            }

            if resolved.is_none()
                && !self.stack[new_top_idx].has_eligible_widget()
                && matches!(
                    self.config.empty_trap_deadlock_policy,
                    EmptyTrapDeadlockPolicy::AutoPopOnEmptyTrap
                        | EmptyTrapDeadlockPolicy::RejectEmptyTrap
                )
            {
                let _ = self.close_stack_index_internal(new_top_idx, true, events);
                return self.active_focus();
            }

            resolved
        } else {
            let desired = return_target.or(self.root_focus);
            let (resolved, fallback_invalid) =
                self.resolve_focus_in_widgets(&self.root_widgets, desired, None);
            self.root_focus = resolved;

            if let Some(invalid_id) = fallback_invalid {
                self.stats.total_fallback_resolutions =
                    self.stats.total_fallback_resolutions.saturating_add(1);
                events.push(ModalFocusTrapEvent::FocusFallbackApplied {
                    modal_id: None,
                    invalid_widget_id: invalid_id,
                    fallback_widget_id: resolved,
                });
            }
            if previous_active_focus != resolved {
                events.push(ModalFocusTrapEvent::FocusChanged {
                    modal_id: None,
                    previous_focus: previous_active_focus,
                    new_focus: resolved,
                });
            }
            resolved
        }
    }

    fn reconcile_modal_after_widget_change(
        &mut self,
        idx: usize,
        changed_widget_id: FocusWidgetId,
        previous_tab_order: Option<u32>,
        events: &mut Vec<ModalFocusTrapEvent>,
    ) {
        let is_top = idx + 1 == self.stack.len();
        let modal_id = self.stack[idx].modal_id;
        let current_focus = self.stack[idx].active_focus;

        let current_still_valid = current_focus.is_some_and(|id| {
            self.stack[idx]
                .widgets
                .get(&id)
                .is_some_and(ModalFocusableWidget::is_focus_eligible)
        });

        if current_focus.is_some() && !current_still_valid {
            let (resolved, _) = self.resolve_focus_in_widgets(
                &self.stack[idx].widgets,
                current_focus,
                previous_tab_order,
            );
            self.stack[idx].active_focus = resolved;
            self.stats.total_fallback_resolutions =
                self.stats.total_fallback_resolutions.saturating_add(1);
            events.push(ModalFocusTrapEvent::FocusFallbackApplied {
                modal_id: Some(modal_id),
                invalid_widget_id: current_focus.unwrap_or(changed_widget_id),
                fallback_widget_id: resolved,
            });
            if is_top && current_focus != resolved {
                events.push(ModalFocusTrapEvent::FocusChanged {
                    modal_id: Some(modal_id),
                    previous_focus: current_focus,
                    new_focus: resolved,
                });
            }
        } else if current_focus.is_none()
            && self.stack[idx]
                .widgets
                .get(&changed_widget_id)
                .is_some_and(ModalFocusableWidget::is_focus_eligible)
        {
            self.stack[idx].active_focus = Some(changed_widget_id);
            if is_top {
                events.push(ModalFocusTrapEvent::FocusChanged {
                    modal_id: Some(modal_id),
                    previous_focus: None,
                    new_focus: Some(changed_widget_id),
                });
            }
        }

        if is_top
            && !self.stack[idx].has_eligible_widget()
            && matches!(
                self.config.empty_trap_deadlock_policy,
                EmptyTrapDeadlockPolicy::AutoPopOnEmptyTrap
                    | EmptyTrapDeadlockPolicy::RejectEmptyTrap
            )
        {
            let _ = self.close_stack_index_internal(idx, true, events);
        }
    }

    fn resolve_focus_in_widgets(
        &self,
        widgets: &BTreeMap<FocusWidgetId, ModalFocusableWidget>,
        desired: Option<FocusWidgetId>,
        removed_tab_order: Option<u32>,
    ) -> (Option<FocusWidgetId>, Option<FocusWidgetId>) {
        if let Some(target_id) = desired
            && let Some(widget) = widgets.get(&target_id)
            && widget.is_focus_eligible()
        {
            return (Some(target_id), None);
        }

        let eligible_entries: Vec<ModalFocusableWidget> = {
            let mut list: Vec<ModalFocusableWidget> = widgets
                .values()
                .copied()
                .filter(ModalFocusableWidget::is_focus_eligible)
                .collect();
            list.sort_by_key(|w| (w.tab_order, w.id));
            list
        };

        let resolved = if eligible_entries.is_empty() {
            None
        } else {
            match self.config.fallback_policy {
                ModalFocusFallbackPolicy::FirstEligibleInScope => Some(eligible_entries[0].id),
                ModalFocusFallbackPolicy::NearestTabOrderInScope => {
                    let target_tab = removed_tab_order
                        .or_else(|| desired.and_then(|id| widgets.get(&id).map(|w| w.tab_order)));
                    if let Some(ref_tab) = target_tab {
                        eligible_entries
                            .iter()
                            .min_by_key(|w| (w.tab_order.abs_diff(ref_tab), w.tab_order, w.id))
                            .map(|w| w.id)
                    } else {
                        Some(eligible_entries[0].id)
                    }
                }
                ModalFocusFallbackPolicy::SafeFallbackThenFirst => {
                    if let Some(safe_id) = self.safe_fallback_focus
                        && widgets
                            .get(&safe_id)
                            .is_some_and(ModalFocusableWidget::is_focus_eligible)
                    {
                        Some(safe_id)
                    } else {
                        Some(eligible_entries[0].id)
                    }
                }
            }
        };

        (resolved, desired)
    }
}

impl PieParticipant for UiModalFocusTrapStackGuard {
    fn participant_name(&self) -> &'static str {
        UI_MODAL_FOCUS_TRAP_STACK_GUARD_PIE_PARTICIPANT_NAME
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(UiModalFocusTrapStackGuardPieSnapshot {
            current_tick: self.current_tick,
            root_widgets: self.root_widgets.clone(),
            root_focus: self.root_focus,
            safe_fallback_focus: self.safe_fallback_focus,
            stack: self.stack.clone(),
            stats: self.stats,
        });
    }

    fn reset_pie_state(&mut self) {
        self.reset_for_pie();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.current_tick = snapshot.current_tick;
            self.root_widgets = snapshot.root_widgets;
            self.root_focus = snapshot.root_focus;
            self.safe_fallback_focus = snapshot.safe_fallback_focus;
            self.stack = snapshot.stack;
            self.stats = snapshot.stats;
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        self.state_digest()
    }
}

fn build_widget_map(
    widgets: Vec<ModalFocusableWidget>,
) -> Result<BTreeMap<FocusWidgetId, ModalFocusableWidget>, ModalFocusTrapError> {
    let mut seen = BTreeSet::new();
    let mut map = BTreeMap::new();
    for widget in widgets {
        if widget.id.0 == 0 {
            return Err(ModalFocusTrapError::ZeroWidgetId);
        }
        if !seen.insert(widget.id) {
            return Err(ModalFocusTrapError::DuplicateWidgetId {
                widget_id: widget.id,
            });
        }
        map.insert(widget.id, widget);
    }
    Ok(map)
}

fn sorted_eligible_widget_ids(
    widgets: &BTreeMap<FocusWidgetId, ModalFocusableWidget>,
) -> Vec<FocusWidgetId> {
    let mut entries: Vec<(u32, FocusWidgetId)> = widgets
        .values()
        .filter(|w| w.is_focus_eligible())
        .map(|w| (w.tab_order, w.id))
        .collect();
    entries.sort_unstable();
    entries.into_iter().map(|(_, id)| id).collect()
}

fn write_opt_widget_id(hasher: &mut Blake3Hasher, id: Option<FocusWidgetId>) {
    match id {
        Some(widget_id) => {
            hasher.write_u32(1);
            hasher.write_u64(widget_id.0);
        }
        None => {
            hasher.write_u32(0);
        }
    }
}

fn write_widget_map(
    hasher: &mut Blake3Hasher,
    widgets: &BTreeMap<FocusWidgetId, ModalFocusableWidget>,
) {
    hasher.write_u64(widgets.len() as u64);
    for (id, widget) in widgets {
        hasher.write_u64(id.0);
        hasher.write_u32(widget.tab_order);
        hasher.write_u32(u32::from(widget.visible));
        hasher.write_u32(u32::from(widget.enabled));
        hasher.write_u32(u32::from(widget.focusable));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_validation_rejects_out_of_range_depth() {
        let mut cfg = ModalFocusTrapConfig::default();
        assert!(cfg.validate().is_ok());

        cfg.max_stack_depth = 0;
        assert!(matches!(
            UiModalFocusTrapStackGuard::new(cfg),
            Err(ModalFocusTrapError::InvalidMaxStackDepth { provided: 0, .. })
        ));

        cfg.max_stack_depth = MAX_MODAL_FOCUS_TRAP_STACK_DEPTH + 1;
        assert!(matches!(
            UiModalFocusTrapStackGuard::new(cfg),
            Err(ModalFocusTrapError::InvalidMaxStackDepth { .. })
        ));
    }

    #[test]
    fn push_intercept_and_cycle_focus_within_top_modal() {
        let mut guard = UiModalFocusTrapStackGuard::with_defaults();
        let _ = guard
            .set_root_widgets(
                vec![
                    ModalFocusableWidget::new(FocusWidgetId(10), 0),
                    ModalFocusableWidget::new(FocusWidgetId(11), 1),
                ],
                Some(FocusWidgetId(11)),
            )
            .expect("root widgets");
        assert_eq!(guard.active_focus(), Some(FocusWidgetId(11)));

        let req = ModalTrapRequest::new(
            ModalLayerId(1),
            ModalTrapPriority::Normal,
            vec![
                ModalFocusableWidget::new(FocusWidgetId(102), 20),
                ModalFocusableWidget::new(FocusWidgetId(101), 10),
                ModalFocusableWidget::new(FocusWidgetId(103), 15).with_state(false, true, true),
            ],
        );
        let (decision, _) = guard.push_modal(req).expect("push modal");
        assert_eq!(
            decision,
            ModalPushDecision::PushedTop {
                modal_id: ModalLayerId(1),
                active_focus: Some(FocusWidgetId(101)),
                preempted_modal_id: None,
            }
        );

        let (intercepted, events) = guard.request_focus(FocusWidgetId(10));
        assert_eq!(
            intercepted,
            FocusRequestDecision::InterceptedOutOfTrap {
                requested: FocusWidgetId(10),
                active_modal_id: ModalLayerId(1),
                active_focus: Some(FocusWidgetId(101)),
            }
        );
        assert_eq!(events.len(), 1);
        assert_eq!(guard.stats().total_focus_intercepted, 1);

        let (fwd1, _) = guard.step_focus(FocusStepDirection::Forward);
        assert_eq!(
            fwd1,
            FocusRequestDecision::Focused {
                widget_id: FocusWidgetId(102),
                modal_id: Some(ModalLayerId(1)),
            }
        );
        let (fwd2, _) = guard.step_focus(FocusStepDirection::Forward);
        assert_eq!(
            fwd2,
            FocusRequestDecision::Focused {
                widget_id: FocusWidgetId(101),
                modal_id: Some(ModalLayerId(1)),
            }
        );
        let (bwd, _) = guard.step_focus(FocusStepDirection::Backward);
        assert_eq!(
            bwd,
            FocusRequestDecision::Focused {
                widget_id: FocusWidgetId(102),
                modal_id: Some(ModalLayerId(1)),
            }
        );

        let (closed, _) = guard.pop_modal().expect("pop modal");
        assert_eq!(closed.modal_id, ModalLayerId(1));
        assert_eq!(guard.active_focus(), Some(FocusWidgetId(11)));
    }

    #[test]
    fn pie_participant_roundtrip_preserves_digest() {
        let mut guard = UiModalFocusTrapStackGuard::with_defaults();
        let _ = guard
            .set_root_widgets(
                vec![ModalFocusableWidget::new(FocusWidgetId(1), 0)],
                Some(FocusWidgetId(1)),
            )
            .expect("root");
        let _ = guard
            .push_modal(ModalTrapRequest::new(
                ModalLayerId(1),
                ModalTrapPriority::High,
                vec![ModalFocusableWidget::new(FocusWidgetId(10), 0)],
            ))
            .expect("modal");
        let _ = guard.advance_ticks(5);

        assert_eq!(
            guard.participant_name(),
            UI_MODAL_FOCUS_TRAP_STACK_GUARD_PIE_PARTICIPANT_NAME
        );
        let baseline = guard.state_digest();
        assert_eq!(baseline, PieParticipant::state_hash(&guard));
        assert_eq!(guard.state_hash_hex().len(), 64);

        guard.capture_pie_snapshot();
        guard.reset_pie_state();
        assert!(guard.is_stack_empty());
        assert_eq!(guard.current_tick(), 0);
        assert_ne!(guard.state_digest(), baseline);

        let _ = guard
            .push_modal(ModalTrapRequest::new(
                ModalLayerId(99),
                ModalTrapPriority::Critical,
                vec![ModalFocusableWidget::new(FocusWidgetId(999), 0)],
            ))
            .expect("pie modal");

        guard.restore_pie_snapshot();
        assert_eq!(guard.state_digest(), baseline);
        assert_eq!(guard.stack_depth(), 1);
        assert_eq!(guard.current_tick(), 5);
    }
}
