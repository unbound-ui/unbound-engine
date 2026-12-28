use std::collections::{BTreeMap, BTreeSet};

use unbound_engine_core::{
    Blake3Hasher, DeterministicHasher, hash::canonical_f32_bits, hash_to_hex,
};

const FOCUS_NAV_STATE_DOMAIN: &[u8] = b"unbound-engine-ui::focus_navigation::state::v1";
const FOCUS_NAV_AUDIT_DOMAIN: &[u8] = b"unbound-engine-ui::focus_navigation::audit::v1";

/// Stable, deterministic identifier for a focusable UI node.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FocusNodeId(pub u64);

impl FocusNodeId {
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

/// Stable, deterministic identifier for a focus scope / modal group.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FocusScopeId(pub u64);

impl FocusScopeId {
    pub const ROOT: Self = Self(0);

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

/// Axis-aligned 2D layout rectangle for spatial focus routing.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct FocusBounds {
    pub x: f32,
    pub y: f32,
    pub width: f32,
    pub height: f32,
}

impl FocusBounds {
    #[must_use]
    pub const fn new(x: f32, y: f32, width: f32, height: f32) -> Self {
        Self {
            x,
            y,
            width,
            height,
        }
    }

    #[must_use]
    pub const fn from_rect(rect: [f32; 4]) -> Self {
        Self {
            x: rect[0],
            y: rect[1],
            width: rect[2],
            height: rect[3],
        }
    }

    #[must_use]
    pub const fn to_rect(self) -> [f32; 4] {
        [self.x, self.y, self.width, self.height]
    }

    #[must_use]
    pub fn is_valid(self) -> bool {
        self.x.is_finite()
            && self.y.is_finite()
            && self.width.is_finite()
            && self.height.is_finite()
            && self.width > 0.0
            && self.height > 0.0
    }

    #[must_use]
    pub fn center(self) -> (f32, f32) {
        (self.x + self.width * 0.5, self.y + self.height * 0.5)
    }

    #[must_use]
    pub fn min_x(self) -> f32 {
        self.x
    }

    #[must_use]
    pub fn max_x(self) -> f32 {
        self.x + self.width
    }

    #[must_use]
    pub fn min_y(self) -> f32 {
        self.y
    }

    #[must_use]
    pub fn max_y(self) -> f32 {
        self.y + self.height
    }
}

/// Logical and spatial navigation directions for gamepad and keyboard input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FocusDirection {
    Up,
    Down,
    Left,
    Right,
    Next,
    Prev,
}

impl FocusDirection {
    #[must_use]
    pub const fn is_spatial(self) -> bool {
        matches!(self, Self::Up | Self::Down | Self::Left | Self::Right)
    }

    #[must_use]
    pub const fn is_horizontal(self) -> bool {
        matches!(self, Self::Left | Self::Right)
    }

    #[must_use]
    pub const fn is_vertical(self) -> bool {
        matches!(self, Self::Up | Self::Down)
    }

    #[must_use]
    pub const fn unit_vector(self) -> Option<(f32, f32)> {
        match self {
            Self::Up => Some((0.0, -1.0)),
            Self::Down => Some((0.0, 1.0)),
            Self::Left => Some((-1.0, 0.0)),
            Self::Right => Some((1.0, 0.0)),
            Self::Next | Self::Prev => None,
        }
    }

    #[must_use]
    const fn discriminant(self) -> u8 {
        match self {
            Self::Up => 1,
            Self::Down => 2,
            Self::Left => 3,
            Self::Right => 4,
            Self::Next => 5,
            Self::Prev => 6,
        }
    }
}

/// Explicit per-direction neighbor overrides for a focus node.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct FocusNeighbors {
    pub up: Option<FocusNodeId>,
    pub down: Option<FocusNodeId>,
    pub left: Option<FocusNodeId>,
    pub right: Option<FocusNodeId>,
    pub next: Option<FocusNodeId>,
    pub prev: Option<FocusNodeId>,
}

impl FocusNeighbors {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            up: None,
            down: None,
            left: None,
            right: None,
            next: None,
            prev: None,
        }
    }

    #[must_use]
    pub const fn with_up(mut self, target: FocusNodeId) -> Self {
        self.up = Some(target);
        self
    }

    #[must_use]
    pub const fn with_down(mut self, target: FocusNodeId) -> Self {
        self.down = Some(target);
        self
    }

    #[must_use]
    pub const fn with_left(mut self, target: FocusNodeId) -> Self {
        self.left = Some(target);
        self
    }

    #[must_use]
    pub const fn with_right(mut self, target: FocusNodeId) -> Self {
        self.right = Some(target);
        self
    }

    #[must_use]
    pub const fn with_next(mut self, target: FocusNodeId) -> Self {
        self.next = Some(target);
        self
    }

    #[must_use]
    pub const fn with_prev(mut self, target: FocusNodeId) -> Self {
        self.prev = Some(target);
        self
    }

    #[must_use]
    pub const fn get(self, direction: FocusDirection) -> Option<FocusNodeId> {
        match direction {
            FocusDirection::Up => self.up,
            FocusDirection::Down => self.down,
            FocusDirection::Left => self.left,
            FocusDirection::Right => self.right,
            FocusDirection::Next => self.next,
            FocusDirection::Prev => self.prev,
        }
    }
}

/// Focusable node registered in the deterministic focus navigation grid.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FocusNode {
    pub id: FocusNodeId,
    pub scope: FocusScopeId,
    pub bounds: FocusBounds,
    pub enabled: bool,
    pub visible: bool,
    pub focusable: bool,
    pub tab_index: i32,
    pub neighbors: FocusNeighbors,
}

impl FocusNode {
    #[must_use]
    pub const fn new(id: FocusNodeId, scope: FocusScopeId, bounds: FocusBounds) -> Self {
        Self {
            id,
            scope,
            bounds,
            enabled: true,
            visible: true,
            focusable: true,
            tab_index: 0,
            neighbors: FocusNeighbors::new(),
        }
    }

    #[must_use]
    pub const fn with_enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }

    #[must_use]
    pub const fn with_visible(mut self, visible: bool) -> Self {
        self.visible = visible;
        self
    }

    #[must_use]
    pub const fn with_focusable(mut self, focusable: bool) -> Self {
        self.focusable = focusable;
        self
    }

    #[must_use]
    pub const fn with_tab_index(mut self, tab_index: i32) -> Self {
        self.tab_index = tab_index;
        self
    }

    #[must_use]
    pub const fn with_neighbors(mut self, neighbors: FocusNeighbors) -> Self {
        self.neighbors = neighbors;
        self
    }

    #[must_use]
    pub fn is_eligible(&self) -> bool {
        self.enabled && self.visible && self.focusable && self.bounds.is_valid()
    }
}

/// Boundary behavior when spatial navigation hits the edge of a scope.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FocusBoundaryBehavior {
    #[default]
    Clamp,
    Wrap,
}

impl FocusBoundaryBehavior {
    #[must_use]
    const fn discriminant(self) -> u8 {
        match self {
            Self::Clamp => 1,
            Self::Wrap => 2,
        }
    }
}

/// Configuration for a focus scope (wrapping, modal trap, default focus target).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FocusScopeConfig {
    pub id: FocusScopeId,
    pub parent: Option<FocusScopeId>,
    pub horizontal_boundary: FocusBoundaryBehavior,
    pub vertical_boundary: FocusBoundaryBehavior,
    pub tab_wrap: bool,
    pub trap_focus: bool,
    pub default_focus: Option<FocusNodeId>,
}

impl FocusScopeConfig {
    #[must_use]
    pub const fn new(id: FocusScopeId) -> Self {
        Self {
            id,
            parent: None,
            horizontal_boundary: FocusBoundaryBehavior::Clamp,
            vertical_boundary: FocusBoundaryBehavior::Clamp,
            tab_wrap: true,
            trap_focus: false,
            default_focus: None,
        }
    }

    #[must_use]
    pub const fn modal(id: FocusScopeId) -> Self {
        Self {
            id,
            parent: None,
            horizontal_boundary: FocusBoundaryBehavior::Clamp,
            vertical_boundary: FocusBoundaryBehavior::Clamp,
            tab_wrap: true,
            trap_focus: true,
            default_focus: None,
        }
    }

    #[must_use]
    pub const fn with_parent(mut self, parent: FocusScopeId) -> Self {
        self.parent = Some(parent);
        self
    }

    #[must_use]
    pub const fn with_horizontal_boundary(mut self, behavior: FocusBoundaryBehavior) -> Self {
        self.horizontal_boundary = behavior;
        self
    }

    #[must_use]
    pub const fn with_vertical_boundary(mut self, behavior: FocusBoundaryBehavior) -> Self {
        self.vertical_boundary = behavior;
        self
    }

    #[must_use]
    pub const fn with_wrap_xy(mut self, wrap_x: bool, wrap_y: bool) -> Self {
        self.horizontal_boundary = if wrap_x {
            FocusBoundaryBehavior::Wrap
        } else {
            FocusBoundaryBehavior::Clamp
        };
        self.vertical_boundary = if wrap_y {
            FocusBoundaryBehavior::Wrap
        } else {
            FocusBoundaryBehavior::Clamp
        };
        self
    }

    #[must_use]
    pub const fn with_tab_wrap(mut self, tab_wrap: bool) -> Self {
        self.tab_wrap = tab_wrap;
        self
    }

    #[must_use]
    pub const fn with_trap_focus(mut self, trap_focus: bool) -> Self {
        self.trap_focus = trap_focus;
        self
    }

    #[must_use]
    pub const fn with_default_focus(mut self, target: FocusNodeId) -> Self {
        self.default_focus = Some(target);
        self
    }
}

/// Fallback selection policy when the focused node becomes invalid, hidden, disabled, or removed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FocusFallbackPolicy {
    /// Prefer scope `default_focus`, then nearest spatial node to the lost node, then Tab order.
    #[default]
    ScopeDefaultThenNearest,
    /// Prefer nearest spatial node to the lost node, then scope `default_focus`, then Tab order.
    NearestSpatial,
    /// Prefer the first eligible node in deterministic `(tab_index, id)` order.
    TabOrderFirst,
    /// Prefer the eligible node with the lowest stable `FocusNodeId`.
    LowestNodeId,
}

impl FocusFallbackPolicy {
    #[must_use]
    const fn discriminant(self) -> u8 {
        match self {
            Self::ScopeDefaultThenNearest => 1,
            Self::NearestSpatial => 2,
            Self::TabOrderFirst => 3,
            Self::LowestNodeId => 4,
        }
    }
}

/// Deterministic cost-function weights and tie-breaking parameters for spatial routing.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SpatialRoutingConfig {
    /// Weight applied to orthogonal offset and cross-axis gap relative to primary projection distance.
    pub orthogonal_weight: f32,
    /// Secondary weight applied to primary-axis center distance.
    pub primary_center_weight: f32,
    /// When enabled, candidates with positive cross-axis interval overlap are preferred over non-overlapping ones.
    pub prefer_cross_overlap: bool,
    /// Epsilon used for deterministic floating-point tie detection before falling back to secondary keys.
    pub tie_epsilon: f32,
    /// Maximum hops followed along explicit neighbor overrides when skipping disabled/hidden nodes.
    pub max_explicit_hops: usize,
}

impl Default for SpatialRoutingConfig {
    fn default() -> Self {
        Self {
            orthogonal_weight: 2.5,
            primary_center_weight: 0.25,
            prefer_cross_overlap: true,
            tie_epsilon: 1e-4,
            max_explicit_hops: 32,
        }
    }
}

impl SpatialRoutingConfig {
    #[must_use]
    fn sanitized(self) -> Self {
        let defaults = Self::default();
        Self {
            orthogonal_weight: sanitize_non_neg(self.orthogonal_weight, defaults.orthogonal_weight),
            primary_center_weight: sanitize_non_neg(
                self.primary_center_weight,
                defaults.primary_center_weight,
            ),
            prefer_cross_overlap: self.prefer_cross_overlap,
            tie_epsilon: if self.tie_epsilon.is_finite() && self.tie_epsilon > 0.0 {
                self.tie_epsilon
            } else {
                defaults.tie_epsilon
            },
            max_explicit_hops: self.max_explicit_hops.max(1),
        }
    }
}

/// A frame on the modal focus stack that remembers parent focus for deterministic restoration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ModalFocusFrame {
    pub scope: FocusScopeId,
    pub saved_parent_focus: Option<FocusNodeId>,
    pub trap_focus: bool,
    pub preferred_focus: Option<FocusNodeId>,
}

/// Reason attached to every auditable focus state transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FocusChangeReason {
    InitialFocus,
    DirectionalMove {
        direction: FocusDirection,
        wrapped: bool,
        explicit_override: bool,
    },
    ExplicitSet,
    ModalPush {
        scope: FocusScopeId,
    },
    ModalPopRestore {
        popped_scope: FocusScopeId,
    },
    ModalPopFallback {
        popped_scope: FocusScopeId,
    },
    AutoFallback {
        invalid_node: FocusNodeId,
    },
    BoundaryClamped {
        direction: FocusDirection,
    },
    Cleared,
}

/// Auditable focus transition record emitted in strict deterministic sequence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FocusAuditEvent {
    pub seq: u64,
    pub previous: Option<FocusNodeId>,
    pub current: Option<FocusNodeId>,
    pub active_scope: FocusScopeId,
    pub stack_depth: usize,
    pub reason: FocusChangeReason,
}

/// Result returned by focus navigation and modal stack operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FocusNavigationResult {
    pub previous: Option<FocusNodeId>,
    pub current: Option<FocusNodeId>,
    pub changed: bool,
    pub wrapped: bool,
    pub explicit_override: bool,
    pub reason: FocusChangeReason,
}

/// Pure headless, 100% deterministic UI focus navigation grid with spatial routing and modal focus stack guard.
#[derive(Debug, Clone)]
pub struct FocusNavigationGrid {
    scopes: BTreeMap<FocusScopeId, FocusScopeConfig>,
    nodes: BTreeMap<FocusNodeId, FocusNode>,
    modal_stack: Vec<ModalFocusFrame>,
    active_focus: Option<FocusNodeId>,
    routing_config: SpatialRoutingConfig,
    fallback_policy: FocusFallbackPolicy,
    audit_events: Vec<FocusAuditEvent>,
    next_event_seq: u64,
}

impl Default for FocusNavigationGrid {
    fn default() -> Self {
        Self::new()
    }
}

impl FocusNavigationGrid {
    #[must_use]
    pub fn new() -> Self {
        let mut scopes = BTreeMap::new();
        scopes.insert(
            FocusScopeId::ROOT,
            FocusScopeConfig::new(FocusScopeId::ROOT),
        );
        Self {
            scopes,
            nodes: BTreeMap::new(),
            modal_stack: Vec::new(),
            active_focus: None,
            routing_config: SpatialRoutingConfig::default(),
            fallback_policy: FocusFallbackPolicy::default(),
            audit_events: Vec::new(),
            next_event_seq: 1,
        }
    }

    #[must_use]
    pub const fn with_routing_config(mut self, config: SpatialRoutingConfig) -> Self {
        self.routing_config = config;
        self
    }

    #[must_use]
    pub const fn with_fallback_policy(mut self, policy: FocusFallbackPolicy) -> Self {
        self.fallback_policy = policy;
        self
    }

    pub fn set_routing_config(&mut self, config: SpatialRoutingConfig) {
        self.routing_config = config;
    }

    #[must_use]
    pub const fn routing_config(&self) -> SpatialRoutingConfig {
        self.routing_config
    }

    pub fn set_fallback_policy(&mut self, policy: FocusFallbackPolicy) {
        self.fallback_policy = policy;
    }

    #[must_use]
    pub const fn fallback_policy(&self) -> FocusFallbackPolicy {
        self.fallback_policy
    }

    /// Register or update a focus scope configuration.
    pub fn register_scope(&mut self, config: FocusScopeConfig) {
        self.scopes.insert(config.id, config);
    }

    /// Retrieve a registered scope configuration.
    #[must_use]
    pub fn scope(&self, id: FocusScopeId) -> Option<&FocusScopeConfig> {
        self.scopes.get(&id)
    }

    /// Remove a non-root scope, popping any modal frames referencing it and reconciling focus.
    pub fn remove_scope(&mut self, id: FocusScopeId) -> Option<FocusScopeConfig> {
        if id == FocusScopeId::ROOT {
            return None;
        }
        let removed = self.scopes.remove(&id);
        self.modal_stack.retain(|frame| frame.scope != id);
        let _ = self.reconcile_focus_after_mutation(self.active_focus);
        removed
    }

    /// Insert or update a focus node; automatically registers its scope if missing and reconciles focus if invalidated.
    pub fn upsert_node(&mut self, node: FocusNode) {
        self.scopes
            .entry(node.scope)
            .or_insert_with(|| FocusScopeConfig::new(node.scope));
        let prev_active = self.active_focus;
        let prev_bounds = prev_active.and_then(|id| self.nodes.get(&id).map(|n| n.bounds));
        self.nodes.insert(node.id, node);
        if prev_active == Some(node.id) && !self.is_node_currently_focusable(node.id) {
            let _ = self.apply_auto_fallback(node.id, prev_bounds);
        }
    }

    /// Remove a focus node; if it held focus, deterministically falls back to another eligible node.
    pub fn remove_node(&mut self, id: FocusNodeId) -> Option<FocusNode> {
        let removed = self.nodes.remove(&id)?;
        if self.active_focus == Some(id) {
            let _ = self.apply_auto_fallback(id, Some(removed.bounds));
        }
        Some(removed)
    }

    #[must_use]
    pub fn node(&self, id: FocusNodeId) -> Option<&FocusNode> {
        self.nodes.get(&id)
    }

    #[must_use]
    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    #[must_use]
    pub fn scope_count(&self) -> usize {
        self.scopes.len()
    }

    /// Update a node's enabled flag; triggers automatic fallback if it held focus and became ineligible.
    pub fn set_node_enabled(&mut self, id: FocusNodeId, enabled: bool) -> bool {
        let Some(node) = self.nodes.get_mut(&id) else {
            return false;
        };
        let bounds = node.bounds;
        node.enabled = enabled;
        if self.active_focus == Some(id) && !self.is_node_currently_focusable(id) {
            let _ = self.apply_auto_fallback(id, Some(bounds));
        }
        true
    }

    /// Update a node's visibility; triggers automatic fallback if it held focus and became hidden.
    pub fn set_node_visible(&mut self, id: FocusNodeId, visible: bool) -> bool {
        let Some(node) = self.nodes.get_mut(&id) else {
            return false;
        };
        let bounds = node.bounds;
        node.visible = visible;
        if self.active_focus == Some(id) && !self.is_node_currently_focusable(id) {
            let _ = self.apply_auto_fallback(id, Some(bounds));
        }
        true
    }

    /// Update a node's focusable flag; triggers automatic fallback if it held focus and became unfocusable.
    pub fn set_node_focusable(&mut self, id: FocusNodeId, focusable: bool) -> bool {
        let Some(node) = self.nodes.get_mut(&id) else {
            return false;
        };
        let bounds = node.bounds;
        node.focusable = focusable;
        if self.active_focus == Some(id) && !self.is_node_currently_focusable(id) {
            let _ = self.apply_auto_fallback(id, Some(bounds));
        }
        true
    }

    /// Update a node's layout bounds; triggers automatic fallback if bounds become invalid while focused.
    pub fn set_node_bounds(&mut self, id: FocusNodeId, bounds: FocusBounds) -> bool {
        let Some(node) = self.nodes.get_mut(&id) else {
            return false;
        };
        let old_bounds = node.bounds;
        node.bounds = bounds;
        if self.active_focus == Some(id) && !self.is_node_currently_focusable(id) {
            let _ = self.apply_auto_fallback(id, Some(old_bounds));
        }
        true
    }

    /// Currently focused node, if any.
    #[must_use]
    pub const fn active_focus(&self) -> Option<FocusNodeId> {
        self.active_focus
    }

    /// Active scope at the top of the modal stack, or `FocusScopeId::ROOT` when the stack is empty.
    #[must_use]
    pub fn active_scope(&self) -> FocusScopeId {
        self.modal_stack
            .last()
            .map_or(FocusScopeId::ROOT, |frame| frame.scope)
    }

    /// Whether focus is currently trapped inside the top modal stack frame or active scope.
    #[must_use]
    pub fn is_modal_trapped(&self) -> bool {
        if let Some(frame) = self.modal_stack.last() {
            frame.trap_focus
        } else {
            self.scopes
                .get(&FocusScopeId::ROOT)
                .is_some_and(|s| s.trap_focus)
        }
    }

    /// Current modal focus stack frames (bottom to top).
    #[must_use]
    pub fn modal_stack(&self) -> &[ModalFocusFrame] {
        &self.modal_stack
    }

    /// All recorded focus audit events in deterministic sequence.
    #[must_use]
    pub fn events(&self) -> &[FocusAuditEvent] {
        &self.audit_events
    }

    /// Drain and return all recorded focus audit events.
    pub fn drain_events(&mut self) -> Vec<FocusAuditEvent> {
        std::mem::take(&mut self.audit_events)
    }

    /// Clear recorded focus audit events without resetting sequence numbers.
    pub fn clear_events(&mut self) {
        self.audit_events.clear();
    }

    /// Explicitly move focus to `target` if it is eligible and permitted by the active modal trap.
    pub fn set_focus(&mut self, target: FocusNodeId) -> FocusNavigationResult {
        let previous = self.active_focus;
        if !self.is_node_currently_focusable(target) {
            return FocusNavigationResult {
                previous,
                current: previous,
                changed: false,
                wrapped: false,
                explicit_override: false,
                reason: FocusChangeReason::ExplicitSet,
            };
        }
        self.active_focus = Some(target);
        let changed = previous != Some(target);
        if changed {
            self.record_event(previous, Some(target), FocusChangeReason::ExplicitSet);
        }
        FocusNavigationResult {
            previous,
            current: Some(target),
            changed,
            wrapped: false,
            explicit_override: false,
            reason: FocusChangeReason::ExplicitSet,
        }
    }

    /// Clear active focus explicitly.
    pub fn clear_focus(&mut self) {
        let previous = self.active_focus.take();
        if previous.is_some() {
            self.record_event(previous, None, FocusChangeReason::Cleared);
        }
    }

    /// Push a modal focus layer onto the stack, remembering the current parent focus for restoration on pop.
    pub fn push_modal_scope(
        &mut self,
        scope: FocusScopeId,
        preferred_focus: Option<FocusNodeId>,
    ) -> FocusNavigationResult {
        let config = *self
            .scopes
            .entry(scope)
            .or_insert_with(|| FocusScopeConfig::modal(scope));
        let previous = self.active_focus;
        let frame = ModalFocusFrame {
            scope,
            saved_parent_focus: previous,
            trap_focus: true,
            preferred_focus: preferred_focus.or(config.default_focus),
        };
        self.modal_stack.push(frame);

        let next = frame
            .preferred_focus
            .filter(|&id| self.is_node_currently_focusable(id))
            .or_else(|| self.select_fallback_target(None));

        self.active_focus = next;
        let reason = FocusChangeReason::ModalPush { scope };
        self.record_event(previous, next, reason);
        FocusNavigationResult {
            previous,
            current: next,
            changed: previous != next,
            wrapped: false,
            explicit_override: false,
            reason,
        }
    }

    /// Pop the top modal focus layer, deterministically restoring the saved parent focus or falling back if invalid.
    pub fn pop_modal_scope(&mut self) -> Option<(ModalFocusFrame, FocusNavigationResult)> {
        let popped = self.modal_stack.pop()?;
        let previous = self.active_focus;

        let (next, reason) = if let Some(saved) = popped.saved_parent_focus
            && self.is_node_currently_focusable(saved)
        {
            (
                Some(saved),
                FocusChangeReason::ModalPopRestore {
                    popped_scope: popped.scope,
                },
            )
        } else {
            let reference_bounds = popped
                .saved_parent_focus
                .and_then(|id| self.nodes.get(&id).map(|n| n.bounds));
            let fallback = self.select_fallback_target(reference_bounds);
            (
                fallback,
                FocusChangeReason::ModalPopFallback {
                    popped_scope: popped.scope,
                },
            )
        };

        self.active_focus = next;
        self.record_event(previous, next, reason);
        let result = FocusNavigationResult {
            previous,
            current: next,
            changed: previous != next,
            wrapped: false,
            explicit_override: false,
            reason,
        };
        Some((popped, result))
    }

    /// Reconcile current focus against current node eligibility and active modal scope constraints.
    pub fn reconcile_focus(&mut self) -> FocusNavigationResult {
        self.reconcile_focus_after_mutation(self.active_focus)
    }

    /// Deterministically route focus in the given spatial or logical direction.
    pub fn navigate(&mut self, direction: FocusDirection) -> FocusNavigationResult {
        let previous = self.active_focus;

        let Some(origin_id) = previous.filter(|&id| self.is_node_currently_focusable(id)) else {
            let initial = self.select_fallback_target(None);
            self.active_focus = initial;
            let reason = FocusChangeReason::InitialFocus;
            if initial != previous {
                self.record_event(previous, initial, reason);
            }
            return FocusNavigationResult {
                previous,
                current: initial,
                changed: initial != previous,
                wrapped: false,
                explicit_override: false,
                reason,
            };
        };

        let Some(&origin) = self.nodes.get(&origin_id) else {
            return self.reconcile_focus();
        };

        let config = self.routing_config.sanitized();

        // 1. Explicit neighbor override chain (skips disabled/hidden nodes deterministically).
        if let Some(target) =
            self.resolve_explicit_override(&origin, direction, config.max_explicit_hops)
        {
            self.active_focus = Some(target);
            let reason = FocusChangeReason::DirectionalMove {
                direction,
                wrapped: false,
                explicit_override: true,
            };
            self.record_event(previous, Some(target), reason);
            return FocusNavigationResult {
                previous,
                current: Some(target),
                changed: previous != Some(target),
                wrapped: false,
                explicit_override: true,
                reason,
            };
        }

        // 2. Logical Next / Prev (Tab order).
        if matches!(direction, FocusDirection::Next | FocusDirection::Prev) {
            return self.navigate_tab_order(origin_id, direction);
        }

        // 3. Spatial Up / Down / Left / Right routing.
        if let Some(target) = self.resolve_spatial_candidate(&origin, direction, &config) {
            self.active_focus = Some(target);
            let reason = FocusChangeReason::DirectionalMove {
                direction,
                wrapped: false,
                explicit_override: false,
            };
            self.record_event(previous, Some(target), reason);
            return FocusNavigationResult {
                previous,
                current: Some(target),
                changed: previous != Some(target),
                wrapped: false,
                explicit_override: false,
                reason,
            };
        }

        // 4. Boundary policy: Wrap or Clamp.
        if self.boundary_behavior_for(&origin, direction) == FocusBoundaryBehavior::Wrap
            && let Some(wrapped_target) = self.resolve_spatial_wrap(&origin, direction, &config)
        {
            self.active_focus = Some(wrapped_target);
            let reason = FocusChangeReason::DirectionalMove {
                direction,
                wrapped: true,
                explicit_override: false,
            };
            self.record_event(previous, Some(wrapped_target), reason);
            return FocusNavigationResult {
                previous,
                current: Some(wrapped_target),
                changed: previous != Some(wrapped_target),
                wrapped: true,
                explicit_override: false,
                reason,
            };
        }

        let reason = FocusChangeReason::BoundaryClamped { direction };
        self.record_event(previous, previous, reason);
        FocusNavigationResult {
            previous,
            current: previous,
            changed: false,
            wrapped: false,
            explicit_override: false,
            reason,
        }
    }

    /// Compute a bit-exact deterministic BLAKE3 hash of the entire navigation grid and modal stack state.
    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(FOCUS_NAV_STATE_DOMAIN);

        hasher.write_bytes(&(self.scopes.len() as u64).to_le_bytes());
        for scope in self.scopes.values() {
            hasher.write_bytes(&scope.id.raw().to_le_bytes());
            write_opt_u64(&mut hasher, scope.parent.map(FocusScopeId::raw));
            hasher.write_bytes(&[
                scope.horizontal_boundary.discriminant(),
                scope.vertical_boundary.discriminant(),
                u8::from(scope.tab_wrap),
                u8::from(scope.trap_focus),
            ]);
            write_opt_u64(&mut hasher, scope.default_focus.map(FocusNodeId::raw));
        }

        hasher.write_bytes(&(self.nodes.len() as u64).to_le_bytes());
        for node in self.nodes.values() {
            hasher.write_bytes(&node.id.raw().to_le_bytes());
            hasher.write_bytes(&node.scope.raw().to_le_bytes());
            hasher.write_bytes(&canonical_f32_bits(node.bounds.x).to_le_bytes());
            hasher.write_bytes(&canonical_f32_bits(node.bounds.y).to_le_bytes());
            hasher.write_bytes(&canonical_f32_bits(node.bounds.width).to_le_bytes());
            hasher.write_bytes(&canonical_f32_bits(node.bounds.height).to_le_bytes());
            hasher.write_bytes(&[
                u8::from(node.enabled),
                u8::from(node.visible),
                u8::from(node.focusable),
            ]);
            hasher.write_bytes(&node.tab_index.to_le_bytes());
            write_opt_u64(&mut hasher, node.neighbors.up.map(FocusNodeId::raw));
            write_opt_u64(&mut hasher, node.neighbors.down.map(FocusNodeId::raw));
            write_opt_u64(&mut hasher, node.neighbors.left.map(FocusNodeId::raw));
            write_opt_u64(&mut hasher, node.neighbors.right.map(FocusNodeId::raw));
            write_opt_u64(&mut hasher, node.neighbors.next.map(FocusNodeId::raw));
            write_opt_u64(&mut hasher, node.neighbors.prev.map(FocusNodeId::raw));
        }

        hasher.write_bytes(&(self.modal_stack.len() as u64).to_le_bytes());
        for frame in &self.modal_stack {
            hasher.write_bytes(&frame.scope.raw().to_le_bytes());
            write_opt_u64(&mut hasher, frame.saved_parent_focus.map(FocusNodeId::raw));
            hasher.write_bytes(&[u8::from(frame.trap_focus)]);
            write_opt_u64(&mut hasher, frame.preferred_focus.map(FocusNodeId::raw));
        }

        write_opt_u64(&mut hasher, self.active_focus.map(FocusNodeId::raw));
        hasher.write_bytes(&[self.fallback_policy.discriminant()]);
        hasher
            .write_bytes(&canonical_f32_bits(self.routing_config.orthogonal_weight).to_le_bytes());
        hasher.write_bytes(
            &canonical_f32_bits(self.routing_config.primary_center_weight).to_le_bytes(),
        );
        hasher.write_bytes(&[u8::from(self.routing_config.prefer_cross_overlap)]);
        hasher.write_bytes(&canonical_f32_bits(self.routing_config.tie_epsilon).to_le_bytes());
        hasher.write_bytes(&(self.routing_config.max_explicit_hops as u64).to_le_bytes());
        hasher.write_bytes(&self.next_event_seq.to_le_bytes());

        hasher.finalize()
    }

    /// Hex-encoded BLAKE3 state hash for snapshot comparisons and logs.
    #[must_use]
    pub fn state_hash_hex(&self) -> String {
        hash_to_hex(&self.state_hash())
    }

    /// Compute a bit-exact deterministic BLAKE3 hash of the recorded focus audit event stream.
    #[must_use]
    pub fn audit_log_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(FOCUS_NAV_AUDIT_DOMAIN);
        hasher.write_bytes(&(self.audit_events.len() as u64).to_le_bytes());
        for ev in &self.audit_events {
            hasher.write_bytes(&ev.seq.to_le_bytes());
            write_opt_u64(&mut hasher, ev.previous.map(FocusNodeId::raw));
            write_opt_u64(&mut hasher, ev.current.map(FocusNodeId::raw));
            hasher.write_bytes(&ev.active_scope.raw().to_le_bytes());
            hasher.write_bytes(&(ev.stack_depth as u64).to_le_bytes());
            hash_change_reason(&mut hasher, ev.reason);
        }
        hasher.finalize()
    }

    fn record_event(
        &mut self,
        previous: Option<FocusNodeId>,
        current: Option<FocusNodeId>,
        reason: FocusChangeReason,
    ) {
        let seq = self.next_event_seq;
        self.next_event_seq = self.next_event_seq.saturating_add(1);
        self.audit_events.push(FocusAuditEvent {
            seq,
            previous,
            current,
            active_scope: self.active_scope(),
            stack_depth: self.modal_stack.len(),
            reason,
        });
    }

    fn is_scope_accessible(&self, node_scope: FocusScopeId) -> bool {
        if let Some(frame) = self.modal_stack.last() {
            if frame.trap_focus {
                return self.is_scope_descendant_or_eq(node_scope, frame.scope);
            }
            return true;
        }
        if let Some(root_cfg) = self.scopes.get(&FocusScopeId::ROOT)
            && root_cfg.trap_focus
        {
            return self.is_scope_descendant_or_eq(node_scope, FocusScopeId::ROOT);
        }
        true
    }

    fn is_scope_descendant_or_eq(&self, candidate: FocusScopeId, ancestor: FocusScopeId) -> bool {
        if candidate == ancestor {
            return true;
        }
        let mut cursor = candidate;
        let max_depth = self.scopes.len();
        for _ in 0..max_depth {
            let Some(cfg) = self.scopes.get(&cursor) else {
                return false;
            };
            let Some(parent) = cfg.parent else {
                return false;
            };
            if parent == ancestor {
                return true;
            }
            cursor = parent;
        }
        false
    }

    fn is_node_currently_focusable(&self, id: FocusNodeId) -> bool {
        self.nodes
            .get(&id)
            .is_some_and(|node| node.is_eligible() && self.is_scope_accessible(node.scope))
    }

    fn accessible_eligible_nodes(&self) -> Vec<&FocusNode> {
        self.nodes
            .values()
            .filter(|node| node.is_eligible() && self.is_scope_accessible(node.scope))
            .collect()
    }

    fn reconcile_focus_after_mutation(
        &mut self,
        prior_active: Option<FocusNodeId>,
    ) -> FocusNavigationResult {
        if let Some(cur) = self.active_focus
            && self.is_node_currently_focusable(cur)
        {
            return FocusNavigationResult {
                previous: prior_active,
                current: Some(cur),
                changed: false,
                wrapped: false,
                explicit_override: false,
                reason: FocusChangeReason::InitialFocus,
            };
        }

        if let Some(invalid_id) = prior_active {
            let ref_bounds = self.nodes.get(&invalid_id).map(|n| n.bounds);
            return self.apply_auto_fallback(invalid_id, ref_bounds);
        }

        let initial = self.select_fallback_target(None);
        self.active_focus = initial;
        if initial.is_some() {
            self.record_event(None, initial, FocusChangeReason::InitialFocus);
        }
        FocusNavigationResult {
            previous: None,
            current: initial,
            changed: initial.is_some(),
            wrapped: false,
            explicit_override: false,
            reason: FocusChangeReason::InitialFocus,
        }
    }

    fn apply_auto_fallback(
        &mut self,
        invalid_node: FocusNodeId,
        reference_bounds: Option<FocusBounds>,
    ) -> FocusNavigationResult {
        let next = self.select_fallback_target(reference_bounds);
        self.active_focus = next;
        let reason = FocusChangeReason::AutoFallback { invalid_node };
        self.record_event(Some(invalid_node), next, reason);
        FocusNavigationResult {
            previous: Some(invalid_node),
            current: next,
            changed: Some(invalid_node) != next,
            wrapped: false,
            explicit_override: false,
            reason,
        }
    }

    fn select_fallback_target(&self, reference_bounds: Option<FocusBounds>) -> Option<FocusNodeId> {
        let eligible = self.accessible_eligible_nodes();
        if eligible.is_empty() {
            return None;
        }

        let scope_default = self
            .scopes
            .get(&self.active_scope())
            .and_then(|cfg| cfg.default_focus)
            .filter(|&id| self.is_node_currently_focusable(id));

        let nearest = reference_bounds
            .filter(|b| b.is_valid())
            .and_then(|ref_b| select_nearest_spatial(&eligible, ref_b));

        let tab_first = eligible
            .iter()
            .min_by_key(|n| (n.tab_index, n.id))
            .map(|n| n.id);

        let lowest_id = eligible.first().map(|n| n.id);

        match self.fallback_policy {
            FocusFallbackPolicy::ScopeDefaultThenNearest => {
                scope_default.or(nearest).or(tab_first).or(lowest_id)
            }
            FocusFallbackPolicy::NearestSpatial => {
                nearest.or(scope_default).or(tab_first).or(lowest_id)
            }
            FocusFallbackPolicy::TabOrderFirst => tab_first.or(lowest_id),
            FocusFallbackPolicy::LowestNodeId => lowest_id,
        }
    }

    fn resolve_explicit_override(
        &self,
        origin: &FocusNode,
        direction: FocusDirection,
        max_hops: usize,
    ) -> Option<FocusNodeId> {
        let mut visited = BTreeSet::new();
        visited.insert(origin.id);
        let mut current_neighbors = origin.neighbors;

        for _ in 0..max_hops {
            let next_id = current_neighbors.get(direction)?;
            if !visited.insert(next_id) {
                return None;
            }
            let next_node = self.nodes.get(&next_id)?;
            if !self.is_scope_accessible(next_node.scope) {
                return None;
            }
            if next_node.is_eligible() {
                return Some(next_id);
            }
            current_neighbors = next_node.neighbors;
        }
        None
    }

    fn navigate_tab_order(
        &mut self,
        origin_id: FocusNodeId,
        direction: FocusDirection,
    ) -> FocusNavigationResult {
        let previous = Some(origin_id);
        let mut ordered = self.accessible_eligible_nodes();
        ordered.sort_by_key(|n| (n.tab_index, n.id));
        if ordered.len() <= 1 {
            let reason = FocusChangeReason::BoundaryClamped { direction };
            self.record_event(previous, previous, reason);
            return FocusNavigationResult {
                previous,
                current: previous,
                changed: false,
                wrapped: false,
                explicit_override: false,
                reason,
            };
        }

        let Some(cur_idx) = ordered.iter().position(|n| n.id == origin_id) else {
            return self.reconcile_focus();
        };

        let origin_scope = ordered[cur_idx].scope;
        let tab_wrap = self.tab_wrap_for_scope(origin_scope);
        let len = ordered.len();

        let (next_id, wrapped) = match direction {
            FocusDirection::Next => {
                if cur_idx + 1 < len {
                    (Some(ordered[cur_idx + 1].id), false)
                } else if tab_wrap {
                    (Some(ordered[0].id), true)
                } else {
                    (None, false)
                }
            }
            FocusDirection::Prev => {
                if cur_idx > 0 {
                    (Some(ordered[cur_idx - 1].id), false)
                } else if tab_wrap {
                    (Some(ordered[len - 1].id), true)
                } else {
                    (None, false)
                }
            }
            _ => (None, false),
        };

        if let Some(target) = next_id {
            self.active_focus = Some(target);
            let reason = FocusChangeReason::DirectionalMove {
                direction,
                wrapped,
                explicit_override: false,
            };
            self.record_event(previous, Some(target), reason);
            FocusNavigationResult {
                previous,
                current: Some(target),
                changed: previous != Some(target),
                wrapped,
                explicit_override: false,
                reason,
            }
        } else {
            let reason = FocusChangeReason::BoundaryClamped { direction };
            self.record_event(previous, previous, reason);
            FocusNavigationResult {
                previous,
                current: previous,
                changed: false,
                wrapped: false,
                explicit_override: false,
                reason,
            }
        }
    }

    fn resolve_spatial_candidate(
        &self,
        origin: &FocusNode,
        direction: FocusDirection,
        config: &SpatialRoutingConfig,
    ) -> Option<FocusNodeId> {
        let (dx, dy) = direction.unit_vector()?;
        let (ox, oy) = origin.bounds.center();

        let mut best: Option<(u8, f32, f32, f32, FocusNodeId)> = None;

        for cand in self.nodes.values() {
            if cand.id == origin.id || !cand.is_eligible() || !self.is_scope_accessible(cand.scope)
            {
                continue;
            }
            let (cx, cy) = cand.bounds.center();
            let vx = cx - ox;
            let vy = cy - oy;

            let primary_center = vx * dx + vy * dy;
            if !primary_center.is_finite() || primary_center <= config.tie_epsilon {
                continue;
            }

            let orthogonal_offset = (-vx * dy + vy * dx).abs();
            if !orthogonal_offset.is_finite() {
                continue;
            }

            let (primary_gap, cross_gap, cross_overlap) =
                axis_gaps_and_overlap(origin.bounds, cand.bounds, direction);

            let tier: u8 = if config.prefer_cross_overlap && cross_overlap {
                0
            } else {
                1
            };

            let cost = primary_gap
                + primary_center * config.primary_center_weight
                + (cross_gap + orthogonal_offset) * config.orthogonal_weight;
            if !cost.is_finite() {
                continue;
            }

            let replace = match best {
                None => true,
                Some((best_tier, best_cost, best_primary, best_ortho, best_id)) => {
                    is_better_spatial_candidate(
                        (tier, cost, primary_gap, orthogonal_offset, cand.id),
                        (best_tier, best_cost, best_primary, best_ortho, best_id),
                        config.tie_epsilon,
                    )
                }
            };
            if replace {
                best = Some((tier, cost, primary_gap, orthogonal_offset, cand.id));
            }
        }

        best.map(|(_, _, _, _, id)| id)
    }

    fn resolve_spatial_wrap(
        &self,
        origin: &FocusNode,
        direction: FocusDirection,
        config: &SpatialRoutingConfig,
    ) -> Option<FocusNodeId> {
        let (dx, dy) = direction.unit_vector()?;
        let (ox, oy) = origin.bounds.center();

        let mut best: Option<(u8, f32, f32, FocusNodeId)> = None;

        for cand in self.nodes.values() {
            if cand.id == origin.id || !cand.is_eligible() || !self.is_scope_accessible(cand.scope)
            {
                continue;
            }
            let (cx, cy) = cand.bounds.center();
            let vx = cx - ox;
            let vy = cy - oy;

            // Back projection along the opposite of direction: larger means further toward the opposite edge.
            let back_proj = -(vx * dx + vy * dy);
            if !back_proj.is_finite() || back_proj <= config.tie_epsilon {
                continue;
            }

            let orthogonal_offset = (-vx * dy + vy * dx).abs();
            if !orthogonal_offset.is_finite() {
                continue;
            }

            let (_, _, cross_overlap) =
                axis_gaps_and_overlap(origin.bounds, cand.bounds, direction);
            let tier: u8 = if config.prefer_cross_overlap && cross_overlap {
                0
            } else {
                1
            };

            let replace = match best {
                None => true,
                Some((best_tier, best_back, best_ortho, best_id)) => {
                    if tier != best_tier {
                        tier < best_tier
                    } else if (back_proj - best_back).abs() > config.tie_epsilon {
                        back_proj > best_back
                    } else if (orthogonal_offset - best_ortho).abs() > config.tie_epsilon {
                        orthogonal_offset < best_ortho
                    } else {
                        cand.id < best_id
                    }
                }
            };
            if replace {
                best = Some((tier, back_proj, orthogonal_offset, cand.id));
            }
        }

        best.map(|(_, _, _, id)| id)
    }

    fn boundary_behavior_for(
        &self,
        origin: &FocusNode,
        direction: FocusDirection,
    ) -> FocusBoundaryBehavior {
        let scope_id = if self.modal_stack.is_empty() {
            origin.scope
        } else {
            self.active_scope()
        };
        let Some(cfg) = self
            .scopes
            .get(&scope_id)
            .or_else(|| self.scopes.get(&origin.scope))
        else {
            return FocusBoundaryBehavior::Clamp;
        };
        if direction.is_horizontal() {
            cfg.horizontal_boundary
        } else if direction.is_vertical() {
            cfg.vertical_boundary
        } else {
            FocusBoundaryBehavior::Clamp
        }
    }

    fn tab_wrap_for_scope(&self, origin_scope: FocusScopeId) -> bool {
        let scope_id = if self.modal_stack.is_empty() {
            origin_scope
        } else {
            self.active_scope()
        };
        self.scopes
            .get(&scope_id)
            .or_else(|| self.scopes.get(&origin_scope))
            .is_none_or(|cfg| cfg.tab_wrap)
    }
}

fn axis_gaps_and_overlap(
    origin: FocusBounds,
    cand: FocusBounds,
    direction: FocusDirection,
) -> (f32, f32, bool) {
    match direction {
        FocusDirection::Right => {
            let primary_gap = (cand.min_x() - origin.max_x()).max(0.0);
            let overlap = origin.max_y().min(cand.max_y()) - origin.min_y().max(cand.min_y());
            let cross_gap = if overlap > 0.0 {
                0.0
            } else {
                (cand.min_y() - origin.max_y())
                    .max(origin.min_y() - cand.max_y())
                    .max(0.0)
            };
            (primary_gap, cross_gap, overlap > 0.0)
        }
        FocusDirection::Left => {
            let primary_gap = (origin.min_x() - cand.max_x()).max(0.0);
            let overlap = origin.max_y().min(cand.max_y()) - origin.min_y().max(cand.min_y());
            let cross_gap = if overlap > 0.0 {
                0.0
            } else {
                (cand.min_y() - origin.max_y())
                    .max(origin.min_y() - cand.max_y())
                    .max(0.0)
            };
            (primary_gap, cross_gap, overlap > 0.0)
        }
        FocusDirection::Down => {
            let primary_gap = (cand.min_y() - origin.max_y()).max(0.0);
            let overlap = origin.max_x().min(cand.max_x()) - origin.min_x().max(cand.min_x());
            let cross_gap = if overlap > 0.0 {
                0.0
            } else {
                (cand.min_x() - origin.max_x())
                    .max(origin.min_x() - cand.max_x())
                    .max(0.0)
            };
            (primary_gap, cross_gap, overlap > 0.0)
        }
        FocusDirection::Up => {
            let primary_gap = (origin.min_y() - cand.max_y()).max(0.0);
            let overlap = origin.max_x().min(cand.max_x()) - origin.min_x().max(cand.min_x());
            let cross_gap = if overlap > 0.0 {
                0.0
            } else {
                (cand.min_x() - origin.max_x())
                    .max(origin.min_x() - cand.max_x())
                    .max(0.0)
            };
            (primary_gap, cross_gap, overlap > 0.0)
        }
        FocusDirection::Next | FocusDirection::Prev => (0.0, 0.0, false),
    }
}

fn is_better_spatial_candidate(
    cand: (u8, f32, f32, f32, FocusNodeId),
    best: (u8, f32, f32, f32, FocusNodeId),
    epsilon: f32,
) -> bool {
    let (c_tier, c_cost, c_primary, c_ortho, c_id) = cand;
    let (b_tier, b_cost, b_primary, b_ortho, b_id) = best;

    if c_tier != b_tier {
        return c_tier < b_tier;
    }
    if (c_cost - b_cost).abs() > epsilon {
        return c_cost < b_cost;
    }
    if (c_primary - b_primary).abs() > epsilon {
        return c_primary < b_primary;
    }
    if (c_ortho - b_ortho).abs() > epsilon {
        return c_ortho < b_ortho;
    }
    c_id < b_id
}

fn select_nearest_spatial(eligible: &[&FocusNode], reference: FocusBounds) -> Option<FocusNodeId> {
    let (rx, ry) = reference.center();
    let mut best: Option<(f32, FocusNodeId)> = None;
    for node in eligible {
        let (cx, cy) = node.bounds.center();
        let dx = cx - rx;
        let dy = cy - ry;
        let dist_sq = dx * dx + dy * dy;
        if !dist_sq.is_finite() {
            continue;
        }
        let replace = match best {
            None => true,
            Some((best_dist_sq, best_id)) => {
                if (dist_sq - best_dist_sq).abs() > 1e-4 {
                    dist_sq < best_dist_sq
                } else {
                    node.id < best_id
                }
            }
        };
        if replace {
            best = Some((dist_sq, node.id));
        }
    }
    best.map(|(_, id)| id)
}

fn sanitize_non_neg(value: f32, fallback: f32) -> f32 {
    if value.is_finite() && value >= 0.0 {
        value
    } else {
        fallback
    }
}

fn write_opt_u64(hasher: &mut Blake3Hasher, value: Option<u64>) {
    match value {
        Some(v) => {
            hasher.write_bytes(&[1]);
            hasher.write_bytes(&v.to_le_bytes());
        }
        None => {
            hasher.write_bytes(&[0]);
        }
    }
}

fn hash_change_reason(hasher: &mut Blake3Hasher, reason: FocusChangeReason) {
    match reason {
        FocusChangeReason::InitialFocus => hasher.write_bytes(&[1]),
        FocusChangeReason::DirectionalMove {
            direction,
            wrapped,
            explicit_override,
        } => {
            hasher.write_bytes(&[
                2,
                direction.discriminant(),
                u8::from(wrapped),
                u8::from(explicit_override),
            ]);
        }
        FocusChangeReason::ExplicitSet => hasher.write_bytes(&[3]),
        FocusChangeReason::ModalPush { scope } => {
            hasher.write_bytes(&[4]);
            hasher.write_bytes(&scope.raw().to_le_bytes());
        }
        FocusChangeReason::ModalPopRestore { popped_scope } => {
            hasher.write_bytes(&[5]);
            hasher.write_bytes(&popped_scope.raw().to_le_bytes());
        }
        FocusChangeReason::ModalPopFallback { popped_scope } => {
            hasher.write_bytes(&[6]);
            hasher.write_bytes(&popped_scope.raw().to_le_bytes());
        }
        FocusChangeReason::AutoFallback { invalid_node } => {
            hasher.write_bytes(&[7]);
            hasher.write_bytes(&invalid_node.raw().to_le_bytes());
        }
        FocusChangeReason::BoundaryClamped { direction } => {
            hasher.write_bytes(&[8, direction.discriminant()]);
        }
        FocusChangeReason::Cleared => hasher.write_bytes(&[9]),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn grid_2x2() -> FocusNavigationGrid {
        let mut grid = FocusNavigationGrid::new();
        grid.upsert_node(
            FocusNode::new(
                FocusNodeId::new(10),
                FocusScopeId::ROOT,
                FocusBounds::new(0.0, 0.0, 100.0, 40.0),
            )
            .with_tab_index(1),
        );
        grid.upsert_node(
            FocusNode::new(
                FocusNodeId::new(20),
                FocusScopeId::ROOT,
                FocusBounds::new(140.0, 0.0, 100.0, 40.0),
            )
            .with_tab_index(2),
        );
        grid.upsert_node(
            FocusNode::new(
                FocusNodeId::new(30),
                FocusScopeId::ROOT,
                FocusBounds::new(0.0, 80.0, 100.0, 40.0),
            )
            .with_tab_index(3),
        );
        grid.upsert_node(
            FocusNode::new(
                FocusNodeId::new(40),
                FocusScopeId::ROOT,
                FocusBounds::new(140.0, 80.0, 100.0, 40.0),
            )
            .with_tab_index(4),
        );
        grid
    }

    #[test]
    fn spatial_routing_basic_2x2_grid() {
        let mut grid = grid_2x2();
        let init = grid.set_focus(FocusNodeId::new(10));
        assert!(init.changed);
        assert_eq!(grid.active_focus(), Some(FocusNodeId::new(10)));

        let r1 = grid.navigate(FocusDirection::Right);
        assert_eq!(r1.current, Some(FocusNodeId::new(20)));
        assert!(!r1.wrapped);

        let r2 = grid.navigate(FocusDirection::Down);
        assert_eq!(r2.current, Some(FocusNodeId::new(40)));

        let r3 = grid.navigate(FocusDirection::Left);
        assert_eq!(r3.current, Some(FocusNodeId::new(30)));

        let r4 = grid.navigate(FocusDirection::Up);
        assert_eq!(r4.current, Some(FocusNodeId::new(10)));
    }

    #[test]
    fn boundary_clamp_vs_wrap() {
        let mut grid = grid_2x2();
        grid.set_focus(FocusNodeId::new(10));

        let clamped = grid.navigate(FocusDirection::Left);
        assert!(!clamped.changed);
        assert_eq!(
            clamped.reason,
            FocusChangeReason::BoundaryClamped {
                direction: FocusDirection::Left
            }
        );

        grid.register_scope(FocusScopeConfig::new(FocusScopeId::ROOT).with_wrap_xy(true, true));
        let wrapped_left = grid.navigate(FocusDirection::Left);
        assert!(wrapped_left.changed);
        assert!(wrapped_left.wrapped);
        assert_eq!(wrapped_left.current, Some(FocusNodeId::new(20)));

        let wrapped_up = grid.navigate(FocusDirection::Up);
        assert!(wrapped_up.changed);
        assert!(wrapped_up.wrapped);
        assert_eq!(wrapped_up.current, Some(FocusNodeId::new(40)));
    }

    #[test]
    fn explicit_neighbor_override_skips_disabled_nodes_and_guards_cycles() {
        let mut grid = grid_2x2();
        grid.upsert_node(
            FocusNode::new(
                FocusNodeId::new(10),
                FocusScopeId::ROOT,
                FocusBounds::new(0.0, 0.0, 100.0, 40.0),
            )
            .with_neighbors(FocusNeighbors::new().with_right(FocusNodeId::new(30))),
        );
        grid.upsert_node(
            FocusNode::new(
                FocusNodeId::new(30),
                FocusScopeId::ROOT,
                FocusBounds::new(0.0, 80.0, 100.0, 40.0),
            )
            .with_enabled(false)
            .with_neighbors(FocusNeighbors::new().with_right(FocusNodeId::new(40))),
        );
        grid.set_focus(FocusNodeId::new(10));

        let res = grid.navigate(FocusDirection::Right);
        assert!(res.explicit_override);
        assert_eq!(res.current, Some(FocusNodeId::new(40)));

        // Cycle of disabled explicit neighbors should safely fall back to spatial routing.
        grid.upsert_node(
            FocusNode::new(
                FocusNodeId::new(40),
                FocusScopeId::ROOT,
                FocusBounds::new(140.0, 80.0, 100.0, 40.0),
            )
            .with_neighbors(FocusNeighbors::new().with_up(FocusNodeId::new(30))),
        );
        grid.upsert_node(
            FocusNode::new(
                FocusNodeId::new(30),
                FocusScopeId::ROOT,
                FocusBounds::new(0.0, 80.0, 100.0, 40.0),
            )
            .with_enabled(false)
            .with_neighbors(FocusNeighbors::new().with_up(FocusNodeId::new(40))),
        );
        let fallback_spatial = grid.navigate(FocusDirection::Up);
        assert!(!fallback_spatial.explicit_override);
        assert_eq!(fallback_spatial.current, Some(FocusNodeId::new(20)));
    }

    #[test]
    fn tie_break_uses_stable_node_id_regardless_of_insertion_order() {
        let run = |reverse_insert: bool| {
            let mut grid = FocusNavigationGrid::new();
            let nodes = [
                FocusNode::new(
                    FocusNodeId::new(1),
                    FocusScopeId::ROOT,
                    FocusBounds::new(0.0, 50.0, 40.0, 40.0),
                ),
                FocusNode::new(
                    FocusNodeId::new(200),
                    FocusScopeId::ROOT,
                    FocusBounds::new(100.0, 0.0, 40.0, 40.0),
                ),
                FocusNode::new(
                    FocusNodeId::new(100),
                    FocusScopeId::ROOT,
                    FocusBounds::new(100.0, 100.0, 40.0, 40.0),
                ),
            ];
            if reverse_insert {
                for node in nodes.iter().rev() {
                    grid.upsert_node(*node);
                }
            } else {
                for node in &nodes {
                    grid.upsert_node(*node);
                }
            }
            grid.set_focus(FocusNodeId::new(1));
            let res = grid.navigate(FocusDirection::Right);
            (res.current, grid.state_hash(), grid.audit_log_hash())
        };

        let (c1, h1, a1) = run(false);
        let (c2, h2, a2) = run(true);
        assert_eq!(c1, Some(FocusNodeId::new(100)));
        assert_eq!(c1, c2);
        assert_eq!(h1, h2);
        assert_eq!(a1, a2);
    }

    #[test]
    fn modal_stack_traps_focus_and_restores_parent_focus() {
        let mut grid = grid_2x2();
        let modal_scope = FocusScopeId::from_name("confirm_dialog");
        grid.register_scope(
            FocusScopeConfig::modal(modal_scope).with_default_focus(FocusNodeId::new(101)),
        );
        grid.upsert_node(FocusNode::new(
            FocusNodeId::new(101),
            modal_scope,
            FocusBounds::new(50.0, 50.0, 80.0, 30.0),
        ));
        grid.upsert_node(FocusNode::new(
            FocusNodeId::new(102),
            modal_scope,
            FocusBounds::new(150.0, 50.0, 80.0, 30.0),
        ));

        grid.set_focus(FocusNodeId::new(20));
        let push_res = grid.push_modal_scope(modal_scope, None);
        assert_eq!(push_res.current, Some(FocusNodeId::new(101)));
        assert!(grid.is_modal_trapped());

        // Attempting to focus a root node while trapped must be rejected.
        let blocked = grid.set_focus(FocusNodeId::new(10));
        assert!(!blocked.changed);
        assert_eq!(grid.active_focus(), Some(FocusNodeId::new(101)));

        // Spatial navigation stays trapped inside modal_scope.
        assert_eq!(
            grid.navigate(FocusDirection::Right).current,
            Some(FocusNodeId::new(102))
        );
        assert_eq!(
            grid.navigate(FocusDirection::Down).current,
            Some(FocusNodeId::new(102))
        );

        let (_, pop_res) = grid.pop_modal_scope().expect("pop modal");
        assert_eq!(pop_res.current, Some(FocusNodeId::new(20)));
        assert_eq!(
            pop_res.reason,
            FocusChangeReason::ModalPopRestore {
                popped_scope: modal_scope
            }
        );
    }

    #[test]
    fn dynamic_invalidation_and_removal_trigger_deterministic_fallback() {
        let mut grid = grid_2x2();
        grid.set_fallback_policy(FocusFallbackPolicy::NearestSpatial);
        grid.set_focus(FocusNodeId::new(10));

        assert!(grid.set_node_enabled(FocusNodeId::new(10), false));
        // Node 30 is at (0, 80) -> dist 80; Node 20 is at (140, 0) -> dist 140. Nearest is 30.
        assert_eq!(grid.active_focus(), Some(FocusNodeId::new(30)));

        assert!(grid.remove_node(FocusNodeId::new(30)).is_some());
        // Remaining: 20 at (140, 0) -> dist^2 = 140^2 + 80^2; 40 at (140, 80) -> dist^2 = 140^2. Nearest is 40.
        assert_eq!(grid.active_focus(), Some(FocusNodeId::new(40)));
    }
}
