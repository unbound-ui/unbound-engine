//! Bridge from abstract engine input actions to pure semantic `unbound-ui` navigation events.
//!
//! Keeps `unbound-engine-ui` strictly decoupled from `unbound-engine-input` (respecting the
//! L1 zero-cross-dependency architecture invariant) and 100% free of hardware or `gilrs` deps.

use unbound_app::{FocusId, NavAction};
use unbound_engine_core::{DeterministicHasher, Vec2};

use crate::stack::{UiInputSourceKind, UiScreenStack};

/// Fixed-point scaling factor for deterministic scroll axis quantization (`1.0 == 1000`).
pub const UI_SCROLL_AXIS_SCALE: f32 = 1000.0;

/// Deterministic fixed-point 2D scroll axis payload (milli-units, NaN/Inf-free).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct UiScrollAxis {
    /// Horizontal scroll axis in milli-units (+right, -left).
    pub x_milli: i32,
    /// Vertical scroll axis in milli-units (+down, -up).
    pub y_milli: i32,
}

impl UiScrollAxis {
    /// Zero scroll axis constant.
    pub const ZERO: Self = Self {
        x_milli: 0,
        y_milli: 0,
    };

    /// Constructs a scroll axis from floating-point components with deterministic quantization.
    #[must_use]
    pub fn from_f32(x: f32, y: f32) -> Self {
        Self {
            x_milli: quantize_milli(x),
            y_milli: quantize_milli(y),
        }
    }

    /// Constructs a scroll axis from a normalized analog stick in `[-1.0, 1.0]` with radial deadzone.
    #[must_use]
    pub fn from_normalized_stick(x: f32, y: f32, deadzone: f32) -> Self {
        let sx = if x.is_finite() {
            x.clamp(-1.0, 1.0)
        } else {
            0.0
        };
        let sy = if y.is_finite() {
            y.clamp(-1.0, 1.0)
        } else {
            0.0
        };
        let dz = if deadzone.is_finite() {
            deadzone.clamp(0.0, 0.99)
        } else {
            0.0
        };
        let mag = sx.hypot(sy);
        if mag <= dz || mag <= 1e-6 {
            return Self::ZERO;
        }
        let rescaled = ((mag - dz) / (1.0 - dz)).clamp(0.0, 1.0);
        let factor = rescaled / mag;
        Self::from_f32(sx * factor, sy * factor)
    }

    /// Returns the horizontal scroll value as `f32`.
    #[must_use]
    pub fn x(self) -> f32 {
        self.x_milli as f32 / UI_SCROLL_AXIS_SCALE
    }

    /// Returns the vertical scroll value as `f32`.
    #[must_use]
    pub fn y(self) -> f32 {
        self.y_milli as f32 / UI_SCROLL_AXIS_SCALE
    }

    /// Returns `true` when both axes are zero.
    #[must_use]
    pub const fn is_zero(self) -> bool {
        self.x_milli == 0 && self.y_milli == 0
    }
}

fn quantize_milli(v: f32) -> i32 {
    if !v.is_finite() || v == 0.0 {
        return 0;
    }
    let scaled = (v * UI_SCROLL_AXIS_SCALE).round();
    if !scaled.is_finite() {
        return 0;
    }
    scaled.clamp(-2_000_000_000.0, 2_000_000_000.0) as i32
}

/// Abstract UI navigation action sampled from the engine input subsystem.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UiAbstractAction {
    Up,
    Down,
    Left,
    Right,
    Home,
    End,
    PageUp,
    PageDown,
    Confirm,
    Cancel,
    TabPrev,
    TabNext,
    Expand,
    Collapse,
}

impl UiAbstractAction {
    /// Translates this abstract action into its exact `unbound-ui` [`NavAction`].
    #[must_use]
    pub const fn to_nav_action(self) -> NavAction {
        match self {
            Self::Up => NavAction::Up,
            Self::Down => NavAction::Down,
            Self::Left => NavAction::Left,
            Self::Right => NavAction::Right,
            Self::Home => NavAction::Home,
            Self::End => NavAction::End,
            Self::PageUp => NavAction::PageUp,
            Self::PageDown => NavAction::PageDown,
            Self::Confirm => NavAction::Confirm,
            Self::Cancel => NavAction::Cancel,
            Self::TabPrev => NavAction::TabPrev,
            Self::TabNext => NavAction::TabNext,
            Self::Expand => NavAction::Expand,
            Self::Collapse => NavAction::Collapse,
        }
    }
}

/// Pure semantic UI navigation event produced by [`UiNavBridge`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum UiSemanticNavEvent {
    /// Discrete semantic navigation action directly compatible with `unbound-ui` [`NavAction`].
    Nav(NavAction),
    /// Continuous 1D/2D scroll axis (right stick or scroll wheel).
    ScrollAxis(UiScrollAxis),
    /// Continuous 2D spatial focus movement vector (left stick or 2D pad).
    Spatial2D {
        /// Normalized 2D direction vector in UI coordinates (+X right, +Y down).
        direction: Vec2,
    },
}

/// Per-frame abstract input snapshot fed into [`UiNavBridge`].
#[derive(Debug, Clone, Default)]
pub struct UiActionFrame {
    /// Active input device source for this frame.
    pub source: UiInputSourceKind,
    /// Discrete actions triggered (edge-pressed) on this frame.
    pub triggered_actions: Vec<UiAbstractAction>,
    /// Optional normalized 2D navigation stick vector (`[-1, 1]`, +X right, +Y down).
    pub nav_stick: Vec2,
    /// Optional normalized 2D scroll axis vector (`[-1, 1]`, +X right, +Y down).
    pub scroll_stick: Vec2,
}

/// Explicit directional neighbor overrides for a 2D spatial focus node.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct SpatialFocusNeighbors {
    pub up: Option<FocusId>,
    pub down: Option<FocusId>,
    pub left: Option<FocusId>,
    pub right: Option<FocusId>,
}

/// Focusable UI node geometry for deterministic 2D spatial navigation.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SpatialFocusNode {
    /// Unique focus target identifier.
    pub id: FocusId,
    /// Axis-aligned bounding rectangle `[x, y, width, height]` in UI coordinates.
    pub rect: [f32; 4],
    /// Optional explicit neighbor overrides taking precedence over geometric scoring.
    pub neighbors: SpatialFocusNeighbors,
    /// 节点是否处于启用状态（禁用节点在方向导航与 Tab 循环中自动跳过）。
    pub enabled: bool,
    /// 节点是否可见（隐藏节点在方向导航与 Tab 循环中自动跳过）。
    pub visible: bool,
}

impl SpatialFocusNode {
    /// Creates a [`SpatialFocusNode`] without explicit neighbor overrides.
    #[must_use]
    pub const fn new(id: FocusId, rect: [f32; 4]) -> Self {
        Self {
            id,
            rect,
            neighbors: SpatialFocusNeighbors {
                up: None,
                down: None,
                left: None,
                right: None,
            },
            enabled: true,
            visible: true,
        }
    }

    /// Attaches explicit neighbor overrides to this node.
    #[must_use]
    pub const fn with_neighbors(mut self, neighbors: SpatialFocusNeighbors) -> Self {
        self.neighbors = neighbors;
        self
    }

    /// 设置节点启用状态。
    #[must_use]
    pub const fn with_enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }

    /// 设置节点可见状态。
    #[must_use]
    pub const fn with_visible(mut self, visible: bool) -> Self {
        self.visible = visible;
        self
    }

    /// 判断节点是否启用、可见且拥有有限正面积包围盒。
    #[must_use]
    pub fn is_focusable(&self) -> bool {
        self.enabled && self.visible && is_valid_rect(self.rect)
    }
}

/// Scoring weights and cone threshold for deterministic 2D spatial focus navigation.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SpatialFocusConfig {
    /// Minimum cosine similarity between candidate offset and requested direction.
    pub min_direction_cos: f32,
    /// Penalty weight for perpendicular gap when candidates do not overlap on the cross axis.
    pub cross_gap_weight: f32,
    /// Penalty weight for perpendicular center-to-center distance.
    pub cross_center_weight: f32,
    /// Penalty weight for angular deviation from the requested direction.
    pub angle_weight: f32,
    /// Penalty weight for primary-axis center distance.
    pub primary_center_weight: f32,
}

impl Default for SpatialFocusConfig {
    fn default() -> Self {
        Self {
            min_direction_cos: 0.15,
            cross_gap_weight: 2.5,
            cross_center_weight: 0.35,
            angle_weight: 1.5,
            primary_center_weight: 0.1,
        }
    }
}

/// Deterministic 2D spatial focus navigator with explicit neighbor override and tie-breaking.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Spatial2DNavigator {
    pub config: SpatialFocusConfig,
}

impl Spatial2DNavigator {
    /// Creates a [`Spatial2DNavigator`] with custom scoring configuration.
    #[must_use]
    pub const fn new(config: SpatialFocusConfig) -> Self {
        Self { config }
    }

    /// Finds the best focus candidate along a continuous 2D direction vector.
    ///
    /// Rules (strict total order, independent of input slice ordering):
    /// 1. Explicit cardinal neighbor overrides apply when the direction closely matches a cardinal axis.
    /// 2. Only candidates in the forward half-plane with `cos(theta) >= min_direction_cos` qualify.
    /// 3. Candidates overlapping on the cross axis (tier 0) strictly beat non-overlapping ones (tier 1).
    /// 4. Within a tier, lower geometric cost wins; ties break deterministically by `FocusId::raw()`.
    #[must_use]
    pub fn find_next_by_vector(
        &self,
        origin: &SpatialFocusNode,
        direction: Vec2,
        candidates: &[SpatialFocusNode],
    ) -> Option<FocusId> {
        if !is_valid_rect(origin.rect) || !direction.is_finite() {
            return None;
        }
        let dir = direction.normalize_or_zero();
        if dir.length_squared() <= 1e-6 {
            return None;
        }

        // 沿显式四向邻居链查找；若直接邻居被禁用或隐藏，则顺链跳过并带环路保护。
        if let Some(explicit) = resolve_explicit_neighbor_chain(origin, dir, candidates) {
            return Some(explicit);
        }

        let defaults = SpatialFocusConfig::default();
        let min_direction_cos = if self.config.min_direction_cos.is_finite() {
            self.config.min_direction_cos.clamp(-1.0, 1.0)
        } else {
            defaults.min_direction_cos
        };
        let cross_gap_weight =
            sanitize_non_neg_weight(self.config.cross_gap_weight, defaults.cross_gap_weight);
        let cross_center_weight = sanitize_non_neg_weight(
            self.config.cross_center_weight,
            defaults.cross_center_weight,
        );
        let angle_weight = sanitize_non_neg_weight(self.config.angle_weight, defaults.angle_weight);
        let primary_center_weight = sanitize_non_neg_weight(
            self.config.primary_center_weight,
            defaults.primary_center_weight,
        );

        let origin_center = rect_center(origin.rect);
        let perp = Vec2::new(-dir.y, dir.x);
        let (o_cross_min, o_cross_max) = project_rect_interval(origin.rect, perp);
        let (_o_prim_min, o_prim_max) = project_rect_interval(origin.rect, dir);

        let mut best: Option<(u8, f32, u64, FocusId)> = None;
        for cand in candidates {
            if cand.id == origin.id || !cand.is_focusable() {
                continue;
            }
            let cand_center = rect_center(cand.rect);
            let delta = cand_center - origin_center;
            let dist = delta.length();
            if !dist.is_finite() || dist <= 1e-5 {
                continue;
            }
            let cos_theta = delta.dot(dir) / dist;
            if !cos_theta.is_finite() || cos_theta < min_direction_cos {
                continue;
            }

            let (c_cross_min, c_cross_max) = project_rect_interval(cand.rect, perp);
            let (c_prim_min, _c_prim_max) = project_rect_interval(cand.rect, dir);

            let cross_overlap = (o_cross_max.min(c_cross_max) - o_cross_min.max(c_cross_min)) > 0.0;
            let tier: u8 = if cross_overlap { 0 } else { 1 };

            let primary_gap = (c_prim_min - o_prim_max).max(0.0);
            let cross_gap = if cross_overlap {
                0.0
            } else {
                (c_cross_min - o_cross_max)
                    .max(o_cross_min - c_cross_max)
                    .max(0.0)
            };
            let cross_center_dist = delta.dot(perp).abs();
            let primary_center_dist = delta.dot(dir).max(0.0);
            let angle_penalty = (1.0 - cos_theta).max(0.0) * dist;

            let cost = primary_gap
                + cross_gap * cross_gap_weight
                + cross_center_dist * cross_center_weight
                + angle_penalty * angle_weight
                + primary_center_dist * primary_center_weight;
            if !cost.is_finite() {
                continue;
            }

            let replace = match best {
                None => true,
                Some((best_tier, best_cost, best_raw, _)) => {
                    tier < best_tier
                        || (tier == best_tier
                            && (cost < best_cost - 1e-5
                                || ((cost - best_cost).abs() <= 1e-5 && cand.id.raw() < best_raw)))
                }
            };
            if replace {
                best = Some((tier, cost, cand.id.raw(), cand.id));
            }
        }

        best.map(|(_, _, _, id)| id)
    }
}

fn is_valid_rect(r: [f32; 4]) -> bool {
    r[0].is_finite()
        && r[1].is_finite()
        && r[2].is_finite()
        && r[3].is_finite()
        && r[2] > 0.0
        && r[3] > 0.0
}

fn rect_center(r: [f32; 4]) -> Vec2 {
    Vec2::new(r[0] + r[2] * 0.5, r[1] + r[3] * 0.5)
}

fn project_rect_interval(r: [f32; 4], axis: Vec2) -> (f32, f32) {
    let corners = [
        Vec2::new(r[0], r[1]),
        Vec2::new(r[0] + r[2], r[1]),
        Vec2::new(r[0], r[1] + r[3]),
        Vec2::new(r[0] + r[2], r[1] + r[3]),
    ];
    let mut min_p = f32::INFINITY;
    let mut max_p = f32::NEG_INFINITY;
    for corner in corners {
        let proj = corner.dot(axis);
        min_p = min_p.min(proj);
        max_p = max_p.max(proj);
    }
    (min_p, max_p)
}

fn explicit_neighbor_for_dir(neighbors: SpatialFocusNeighbors, dir: Vec2) -> Option<FocusId> {
    if dir.x.abs() >= dir.y.abs() {
        if dir.x > 0.85 {
            neighbors.right
        } else if dir.x < -0.85 {
            neighbors.left
        } else {
            None
        }
    } else if dir.y > 0.85 {
        neighbors.down
    } else if dir.y < -0.85 {
        neighbors.up
    } else {
        None
    }
}

fn resolve_explicit_neighbor_chain(
    origin: &SpatialFocusNode,
    dir: Vec2,
    candidates: &[SpatialFocusNode],
) -> Option<FocusId> {
    let mut current_neighbors = origin.neighbors;
    let max_hops = candidates.len().max(1);
    let mut visited = Vec::new();
    visited.push(origin.id);

    for _ in 0..max_hops {
        let next_id = explicit_neighbor_for_dir(current_neighbors, dir)?;
        if visited.contains(&next_id) {
            return None;
        }
        visited.push(next_id);
        let node = candidates.iter().find(|c| c.id == next_id)?;
        if node.is_focusable() {
            return Some(node.id);
        }
        current_neighbors = node.neighbors;
    }
    None
}

fn sanitize_non_neg_weight(v: f32, fallback: f32) -> f32 {
    if v.is_finite() && v >= 0.0 {
        v
    } else {
        fallback
    }
}

/// Captured PIE snapshot of [`UiNavBridge`] configuration.
///
/// Restoring this snapshot unconditionally clears `stick_engaged` so held stick state never
/// leaks across PIE boundaries.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct UiNavBridgeSnapshot {
    pub stick_deadzone: f32,
    pub scroll_deadzone: f32,
    pub spatial: Spatial2DNavigator,
}

/// Stateful bridge translating abstract engine input frames into pure semantic UI navigation events.
#[derive(Debug, Clone)]
pub struct UiNavBridge {
    /// Radial deadzone for 2D spatial stick navigation.
    pub stick_deadzone: f32,
    /// Radial deadzone for continuous scroll stick input.
    pub scroll_deadzone: f32,
    /// Spatial 2D navigator instance.
    pub spatial: Spatial2DNavigator,
    stick_engaged: bool,
}

impl Default for UiNavBridge {
    fn default() -> Self {
        Self::new()
    }
}

impl UiNavBridge {
    /// Creates a [`UiNavBridge`] with standard gamepad deadzones.
    #[must_use]
    pub fn new() -> Self {
        Self {
            stick_deadzone: 0.25,
            scroll_deadzone: 0.15,
            spatial: Spatial2DNavigator::default(),
            stick_engaged: false,
        }
    }

    /// Returns `true` while the navigation stick is currently latched past `stick_deadzone`.
    #[must_use]
    pub const fn is_stick_engaged(&self) -> bool {
        self.stick_engaged
    }

    /// Captures a deterministic PIE snapshot of the navigation bridge configuration.
    #[must_use]
    pub const fn capture_pie_snapshot(&self) -> UiNavBridgeSnapshot {
        UiNavBridgeSnapshot {
            stick_deadzone: self.stick_deadzone,
            scroll_deadzone: self.scroll_deadzone,
            spatial: self.spatial,
        }
    }

    /// Clears transient stick latch state for PIE enter/exit.
    pub fn reset_pie_state(&mut self) {
        self.stick_engaged = false;
    }

    /// Restores configuration from a PIE snapshot and unconditionally clears stick latch state.
    pub fn restore_pie_snapshot(&mut self, snapshot: &UiNavBridgeSnapshot) {
        self.stick_deadzone = snapshot.stick_deadzone;
        self.scroll_deadzone = snapshot.scroll_deadzone;
        self.spatial = snapshot.spatial;
        self.stick_engaged = false;
    }

    /// Computes a deterministic 64-bit state hash for headless replay and PIE verification.
    #[must_use]
    pub fn state_hash(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        hasher.write_u64(u64::from(canonical_f32_bits(self.stick_deadzone)));
        hasher.write_u64(u64::from(canonical_f32_bits(self.scroll_deadzone)));
        hasher.write_u64(u64::from(canonical_f32_bits(
            self.spatial.config.min_direction_cos,
        )));
        hasher.write_u64(u64::from(canonical_f32_bits(
            self.spatial.config.cross_gap_weight,
        )));
        hasher.write_u64(u64::from(canonical_f32_bits(
            self.spatial.config.cross_center_weight,
        )));
        hasher.write_u64(u64::from(canonical_f32_bits(
            self.spatial.config.angle_weight,
        )));
        hasher.write_u64(u64::from(canonical_f32_bits(
            self.spatial.config.primary_center_weight,
        )));
        hasher.write_u64(u64::from(self.stick_engaged));
        hasher.finish()
    }

    /// Translates an abstract [`UiActionFrame`] into semantic [`UiSemanticNavEvent`] values
    /// and synchronizes the active [`UiInputSourceKind`] on `stack`.
    pub fn translate_frame(
        &mut self,
        frame: &UiActionFrame,
        stack: &mut UiScreenStack,
    ) -> Vec<UiSemanticNavEvent> {
        let mut events = Vec::new();
        let stick_dz = if self.stick_deadzone.is_finite() {
            self.stick_deadzone.clamp(0.01, 0.99)
        } else {
            0.25
        };
        let scroll_dz = if self.scroll_deadzone.is_finite() {
            self.scroll_deadzone.clamp(0.0, 0.99)
        } else {
            0.15
        };

        let nav_mag = if frame.nav_stick.is_finite() {
            frame.nav_stick.length()
        } else {
            0.0
        };
        let scroll = UiScrollAxis::from_normalized_stick(
            frame.scroll_stick.x,
            frame.scroll_stick.y,
            scroll_dz,
        );
        let has_input = !frame.triggered_actions.is_empty()
            || (nav_mag.is_finite() && nav_mag >= stick_dz)
            || !scroll.is_zero();

        if has_input {
            stack.set_input_source(frame.source);
        }

        for &action in &frame.triggered_actions {
            events.push(UiSemanticNavEvent::Nav(action.to_nav_action()));
        }

        if nav_mag.is_finite() && nav_mag >= stick_dz {
            let dir = frame.nav_stick.normalize_or_zero();
            if dir.is_finite() && dir.length_squared() > 1e-6 && !self.stick_engaged {
                self.stick_engaged = true;
                events.push(UiSemanticNavEvent::Spatial2D { direction: dir });
            }
        } else {
            self.stick_engaged = false;
        }

        if !scroll.is_zero() {
            events.push(UiSemanticNavEvent::ScrollAxis(scroll));
        }

        events
    }

    /// Applies a [`UiSemanticNavEvent::Spatial2D`] vector to `stack` using `nodes`,
    /// strictly honoring the active `FocusTrap` scope.
    ///
    /// 若当前焦点已失效、缺失或对应节点已被禁用/隐藏，则自动在栈顶 `FocusTrap` 内恢复至可用焦点；
    /// 候选集合严格裁剪到栈顶 `FocusTrap` 作用域，防止下层背景节点截胡或阻断模态框内导航。
    pub fn apply_spatial_2d(
        &self,
        direction: Vec2,
        nodes: &[SpatialFocusNode],
        stack: &mut UiScreenStack,
    ) -> Option<FocusId> {
        let top = stack.top()?;
        let scoped_nodes: Vec<SpatialFocusNode> = nodes
            .iter()
            .copied()
            .filter(|n| top.contains_focus_target(n.id))
            .collect();

        let is_eligible = |id: FocusId| {
            scoped_nodes
                .iter()
                .any(|n| n.id == id && n.is_focusable())
        };

        let Some(current) = stack.active_focus() else {
            return stack.recover_focus_filtered(is_eligible);
        };
        let Some(origin) = scoped_nodes
            .iter()
            .find(|n| n.id == current && n.is_focusable())
        else {
            return stack.recover_focus_filtered(is_eligible);
        };

        let next = self
            .spatial
            .find_next_by_vector(origin, direction, &scoped_nodes)?;
        let cause = stack.input_source().to_focus_cause();
        if stack.set_focus(next, cause) {
            Some(next)
        } else {
            None
        }
    }

    /// 将离散语义导航事件（D-pad 方向、Tab / Shift+Tab、Home / End）作用于 `stack`。
    ///
    /// 严格遵守栈顶 `FocusTrap` 边界、自动跳过禁用/隐藏节点并在焦点 ID 失效时自动恢复。
    pub fn apply_nav_action(
        &self,
        action: NavAction,
        nodes: &[SpatialFocusNode],
        stack: &mut UiScreenStack,
    ) -> Option<FocusId> {
        let is_eligible = |id: FocusId| {
            nodes
                .iter()
                .find(|n| n.id == id)
                .is_none_or(SpatialFocusNode::is_focusable)
        };

        match action {
            NavAction::Up => self.apply_spatial_2d(Vec2::new(0.0, -1.0), nodes, stack),
            NavAction::Down => self.apply_spatial_2d(Vec2::new(0.0, 1.0), nodes, stack),
            NavAction::Left => self.apply_spatial_2d(Vec2::new(-1.0, 0.0), nodes, stack),
            NavAction::Right => self.apply_spatial_2d(Vec2::new(1.0, 0.0), nodes, stack),
            NavAction::TabNext => stack.cycle_focus_filtered(true, is_eligible),
            NavAction::TabPrev => stack.cycle_focus_filtered(false, is_eligible),
            NavAction::Home => {
                let first = stack.top().and_then(|top| {
                    top.focusable_targets
                        .iter()
                        .copied()
                        .find(|&id| is_eligible(id))
                        .or_else(|| {
                            top.desired_focus_target()
                                .filter(|&id| is_eligible(id))
                        })
                })?;
                let cause = stack.input_source().to_focus_cause();
                if stack.set_focus(first, cause) {
                    Some(first)
                } else {
                    None
                }
            }
            NavAction::End => {
                let last = stack.top().and_then(|top| {
                    top.focusable_targets
                        .iter()
                        .rev()
                        .copied()
                        .find(|&id| is_eligible(id))
                        .or_else(|| {
                            top.desired_focus_target()
                                .filter(|&id| is_eligible(id))
                        })
                })?;
                let cause = stack.input_source().to_focus_cause();
                if stack.set_focus(last, cause) {
                    Some(last)
                } else {
                    None
                }
            }
            _ => stack.recover_focus_filtered(is_eligible),
        }
    }

    /// 分发单条 [`UiSemanticNavEvent`] 到 `stack` 并返回更新后的焦点 ID。
    pub fn apply_semantic_event(
        &self,
        event: UiSemanticNavEvent,
        nodes: &[SpatialFocusNode],
        stack: &mut UiScreenStack,
    ) -> Option<FocusId> {
        match event {
            UiSemanticNavEvent::Nav(action) => self.apply_nav_action(action, nodes, stack),
            UiSemanticNavEvent::Spatial2D { direction } => {
                self.apply_spatial_2d(direction, nodes, stack)
            }
            UiSemanticNavEvent::ScrollAxis(_) => stack.active_focus(),
        }
    }
}

fn canonical_f32_bits(v: f32) -> u32 {
    if v == 0.0 {
        0.0_f32.to_bits()
    } else if v.is_nan() {
        f32::NAN.to_bits()
    } else {
        v.to_bits()
    }
}
