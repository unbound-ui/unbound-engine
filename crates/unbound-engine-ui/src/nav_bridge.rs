use unbound_app::{FocusId, NavAction};
use unbound_engine_core::{DeterministicHasher, TimeMachineError, Vec2};

use crate::stack::{UiFocusStateSnapshot, UiInputSourceKind, UiScreenStack};
use crate::time_machine::{BinReader, BinWriter};

pub const UI_SCROLL_AXIS_SCALE: f32 = 1000.0;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct UiScrollAxis {
    pub x_milli: i32,
    pub y_milli: i32,
}

impl UiScrollAxis {
    pub const ZERO: Self = Self {
        x_milli: 0,
        y_milli: 0,
    };

    #[must_use]
    pub fn from_f32(x: f32, y: f32) -> Self {
        Self {
            x_milli: quantize_milli(x),
            y_milli: quantize_milli(y),
        }
    }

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

    #[must_use]
    pub fn x(self) -> f32 {
        self.x_milli as f32 / UI_SCROLL_AXIS_SCALE
    }

    #[must_use]
    pub fn y(self) -> f32 {
        self.y_milli as f32 / UI_SCROLL_AXIS_SCALE
    }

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

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum UiSemanticNavEvent {
    Nav(NavAction),
    ScrollAxis(UiScrollAxis),
    Spatial2D { direction: Vec2 },
}

#[derive(Debug, Clone, Default)]
pub struct UiActionFrame {
    pub source: UiInputSourceKind,
    pub triggered_actions: Vec<UiAbstractAction>,
    pub nav_stick: Vec2,
    pub scroll_stick: Vec2,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct SpatialFocusNeighbors {
    pub up: Option<FocusId>,
    pub down: Option<FocusId>,
    pub left: Option<FocusId>,
    pub right: Option<FocusId>,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SpatialFocusNode {
    pub id: FocusId,
    pub rect: [f32; 4],
    pub neighbors: SpatialFocusNeighbors,
    pub enabled: bool,
    pub visible: bool,
}

impl SpatialFocusNode {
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

    #[must_use]
    pub const fn with_neighbors(mut self, neighbors: SpatialFocusNeighbors) -> Self {
        self.neighbors = neighbors;
        self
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
    pub fn is_focusable(&self) -> bool {
        self.enabled && self.visible && is_valid_rect(self.rect)
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SpatialFocusConfig {
    pub min_direction_cos: f32,
    pub cross_gap_weight: f32,
    pub cross_center_weight: f32,
    pub angle_weight: f32,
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

#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Spatial2DNavigator {
    pub config: SpatialFocusConfig,
}

impl Spatial2DNavigator {
    #[must_use]
    pub const fn new(config: SpatialFocusConfig) -> Self {
        Self { config }
    }

    #[must_use]
    pub fn find_next_by_vector(
        &self,
        origin: &SpatialFocusNode,
        direction: Vec2,
        candidates: &[SpatialFocusNode],
    ) -> Option<FocusId> {
        self.find_next_by_vector_filtered(origin, direction, candidates, |_| true)
    }

    fn find_next_by_vector_filtered(
        &self,
        origin: &SpatialFocusNode,
        direction: Vec2,
        candidates: &[SpatialFocusNode],
        in_scope: impl Fn(FocusId) -> bool,
    ) -> Option<FocusId> {
        if !is_valid_rect(origin.rect) || !direction.is_finite() {
            return None;
        }
        let dir = direction.normalize_or_zero();
        if dir.length_squared() <= 1e-6 {
            return None;
        }

        if let Some(explicit) =
            resolve_explicit_neighbor_chain_filtered(origin, dir, candidates, &in_scope)
        {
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
            if cand.id == origin.id || !in_scope(cand.id) || !cand.is_focusable() {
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

    #[must_use]
    pub fn find_next_by_vector_with_wrap(
        &self,
        origin: &SpatialFocusNode,
        direction: Vec2,
        candidates: &[SpatialFocusNode],
        wrap_around: bool,
    ) -> Option<FocusId> {
        self.find_next_by_vector_with_wrap_filtered(
            origin,
            direction,
            candidates,
            wrap_around,
            |_| true,
        )
    }

    fn find_next_by_vector_with_wrap_filtered(
        &self,
        origin: &SpatialFocusNode,
        direction: Vec2,
        candidates: &[SpatialFocusNode],
        wrap_around: bool,
        in_scope: impl Fn(FocusId) -> bool,
    ) -> Option<FocusId> {
        if let Some(next) =
            self.find_next_by_vector_filtered(origin, direction, candidates, &in_scope)
        {
            return Some(next);
        }
        if !wrap_around || !is_valid_rect(origin.rect) || !direction.is_finite() {
            return None;
        }
        let dir = direction.normalize_or_zero();
        if dir.length_squared() <= 1e-6 {
            return None;
        }

        let origin_center = rect_center(origin.rect);
        let perp = Vec2::new(-dir.y, dir.x);
        let (o_cross_min, o_cross_max) = project_rect_interval(origin.rect, perp);

        let mut best: Option<(u8, f32, f32, u64, FocusId)> = None;
        for cand in candidates {
            if cand.id == origin.id || !in_scope(cand.id) || !cand.is_focusable() {
                continue;
            }
            let cand_center = rect_center(cand.rect);
            let delta = cand_center - origin_center;
            let back_proj = -delta.dot(dir);
            if !back_proj.is_finite() || back_proj <= 1e-5 {
                continue;
            }
            let (c_cross_min, c_cross_max) = project_rect_interval(cand.rect, perp);
            let cross_overlap = (o_cross_max.min(c_cross_max) - o_cross_min.max(c_cross_min)) > 0.0;
            let tier: u8 = if cross_overlap { 0 } else { 1 };
            let cross_dist = delta.dot(perp).abs();
            if !cross_dist.is_finite() {
                continue;
            }

            let replace = match best {
                None => true,
                Some((best_tier, best_back, best_cross, best_raw, _)) => {
                    tier < best_tier
                        || (tier == best_tier
                            && (back_proj > best_back + 1e-5
                                || ((back_proj - best_back).abs() <= 1e-5
                                    && (cross_dist < best_cross - 1e-5
                                        || ((cross_dist - best_cross).abs() <= 1e-5
                                            && cand.id.raw() < best_raw)))))
                }
            };
            if replace {
                best = Some((tier, back_proj, cross_dist, cand.id.raw(), cand.id));
            }
        }

        best.map(|(_, _, _, _, id)| id)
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

fn resolve_explicit_neighbor_chain_filtered(
    origin: &SpatialFocusNode,
    dir: Vec2,
    candidates: &[SpatialFocusNode],
    in_scope: &impl Fn(FocusId) -> bool,
) -> Option<FocusId> {
    let mut current_neighbors = origin.neighbors;
    let max_hops = candidates.len().max(1);

    for _ in 0..max_hops {
        let next_id = explicit_neighbor_for_dir(current_neighbors, dir)?;
        if next_id == origin.id {
            return None;
        }
        let node = candidates
            .iter()
            .find(|c| c.id == next_id && in_scope(c.id))?;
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct UiFocusNavigationSnapshot {
    pub focus: UiFocusStateSnapshot,
    pub stick_engaged: bool,
    pub wrap_around: bool,
    pub combined_state_hash: u64,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct UiNavBridgeSnapshot {
    pub stick_deadzone: f32,
    pub scroll_deadzone: f32,
    pub spatial: Spatial2DNavigator,
    pub wrap_around: bool,
}

#[derive(Debug, Clone)]
pub struct UiNavBridge {
    pub stick_deadzone: f32,
    pub scroll_deadzone: f32,
    pub spatial: Spatial2DNavigator,
    wrap_around: bool,
    stick_engaged: bool,
}

impl Default for UiNavBridge {
    fn default() -> Self {
        Self::new()
    }
}

impl UiNavBridge {
    #[must_use]
    pub fn new() -> Self {
        Self {
            stick_deadzone: 0.25,
            scroll_deadzone: 0.15,
            spatial: Spatial2DNavigator::default(),
            wrap_around: false,
            stick_engaged: false,
        }
    }

    #[must_use]
    pub const fn with_wrap_around(mut self, wrap_around: bool) -> Self {
        self.wrap_around = wrap_around;
        self
    }

    pub fn set_wrap_around(&mut self, wrap_around: bool) {
        self.wrap_around = wrap_around;
    }

    #[must_use]
    pub const fn wrap_around(&self) -> bool {
        self.wrap_around
    }

    #[must_use]
    pub const fn is_stick_engaged(&self) -> bool {
        self.stick_engaged
    }

    #[must_use]
    pub fn capture_focus_snapshot(&self, stack: &UiScreenStack) -> UiFocusNavigationSnapshot {
        let focus = stack.focus_state_snapshot();
        let mut hasher = DeterministicHasher::new();
        hasher.write_u64(focus.state_hash);
        hasher.write_u64(self.state_hash());
        UiFocusNavigationSnapshot {
            focus,
            stick_engaged: self.stick_engaged,
            wrap_around: self.wrap_around,
            combined_state_hash: hasher.finish(),
        }
    }

    #[must_use]
    pub const fn capture_pie_snapshot(&self) -> UiNavBridgeSnapshot {
        UiNavBridgeSnapshot {
            stick_deadzone: self.stick_deadzone,
            scroll_deadzone: self.scroll_deadzone,
            spatial: self.spatial,
            wrap_around: self.wrap_around,
        }
    }

    pub fn reset_pie_state(&mut self) {
        self.stick_engaged = false;
    }

    pub fn restore_pie_snapshot(&mut self, snapshot: &UiNavBridgeSnapshot) {
        self.stick_deadzone = snapshot.stick_deadzone;
        self.scroll_deadzone = snapshot.scroll_deadzone;
        self.spatial = snapshot.spatial;
        self.wrap_around = snapshot.wrap_around;
        self.stick_engaged = false;
    }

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
        hasher.write_u64(u64::from(self.wrap_around));
        hasher.write_u64(u64::from(self.stick_engaged));
        hasher.finish()
    }

    pub(crate) fn encode_binary(&self, writer: &mut BinWriter) {
        writer.write_f32(self.stick_deadzone);
        writer.write_f32(self.scroll_deadzone);
        writer.write_f32(self.spatial.config.min_direction_cos);
        writer.write_f32(self.spatial.config.cross_gap_weight);
        writer.write_f32(self.spatial.config.cross_center_weight);
        writer.write_f32(self.spatial.config.angle_weight);
        writer.write_f32(self.spatial.config.primary_center_weight);
        writer.write_bool(self.wrap_around);
        writer.write_bool(self.stick_engaged);
    }

    pub(crate) fn decode_binary(reader: &mut BinReader<'_>) -> Result<Self, TimeMachineError> {
        let stick_deadzone = reader.read_f32()?;
        let scroll_deadzone = reader.read_f32()?;
        let config = SpatialFocusConfig {
            min_direction_cos: reader.read_f32()?,
            cross_gap_weight: reader.read_f32()?,
            cross_center_weight: reader.read_f32()?,
            angle_weight: reader.read_f32()?,
            primary_center_weight: reader.read_f32()?,
        };
        let wrap_around = reader.read_bool()?;
        let stick_engaged = reader.read_bool()?;
        Ok(Self {
            stick_deadzone,
            scroll_deadzone,
            spatial: Spatial2DNavigator::new(config),
            wrap_around,
            stick_engaged,
        })
    }

    pub fn translate_frame(
        &mut self,
        frame: &UiActionFrame,
        stack: &mut UiScreenStack,
    ) -> Vec<UiSemanticNavEvent> {
        let mut events = Vec::new();
        self.translate_frame_into(frame, stack, &mut events);
        events
    }

    pub fn translate_frame_into(
        &mut self,
        frame: &UiActionFrame,
        stack: &mut UiScreenStack,
        out: &mut Vec<UiSemanticNavEvent>,
    ) {
        out.clear();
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
            out.push(UiSemanticNavEvent::Nav(action.to_nav_action()));
        }

        if nav_mag.is_finite() && nav_mag >= stick_dz {
            let dir = frame.nav_stick.normalize_or_zero();
            if dir.is_finite() && dir.length_squared() > 1e-6 && !self.stick_engaged {
                self.stick_engaged = true;
                out.push(UiSemanticNavEvent::Spatial2D { direction: dir });
            }
        } else {
            self.stick_engaged = false;
        }

        if !scroll.is_zero() {
            out.push(UiSemanticNavEvent::ScrollAxis(scroll));
        }
    }

    pub fn apply_spatial_2d(
        &self,
        direction: Vec2,
        nodes: &[SpatialFocusNode],
        stack: &mut UiScreenStack,
    ) -> Option<FocusId> {
        let current = stack.active_focus();
        let next_candidate = {
            let top = stack.top()?;
            let origin = current.and_then(|cur| {
                nodes
                    .iter()
                    .copied()
                    .find(|n| n.id == cur && top.contains_focus_target(n.id) && n.is_focusable())
            });
            origin.map(|origin| {
                self.spatial.find_next_by_vector_with_wrap_filtered(
                    &origin,
                    direction,
                    nodes,
                    self.wrap_around,
                    |id| top.contains_focus_target(id),
                )
            })
        };

        let Some(resolved_next) = next_candidate else {
            return stack.recover_focus_filtered(|id| {
                nodes.iter().any(|n| n.id == id && n.is_focusable())
            });
        };

        let next = resolved_next?;
        let cause = stack.input_source().to_focus_cause();
        if stack.set_focus(next, cause) {
            Some(next)
        } else {
            None
        }
    }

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
                let Some(first) = stack.top().and_then(|top| {
                    top.focusable_targets
                        .iter()
                        .copied()
                        .find(|&id| is_eligible(id))
                        .or_else(|| top.desired_focus_target().filter(|&id| is_eligible(id)))
                }) else {
                    return stack.recover_focus_filtered(is_eligible);
                };
                let cause = stack.input_source().to_focus_cause();
                if stack.set_focus(first, cause) {
                    Some(first)
                } else {
                    None
                }
            }
            NavAction::End => {
                let Some(last) = stack.top().and_then(|top| {
                    top.focusable_targets
                        .iter()
                        .rev()
                        .copied()
                        .find(|&id| is_eligible(id))
                        .or_else(|| top.desired_focus_target().filter(|&id| is_eligible(id)))
                }) else {
                    return stack.recover_focus_filtered(is_eligible);
                };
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
