use core::cmp::Reverse;

use unbound_engine_core::{DeterministicHasher, Vec2};

use crate::projection::ScreenLayoutMetrics;

const LAYOUT_EPSILON: f32 = 1e-4;

pub const DEFAULT_FLOATING_MIN_SPACING: f32 = 4.0;

pub const DEFAULT_MAX_AVOIDANCE_STEPS: u32 = 16;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum FloatingPlacement {
    #[default]
    Bottom,
    Top,
    Right,
    Left,
}

impl FloatingPlacement {
    #[must_use]
    pub const fn opposite(self) -> Self {
        match self {
            Self::Bottom => Self::Top,
            Self::Top => Self::Bottom,
            Self::Right => Self::Left,
            Self::Left => Self::Right,
        }
    }

    #[must_use]
    pub const fn fallback_order(self) -> [Self; 4] {
        match self {
            Self::Bottom => [Self::Bottom, Self::Top, Self::Right, Self::Left],
            Self::Top => [Self::Top, Self::Bottom, Self::Right, Self::Left],
            Self::Right => [Self::Right, Self::Left, Self::Bottom, Self::Top],
            Self::Left => [Self::Left, Self::Right, Self::Bottom, Self::Top],
        }
    }

    #[must_use]
    const fn hash_tag(self) -> u64 {
        match self {
            Self::Bottom => 1,
            Self::Top => 2,
            Self::Right => 3,
            Self::Left => 4,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct FloatingRect {
    pub x: f32,
    pub y: f32,
    pub width: f32,
    pub height: f32,
}

impl FloatingRect {
    #[must_use]
    pub fn new(x: f32, y: f32, width: f32, height: f32) -> Self {
        Self {
            x: sanitize_coord(x),
            y: sanitize_coord(y),
            width: sanitize_non_neg(width),
            height: sanitize_non_neg(height),
        }
    }

    #[must_use]
    pub fn from_center(center: Vec2, size: Vec2) -> Self {
        let cx = sanitize_coord(center.x);
        let cy = sanitize_coord(center.y);
        let w = sanitize_non_neg(size.x);
        let h = sanitize_non_neg(size.y);
        let x = sanitize_coord(cx - w * 0.5);
        let y = sanitize_coord(cy - h * 0.5);
        Self {
            x,
            y,
            width: w,
            height: h,
        }
    }

    #[must_use]
    pub const fn min(self) -> Vec2 {
        Vec2::new(self.x, self.y)
    }

    #[must_use]
    pub fn max(self) -> Vec2 {
        let max_x = self.x + self.width;
        let max_y = self.y + self.height;
        Vec2::new(
            if max_x.is_finite() { max_x } else { self.x },
            if max_y.is_finite() { max_y } else { self.y },
        )
    }

    #[must_use]
    pub fn center(self) -> Vec2 {
        let max = self.max();
        Vec2::new((self.x + max.x) * 0.5, (self.y + max.y) * 0.5)
    }

    #[must_use]
    pub const fn size(self) -> Vec2 {
        Vec2::new(self.width, self.height)
    }

    #[must_use]
    pub const fn is_finite(self) -> bool {
        self.x.is_finite()
            && self.y.is_finite()
            && self.width.is_finite()
            && self.height.is_finite()
    }

    #[must_use]
    pub fn area(self) -> f32 {
        let a = self.width * self.height;
        if a.is_finite() && a > 0.0 { a } else { 0.0 }
    }

    #[must_use]
    pub fn intersects(self, other: Self) -> bool {
        self.intersects_with_gap(other, 0.0)
    }

    #[must_use]
    pub fn intersects_with_gap(self, other: Self, gap: f32) -> bool {
        if !self.is_finite() || !other.is_finite() {
            return false;
        }
        if self.width <= 0.0 || self.height <= 0.0 || other.width <= 0.0 || other.height <= 0.0 {
            return false;
        }
        let pad = sanitize_non_neg(gap);
        let a_max = self.max();
        let b_max = other.max();
        self.x < b_max.x + pad - LAYOUT_EPSILON
            && a_max.x + pad > other.x + LAYOUT_EPSILON
            && self.y < b_max.y + pad - LAYOUT_EPSILON
            && a_max.y + pad > other.y + LAYOUT_EPSILON
    }

    #[must_use]
    pub fn overlap_area_with_gap(self, other: Self, gap: f32) -> f32 {
        if !self.is_finite() || !other.is_finite() {
            return 0.0;
        }
        let pad = sanitize_non_neg(gap) * 0.5;
        let a_min_x = self.x - pad;
        let a_min_y = self.y - pad;
        let a_max = self.max();
        let a_max_x = a_max.x + pad;
        let a_max_y = a_max.y + pad;

        let b_min_x = other.x - pad;
        let b_min_y = other.y - pad;
        let b_max = other.max();
        let b_max_x = b_max.x + pad;
        let b_max_y = b_max.y + pad;

        let ox = (a_max_x.min(b_max_x) - a_min_x.max(b_min_x)).max(0.0);
        let oy = (a_max_y.min(b_max_y) - a_min_y.max(b_min_y)).max(0.0);
        let area = ox * oy;
        if area.is_finite() { area } else { f32::MAX }
    }

    #[must_use]
    pub fn is_contained_in(self, bounds: Self, epsilon: f32) -> bool {
        if !self.is_finite() || !bounds.is_finite() {
            return false;
        }
        let eps = sanitize_non_neg(epsilon);
        let self_max = self.max();
        let bounds_max = bounds.max();
        self.x >= bounds.x - eps
            && self.y >= bounds.y - eps
            && self_max.x <= bounds_max.x + eps
            && self_max.y <= bounds_max.y + eps
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TooltipAnchorRequest {
    pub anchor_rect: FloatingRect,
    pub panel_size: Vec2,
    pub preferred: FloatingPlacement,
    pub gap: f32,
    pub safe_margin: Vec2,
    pub cross_axis_align: f32,
}

impl TooltipAnchorRequest {
    #[must_use]
    pub fn at_point(point: Vec2, panel_size: Vec2, preferred: FloatingPlacement) -> Self {
        Self {
            anchor_rect: FloatingRect::new(point.x, point.y, 0.0, 0.0),
            panel_size,
            preferred,
            gap: 0.0,
            safe_margin: Vec2::ZERO,
            cross_axis_align: 0.5,
        }
    }

    #[must_use]
    pub fn around_rect(
        anchor_rect: FloatingRect,
        panel_size: Vec2,
        preferred: FloatingPlacement,
    ) -> Self {
        Self {
            anchor_rect,
            panel_size,
            preferred,
            gap: 0.0,
            safe_margin: Vec2::ZERO,
            cross_axis_align: 0.5,
        }
    }

    #[must_use]
    pub const fn with_gap(mut self, gap: f32) -> Self {
        self.gap = gap;
        self
    }

    #[must_use]
    pub const fn with_safe_margin(mut self, margin: Vec2) -> Self {
        self.safe_margin = margin;
        self
    }

    #[must_use]
    pub const fn with_cross_axis_align(mut self, align: f32) -> Self {
        self.cross_axis_align = align;
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TooltipAnchorLayout {
    pub rect: FloatingRect,
    pub placement: FloatingPlacement,
    pub flipped: bool,
    pub clamped: bool,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FloatingAnchorItem {
    pub id: u64,
    pub anchor_position: Vec2,
    pub size: Vec2,
    pub preferred: FloatingPlacement,
    pub gap: f32,
    pub priority: i32,
}

impl FloatingAnchorItem {
    #[must_use]
    pub const fn new(
        id: u64,
        anchor_position: Vec2,
        size: Vec2,
        preferred: FloatingPlacement,
    ) -> Self {
        Self {
            id,
            anchor_position,
            size,
            preferred,
            gap: 0.0,
            priority: 0,
        }
    }

    #[must_use]
    pub const fn with_gap(mut self, gap: f32) -> Self {
        self.gap = gap;
        self
    }

    #[must_use]
    pub const fn with_priority(mut self, priority: i32) -> Self {
        self.priority = priority;
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FloatingAnchorLayoutConfig {
    pub safe_margin: Vec2,
    pub min_spacing: f32,
    pub max_avoidance_steps: u32,
    pub avoid_overlaps: bool,
}

impl Default for FloatingAnchorLayoutConfig {
    fn default() -> Self {
        Self {
            safe_margin: Vec2::ZERO,
            min_spacing: DEFAULT_FLOATING_MIN_SPACING,
            max_avoidance_steps: DEFAULT_MAX_AVOIDANCE_STEPS,
            avoid_overlaps: true,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ResolvedFloatingAnchor {
    pub id: u64,
    pub priority: i32,
    pub rect: FloatingRect,
    pub placement: FloatingPlacement,
    pub flipped: bool,
    pub clamped: bool,
    pub displaced: bool,
}

#[must_use]
pub fn resolve_tooltip_anchor(
    request: TooltipAnchorRequest,
    metrics: &ScreenLayoutMetrics,
) -> TooltipAnchorLayout {
    let bounds = sanitized_padded_safe_rect(metrics.safe_area_rect, request.safe_margin);
    let anchor = FloatingRect::new(
        request.anchor_rect.x,
        request.anchor_rect.y,
        request.anchor_rect.width,
        request.anchor_rect.height,
    );
    let panel_w = sanitize_non_neg(request.panel_size.x);
    let panel_h = sanitize_non_neg(request.panel_size.y);
    let gap = sanitize_non_neg(request.gap);
    let align = if request.cross_axis_align.is_finite() {
        request.cross_axis_align.clamp(0.0, 1.0)
    } else {
        0.5
    };

    let order = request.preferred.fallback_order();
    let mut best_placement = order[0];
    let mut best_raw = raw_origin_for_placement(anchor, panel_w, panel_h, gap, align, order[0]);
    let mut best_rank = candidate_rank(best_raw, panel_w, panel_h, bounds, order[0]);

    for &placement in &order[1..] {
        let raw = raw_origin_for_placement(anchor, panel_w, panel_h, gap, align, placement);
        let rank = candidate_rank(raw, panel_w, panel_h, bounds, placement);
        if is_better_rank(rank, best_rank) {
            best_placement = placement;
            best_raw = raw;
            best_rank = rank;
        }
    }

    let (clamped_pos, clamped) = clamp_panel_origin(best_raw, panel_w, panel_h, bounds);
    TooltipAnchorLayout {
        rect: FloatingRect::new(clamped_pos.x, clamped_pos.y, panel_w, panel_h),
        placement: best_placement,
        flipped: best_placement != request.preferred,
        clamped,
    }
}

const STACK_ANCHOR_SCRATCH_CAP: usize = 32;

pub fn resolve_floating_anchors_batch(
    items: &[FloatingAnchorItem],
    metrics: &ScreenLayoutMetrics,
    config: FloatingAnchorLayoutConfig,
    out: &mut Vec<ResolvedFloatingAnchor>,
) {
    if items.is_empty() {
        out.clear();
        return;
    }
    if items.len() <= STACK_ANCHOR_SCRATCH_CAP {
        let mut stack_buf = [items[0]; STACK_ANCHOR_SCRATCH_CAP];
        let slice = &mut stack_buf[..items.len()];
        slice.copy_from_slice(items);
        slice.sort_unstable_by_key(|item| (Reverse(item.priority), item.id));
        resolve_floating_anchors_sorted_slice(slice, metrics, config, out);
        return;
    }
    let mut scratch = Vec::with_capacity(items.len());
    resolve_floating_anchors_batch_with_scratch(items, metrics, config, &mut scratch, out);
}

pub fn resolve_floating_anchors_batch_with_scratch(
    items: &[FloatingAnchorItem],
    metrics: &ScreenLayoutMetrics,
    config: FloatingAnchorLayoutConfig,
    scratch: &mut Vec<FloatingAnchorItem>,
    out: &mut Vec<ResolvedFloatingAnchor>,
) {
    if items.is_empty() {
        out.clear();
        return;
    }

    scratch.clear();
    scratch.extend_from_slice(items);
    scratch.sort_unstable_by_key(|item| (Reverse(item.priority), item.id));
    resolve_floating_anchors_sorted_slice(scratch.as_slice(), metrics, config, out);
}

fn resolve_floating_anchors_sorted_slice(
    sorted_items: &[FloatingAnchorItem],
    metrics: &ScreenLayoutMetrics,
    config: FloatingAnchorLayoutConfig,
    out: &mut Vec<ResolvedFloatingAnchor>,
) {
    out.clear();
    let bounds = sanitized_padded_safe_rect(metrics.safe_area_rect, config.safe_margin);
    let min_spacing = sanitize_non_neg(config.min_spacing);
    out.reserve(sorted_items.len());

    for &item in sorted_items {
        let request =
            TooltipAnchorRequest::at_point(item.anchor_position, item.size, item.preferred)
                .with_gap(item.gap)
                .with_safe_margin(config.safe_margin);
        let base = resolve_tooltip_anchor(request, metrics);

        let mut final_rect = base.rect;
        let mut final_placement = base.placement;
        let mut final_flipped = base.flipped;
        let mut final_clamped = base.clamped;
        let mut displaced = false;

        if config.avoid_overlaps
            && final_rect.width > 0.0
            && final_rect.height > 0.0
            && overlaps_any(final_rect, out, min_spacing)
        {
            let mut resolved_without_overlap = false;

            let anchor = FloatingRect::new(request.anchor_rect.x, request.anchor_rect.y, 0.0, 0.0);
            let gap = sanitize_non_neg(item.gap);
            for alt in item.preferred.fallback_order() {
                if alt == base.placement {
                    continue;
                }
                let raw = raw_origin_for_placement(
                    anchor,
                    final_rect.width,
                    final_rect.height,
                    gap,
                    0.5,
                    alt,
                );
                let (clamped_pos, was_clamped) =
                    clamp_panel_origin(raw, final_rect.width, final_rect.height, bounds);
                let candidate = FloatingRect::new(
                    clamped_pos.x,
                    clamped_pos.y,
                    final_rect.width,
                    final_rect.height,
                );
                if !overlaps_any(candidate, out, min_spacing) {
                    final_rect = candidate;
                    final_placement = alt;
                    final_flipped = alt != item.preferred;
                    final_clamped = was_clamped;
                    displaced = true;
                    resolved_without_overlap = true;
                    break;
                }
            }

            if !resolved_without_overlap && config.max_avoidance_steps > 0 {
                let step_x = (final_rect.width + min_spacing).max(1.0);
                let step_y = (final_rect.height + min_spacing).max(1.0);
                let mut best_rect = final_rect;
                let mut best_overlap = total_overlap_area(final_rect, out, min_spacing);
                let mut best_dist_sq = 0.0_f32;
                let mut best_clamped = final_clamped;

                const DIRS: [(f32, f32); 8] = [
                    (0.0, -1.0),
                    (0.0, 1.0),
                    (1.0, 0.0),
                    (-1.0, 0.0),
                    (1.0, -1.0),
                    (-1.0, -1.0),
                    (1.0, 1.0),
                    (-1.0, 1.0),
                ];

                'search: for ring in 1..=config.max_avoidance_steps {
                    let rf = ring as f32;
                    for (dx, dy) in DIRS {
                        let raw_pos = Vec2::new(
                            base.rect.x + dx * step_x * rf,
                            base.rect.y + dy * step_y * rf,
                        );
                        let (clamped_pos, was_clamped) = clamp_panel_origin(
                            raw_pos,
                            final_rect.width,
                            final_rect.height,
                            bounds,
                        );
                        let candidate = FloatingRect::new(
                            clamped_pos.x,
                            clamped_pos.y,
                            final_rect.width,
                            final_rect.height,
                        );
                        let overlap = total_overlap_area(candidate, out, min_spacing);
                        let dist_sq = (candidate.x - base.rect.x).powi(2)
                            + (candidate.y - base.rect.y).powi(2);

                        if overlap <= LAYOUT_EPSILON {
                            best_rect = candidate;
                            best_clamped = was_clamped;
                            displaced = true;
                            break 'search;
                        }

                        let strictly_better = overlap + LAYOUT_EPSILON < best_overlap
                            || ((overlap - best_overlap).abs() <= LAYOUT_EPSILON
                                && dist_sq + LAYOUT_EPSILON < best_dist_sq);
                        if strictly_better {
                            best_rect = candidate;
                            best_overlap = overlap;
                            best_dist_sq = dist_sq;
                            best_clamped = was_clamped;
                            displaced = (best_rect.x - base.rect.x).abs() > LAYOUT_EPSILON
                                || (best_rect.y - base.rect.y).abs() > LAYOUT_EPSILON;
                        }
                    }
                }

                final_rect = best_rect;
                final_clamped = best_clamped;
            }
        }

        out.push(ResolvedFloatingAnchor {
            id: item.id,
            priority: item.priority,
            rect: final_rect,
            placement: final_placement,
            flipped: final_flipped,
            clamped: final_clamped,
            displaced,
        });
    }

    out.sort_unstable_by_key(|entry| entry.id);
}

#[must_use]
pub fn floating_anchor_layout_hash(layouts: &[ResolvedFloatingAnchor]) -> u64 {
    let mut hasher = DeterministicHasher::new();
    hasher.write_u64(layouts.len() as u64);
    for item in layouts {
        hasher.write_u64(item.id);
        hasher.write_u64(i64::from(item.priority) as u64);
        hasher.write_u64(u64::from(canonical_f32_bits(item.rect.x)));
        hasher.write_u64(u64::from(canonical_f32_bits(item.rect.y)));
        hasher.write_u64(u64::from(canonical_f32_bits(item.rect.width)));
        hasher.write_u64(u64::from(canonical_f32_bits(item.rect.height)));
        hasher.write_u64(item.placement.hash_tag());
        hasher.write_u64(u64::from(item.flipped));
        hasher.write_u64(u64::from(item.clamped));
        hasher.write_u64(u64::from(item.displaced));
    }
    hasher.finish()
}

#[derive(Debug, Clone, Copy)]
struct PlacementRank {
    tier: u8,
    primary_overflow: f32,
    total_overflow: f32,
}

fn candidate_rank(
    raw: Vec2,
    panel_w: f32,
    panel_h: f32,
    bounds: FloatingRect,
    placement: FloatingPlacement,
) -> PlacementRank {
    let bounds_max = bounds.max();
    let left_over = (bounds.x - raw.x).max(0.0);
    let right_over = (raw.x + panel_w - bounds_max.x).max(0.0);
    let top_over = (bounds.y - raw.y).max(0.0);
    let bottom_over = (raw.y + panel_h - bounds_max.y).max(0.0);

    let (primary_over, cross_over) = match placement {
        FloatingPlacement::Bottom => (bottom_over, left_over + right_over + top_over),
        FloatingPlacement::Top => (top_over, left_over + right_over + bottom_over),
        FloatingPlacement::Right => (right_over, top_over + bottom_over + left_over),
        FloatingPlacement::Left => (left_over, top_over + bottom_over + right_over),
    };

    let primary_overflow = sanitize_overflow(primary_over);
    let total_overflow = sanitize_overflow(primary_over + cross_over);

    let tier = if primary_overflow <= LAYOUT_EPSILON && total_overflow <= LAYOUT_EPSILON {
        0
    } else if primary_overflow <= LAYOUT_EPSILON {
        1
    } else {
        2
    };

    PlacementRank {
        tier,
        primary_overflow,
        total_overflow,
    }
}

fn is_better_rank(candidate: PlacementRank, current: PlacementRank) -> bool {
    if candidate.tier != current.tier {
        return candidate.tier < current.tier;
    }
    if candidate.tier <= 1 {
        return false;
    }
    if candidate.primary_overflow + LAYOUT_EPSILON < current.primary_overflow {
        return true;
    }
    if (candidate.primary_overflow - current.primary_overflow).abs() <= LAYOUT_EPSILON {
        return candidate.total_overflow + LAYOUT_EPSILON < current.total_overflow;
    }
    false
}

fn raw_origin_for_placement(
    anchor: FloatingRect,
    panel_w: f32,
    panel_h: f32,
    gap: f32,
    align: f32,
    placement: FloatingPlacement,
) -> Vec2 {
    let (x, y) = match placement {
        FloatingPlacement::Bottom => (
            anchor.x + (anchor.width - panel_w) * align,
            anchor.y + anchor.height + gap,
        ),
        FloatingPlacement::Top => (
            anchor.x + (anchor.width - panel_w) * align,
            anchor.y - gap - panel_h,
        ),
        FloatingPlacement::Right => (
            anchor.x + anchor.width + gap,
            anchor.y + (anchor.height - panel_h) * align,
        ),
        FloatingPlacement::Left => (
            anchor.x - gap - panel_w,
            anchor.y + (anchor.height - panel_h) * align,
        ),
    };
    Vec2::new(sanitize_coord(x), sanitize_coord(y))
}

fn clamp_panel_origin(raw: Vec2, panel_w: f32, panel_h: f32, bounds: FloatingRect) -> (Vec2, bool) {
    let bounds_max = bounds.max();
    let max_x = bounds_max.x - panel_w;
    let max_y = bounds_max.y - panel_h;

    let x = if !raw.x.is_finite() {
        bounds.x
    } else if max_x >= bounds.x {
        raw.x.clamp(bounds.x, max_x)
    } else {
        bounds.x
    };

    let y = if !raw.y.is_finite() {
        bounds.y
    } else if max_y >= bounds.y {
        raw.y.clamp(bounds.y, max_y)
    } else {
        bounds.y
    };

    let clean_x = sanitize_coord(x);
    let clean_y = sanitize_coord(y);
    let clamped =
        (clean_x - raw.x).abs() > LAYOUT_EPSILON || (clean_y - raw.y).abs() > LAYOUT_EPSILON;
    (Vec2::new(clean_x, clean_y), clamped)
}

fn sanitized_padded_safe_rect(safe_area_rect: [f32; 4], safe_margin: Vec2) -> FloatingRect {
    let raw_min_x = sanitize_coord(safe_area_rect[0]);
    let raw_min_y = sanitize_coord(safe_area_rect[1]);
    let raw_w = sanitize_non_neg(safe_area_rect[2]);
    let raw_h = sanitize_non_neg(safe_area_rect[3]);

    let raw_max_x = raw_min_x + raw_w;
    let raw_max_y = raw_min_y + raw_h;
    if !raw_max_x.is_finite() || !raw_max_y.is_finite() {
        return FloatingRect::default();
    }

    let mx = sanitize_non_neg(safe_margin.x);
    let my = sanitize_non_neg(safe_margin.y);

    let min_x = raw_min_x + mx;
    let max_x = raw_max_x - mx;
    let (x, w) = if min_x <= max_x && min_x.is_finite() && max_x.is_finite() {
        (min_x, max_x - min_x)
    } else {
        ((raw_min_x + raw_max_x) * 0.5, 0.0)
    };

    let min_y = raw_min_y + my;
    let max_y = raw_max_y - my;
    let (y, h) = if min_y <= max_y && min_y.is_finite() && max_y.is_finite() {
        (min_y, max_y - min_y)
    } else {
        ((raw_min_y + raw_max_y) * 0.5, 0.0)
    };

    FloatingRect::new(x, y, w, h)
}

fn overlaps_any(candidate: FloatingRect, placed: &[ResolvedFloatingAnchor], gap: f32) -> bool {
    placed
        .iter()
        .any(|existing| candidate.intersects_with_gap(existing.rect, gap))
}

fn total_overlap_area(candidate: FloatingRect, placed: &[ResolvedFloatingAnchor], gap: f32) -> f32 {
    let mut sum = 0.0_f32;
    for existing in placed {
        let area = candidate.overlap_area_with_gap(existing.rect, gap);
        let next = sum + area;
        if next.is_finite() {
            sum = next;
        } else {
            return f32::MAX;
        }
    }
    sum
}

fn sanitize_coord(v: f32) -> f32 {
    if v.is_finite() { v } else { 0.0 }
}

fn sanitize_non_neg(v: f32) -> f32 {
    if v.is_finite() && v > 0.0 { v } else { 0.0 }
}

fn sanitize_overflow(v: f32) -> f32 {
    if v.is_finite() && v > 0.0 {
        v
    } else if v.is_nan() || v.is_infinite() {
        f32::MAX
    } else {
        0.0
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
