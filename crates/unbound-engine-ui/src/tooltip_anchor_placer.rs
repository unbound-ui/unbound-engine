use unbound_engine_core::{Blake3Hasher, PieParticipant, hash_to_hex};

pub const TOOLTIP_ANCHOR_PLACER_STATE_HASH_DOMAIN: &[u8] = b"unbound.ui.tooltip_anchor_placer.v1";

pub const TOOLTIP_ANCHOR_PLACER_PIE_PARTICIPANT_NAME: &str = "ui_tooltip_anchor_placer";

pub const MAX_AVOID_RECTS: usize = 32;

pub const DEFAULT_TOOLTIP_SHOW_DELAY_MS: u32 = 300;

pub const DEFAULT_TOOLTIP_HIDE_GRACE_MS: u32 = 150;

pub const DEFAULT_TOOLTIP_FAST_SWITCH_WINDOW_MS: u32 = 250;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RectPx {
    pub x: i32,
    pub y: i32,
    pub width: i32,
    pub height: i32,
}

impl RectPx {
    #[must_use]
    pub const fn new(x: i32, y: i32, width: i32, height: i32) -> Self {
        Self {
            x,
            y,
            width,
            height,
        }
    }

    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.width <= 0 || self.height <= 0
    }

    #[must_use]
    pub const fn area_px2(self) -> u64 {
        if self.is_empty() {
            return 0;
        }
        (self.width as u64).saturating_mul(self.height as u64)
    }

    #[must_use]
    pub const fn intersection_area_px2(self, other: Self) -> u64 {
        if self.is_empty() || other.is_empty() {
            return 0;
        }
        let ax0 = self.x as i64;
        let ax1 = ax0 + (self.width as i64);
        let ay0 = self.y as i64;
        let ay1 = ay0 + (self.height as i64);

        let bx0 = other.x as i64;
        let bx1 = bx0 + (other.width as i64);
        let by0 = other.y as i64;
        let by1 = by0 + (other.height as i64);

        let x0 = if ax0 > bx0 { ax0 } else { bx0 };
        let x1 = if ax1 < bx1 { ax1 } else { bx1 };
        let y0 = if ay0 > by0 { ay0 } else { by0 };
        let y1 = if ay1 < by1 { ay1 } else { by1 };

        if x1 <= x0 || y1 <= y0 {
            return 0;
        }

        let overlap_w = (x1 - x0) as u64;
        let overlap_h = (y1 - y0) as u64;
        overlap_w.saturating_mul(overlap_h)
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TooltipPlacement {
    #[default]
    Top,
    Bottom,
    Left,
    Right,
}

impl TooltipPlacement {
    pub const DEFAULT_ORDER: [Self; 4] = [Self::Top, Self::Bottom, Self::Right, Self::Left];

    #[inline]
    const fn hash_discriminant(self) -> u32 {
        match self {
            Self::Top => 1,
            Self::Bottom => 2,
            Self::Left => 3,
            Self::Right => 4,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TooltipAnchorSpec {
    pub target_id: u64,
    pub anchor_rect: RectPx,
    pub tooltip_size: (i32, i32),
    pub preferred_order: [TooltipPlacement; 4],
    pub gap_px: i32,
    pub safe_margin_px: i32,
}

impl TooltipAnchorSpec {
    #[must_use]
    pub const fn new(
        target_id: u64,
        anchor_rect: RectPx,
        tooltip_size: (i32, i32),
        preferred_order: [TooltipPlacement; 4],
        gap_px: i32,
        safe_margin_px: i32,
    ) -> Self {
        Self {
            target_id,
            anchor_rect,
            tooltip_size,
            preferred_order,
            gap_px,
            safe_margin_px,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TooltipTimingConfig {
    pub show_delay_ms: u32,
    pub hide_grace_ms: u32,
    pub fast_switch_window_ms: u32,
}

impl Default for TooltipTimingConfig {
    fn default() -> Self {
        Self {
            show_delay_ms: DEFAULT_TOOLTIP_SHOW_DELAY_MS,
            hide_grace_ms: DEFAULT_TOOLTIP_HIDE_GRACE_MS,
            fast_switch_window_ms: DEFAULT_TOOLTIP_FAST_SWITCH_WINDOW_MS,
        }
    }
}

impl TooltipTimingConfig {
    #[must_use]
    pub const fn new(show_delay_ms: u32, hide_grace_ms: u32, fast_switch_window_ms: u32) -> Self {
        Self {
            show_delay_ms,
            hide_grace_ms,
            fast_switch_window_ms,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PlacedTooltip {
    pub target_id: u64,
    pub rect: RectPx,
    pub chosen_placement: TooltipPlacement,
    pub clamped_to_viewport: bool,
    pub overlap_area_px2: u64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum TooltipVisibilityState {
    #[default]
    Hidden,
    PendingShow {
        target_id: u64,
        remaining_ms: u32,
    },
    Visible(PlacedTooltip),
    PendingHide {
        tooltip: PlacedTooltip,
        remaining_ms: u32,
    },
}

#[derive(Debug, Clone)]
struct TooltipAnchorPlacerPieSnapshot {
    viewport_size: (i32, i32),
    avoid_rects: Vec<RectPx>,
    timing: TooltipTimingConfig,
    visibility: TooltipVisibilityState,
    pending_spec: Option<TooltipAnchorSpec>,
    fast_switch_remaining_ms: u32,
}

#[derive(Debug, Clone)]
pub struct TooltipAnchorPlacer {
    viewport_size: (i32, i32),
    avoid_rects: Vec<RectPx>,
    timing: TooltipTimingConfig,
    visibility: TooltipVisibilityState,
    pending_spec: Option<TooltipAnchorSpec>,
    fast_switch_remaining_ms: u32,
    pie_snapshot: Option<TooltipAnchorPlacerPieSnapshot>,
}

impl TooltipAnchorPlacer {
    #[must_use]
    pub fn new(viewport_size: (i32, i32), timing: TooltipTimingConfig) -> Self {
        Self {
            viewport_size: sanitize_viewport_size(viewport_size),
            avoid_rects: Vec::new(),
            timing,
            visibility: TooltipVisibilityState::Hidden,
            pending_spec: None,
            fast_switch_remaining_ms: 0,
            pie_snapshot: None,
        }
    }

    #[must_use]
    pub const fn viewport_size(&self) -> (i32, i32) {
        self.viewport_size
    }

    pub fn set_viewport_size(&mut self, viewport_size: (i32, i32)) {
        self.viewport_size = sanitize_viewport_size(viewport_size);
        self.recompute_active_placement();
    }

    #[must_use]
    pub const fn timing(&self) -> TooltipTimingConfig {
        self.timing
    }

    pub fn set_timing(&mut self, timing: TooltipTimingConfig) {
        self.timing = timing;
    }

    #[must_use]
    pub fn avoid_rects(&self) -> &[RectPx] {
        &self.avoid_rects
    }

    pub fn add_avoid_rect(&mut self, rect: RectPx) -> bool {
        if self.avoid_rects.len() >= MAX_AVOID_RECTS {
            return false;
        }
        self.avoid_rects.push(rect);
        true
    }

    pub fn set_avoid_rects(&mut self, rects: &[RectPx]) {
        self.avoid_rects.clear();
        self.avoid_rects
            .extend(rects.iter().take(MAX_AVOID_RECTS).copied());
    }

    pub fn clear_avoid_rects(&mut self) {
        self.avoid_rects.clear();
    }

    #[must_use]
    pub const fn state(&self) -> TooltipVisibilityState {
        self.visibility
    }

    #[must_use]
    pub const fn active_tooltip(&self) -> Option<PlacedTooltip> {
        match self.visibility {
            TooltipVisibilityState::Visible(tooltip)
            | TooltipVisibilityState::PendingHide { tooltip, .. } => Some(tooltip),
            TooltipVisibilityState::Hidden | TooltipVisibilityState::PendingShow { .. } => None,
        }
    }

    #[must_use]
    pub const fn fast_switch_remaining_ms(&self) -> u32 {
        self.fast_switch_remaining_ms
    }

    #[must_use]
    pub fn compute_placement(&self, spec: &TooltipAnchorSpec) -> PlacedTooltip {
        let vp_w = i64::from(self.viewport_size.0.max(0));
        let vp_h = i64::from(self.viewport_size.1.max(0));
        let tooltip_w = i64::from(spec.tooltip_size.0.max(0));
        let tooltip_h = i64::from(spec.tooltip_size.1.max(0));
        let gap = i64::from(spec.gap_px.max(0));
        let margin = i64::from(spec.safe_margin_px.max(0));

        let anchor_x = i64::from(spec.anchor_rect.x);
        let anchor_y = i64::from(spec.anchor_rect.y);
        let anchor_w = i64::from(spec.anchor_rect.width.max(0));
        let anchor_h = i64::from(spec.anchor_rect.height.max(0));
        let anchor_right = anchor_x + anchor_w;
        let anchor_bottom = anchor_y + anchor_h;

        let center_x = anchor_x + (anchor_w - tooltip_w) / 2;
        let center_y = anchor_y + (anchor_h - tooltip_h) / 2;

        let mut best_candidate: Option<(u64, bool, usize, PlacedTooltip)> = None;

        for (order_idx, &placement) in spec.preferred_order.iter().enumerate() {
            let (raw_x, raw_y) = match placement {
                TooltipPlacement::Top => (center_x, anchor_y - gap - tooltip_h),
                TooltipPlacement::Bottom => (center_x, anchor_bottom + gap),
                TooltipPlacement::Left => (anchor_x - gap - tooltip_w, center_y),
                TooltipPlacement::Right => (anchor_right + gap, center_y),
            };

            let (clamped_x, clamped_x_flag) = clamp_axis_i64(raw_x, tooltip_w, vp_w, margin);
            let (clamped_y, clamped_y_flag) = clamp_axis_i64(raw_y, tooltip_h, vp_h, margin);
            let clamped_to_viewport = clamped_x_flag || clamped_y_flag;

            let rect = RectPx {
                x: clamp_i64_to_i32(clamped_x),
                y: clamp_i64_to_i32(clamped_y),
                width: clamp_i64_to_i32(tooltip_w),
                height: clamp_i64_to_i32(tooltip_h),
            };

            let mut overlap_area_px2 = rect.intersection_area_px2(spec.anchor_rect);
            for avoid in &self.avoid_rects {
                overlap_area_px2 =
                    overlap_area_px2.saturating_add(rect.intersection_area_px2(*avoid));
            }

            let candidate = PlacedTooltip {
                target_id: spec.target_id,
                rect,
                chosen_placement: placement,
                clamped_to_viewport,
                overlap_area_px2,
            };

            let candidate_key = (overlap_area_px2, clamped_to_viewport, order_idx);
            let is_better = match best_candidate {
                None => true,
                Some((best_overlap, best_clamped, best_idx, _)) => {
                    candidate_key < (best_overlap, best_clamped, best_idx)
                }
            };
            if is_better {
                best_candidate =
                    Some((overlap_area_px2, clamped_to_viewport, order_idx, candidate));
            }
        }

        match best_candidate {
            Some((_, _, _, placed)) => placed,
            None => PlacedTooltip {
                target_id: spec.target_id,
                rect: RectPx::new(
                    0,
                    0,
                    clamp_i64_to_i32(tooltip_w),
                    clamp_i64_to_i32(tooltip_h),
                ),
                chosen_placement: TooltipPlacement::Top,
                clamped_to_viewport: true,
                overlap_area_px2: 0,
            },
        }
    }

    pub fn request_show(&mut self, spec: TooltipAnchorSpec) -> TooltipVisibilityState {
        match self.visibility {
            TooltipVisibilityState::Visible(current) => {
                self.pending_spec = Some(spec);
                if current.target_id == spec.target_id
                    || self.timing.fast_switch_window_ms > 0
                    || self.timing.show_delay_ms == 0
                {
                    let placed = self.compute_placement(&spec);
                    self.visibility = TooltipVisibilityState::Visible(placed);
                    self.fast_switch_remaining_ms = 0;
                } else {
                    self.visibility = TooltipVisibilityState::PendingShow {
                        target_id: spec.target_id,
                        remaining_ms: self.timing.show_delay_ms,
                    };
                }
            }
            TooltipVisibilityState::PendingHide { tooltip, .. } => {
                self.pending_spec = Some(spec);
                if tooltip.target_id == spec.target_id
                    || self.timing.fast_switch_window_ms > 0
                    || self.timing.show_delay_ms == 0
                {
                    let placed = self.compute_placement(&spec);
                    self.visibility = TooltipVisibilityState::Visible(placed);
                    self.fast_switch_remaining_ms = 0;
                } else {
                    self.visibility = TooltipVisibilityState::PendingShow {
                        target_id: spec.target_id,
                        remaining_ms: self.timing.show_delay_ms,
                    };
                }
            }
            TooltipVisibilityState::PendingShow {
                target_id,
                remaining_ms,
            } => {
                self.pending_spec = Some(spec);
                if target_id == spec.target_id {
                    if remaining_ms == 0 {
                        let placed = self.compute_placement(&spec);
                        self.visibility = TooltipVisibilityState::Visible(placed);
                        self.fast_switch_remaining_ms = 0;
                    }
                } else if self.timing.show_delay_ms == 0 || self.fast_switch_remaining_ms > 0 {
                    let placed = self.compute_placement(&spec);
                    self.visibility = TooltipVisibilityState::Visible(placed);
                    self.fast_switch_remaining_ms = 0;
                } else {
                    self.visibility = TooltipVisibilityState::PendingShow {
                        target_id: spec.target_id,
                        remaining_ms: self.timing.show_delay_ms,
                    };
                }
            }
            TooltipVisibilityState::Hidden => {
                self.pending_spec = Some(spec);
                if self.timing.show_delay_ms == 0 || self.fast_switch_remaining_ms > 0 {
                    let placed = self.compute_placement(&spec);
                    self.visibility = TooltipVisibilityState::Visible(placed);
                    self.fast_switch_remaining_ms = 0;
                } else {
                    self.visibility = TooltipVisibilityState::PendingShow {
                        target_id: spec.target_id,
                        remaining_ms: self.timing.show_delay_ms,
                    };
                }
            }
        }
        self.visibility
    }

    pub fn request_hide(&mut self) -> TooltipVisibilityState {
        match self.visibility {
            TooltipVisibilityState::Hidden => {}
            TooltipVisibilityState::PendingShow { .. } => {
                self.visibility = TooltipVisibilityState::Hidden;
                self.pending_spec = None;
            }
            TooltipVisibilityState::Visible(tooltip) => {
                if self.timing.hide_grace_ms == 0 {
                    self.visibility = TooltipVisibilityState::Hidden;
                    self.pending_spec = None;
                    self.fast_switch_remaining_ms = self.timing.fast_switch_window_ms;
                } else {
                    self.visibility = TooltipVisibilityState::PendingHide {
                        tooltip,
                        remaining_ms: self.timing.hide_grace_ms,
                    };
                }
            }
            TooltipVisibilityState::PendingHide { .. } => {}
        }
        self.visibility
    }

    pub fn dismiss_immediately(&mut self) {
        self.visibility = TooltipVisibilityState::Hidden;
        self.pending_spec = None;
        self.fast_switch_remaining_ms = 0;
    }

    pub fn tick(&mut self, dt_ms: u32) -> TooltipVisibilityState {
        match self.visibility {
            TooltipVisibilityState::Hidden => {
                self.fast_switch_remaining_ms = self.fast_switch_remaining_ms.saturating_sub(dt_ms);
            }
            TooltipVisibilityState::PendingShow {
                target_id,
                remaining_ms,
            } => {
                self.fast_switch_remaining_ms = self.fast_switch_remaining_ms.saturating_sub(dt_ms);
                let next_remaining = remaining_ms.saturating_sub(dt_ms);
                if next_remaining == 0 {
                    if let Some(spec) = self.pending_spec {
                        let placed = self.compute_placement(&spec);
                        self.visibility = TooltipVisibilityState::Visible(placed);
                        self.fast_switch_remaining_ms = 0;
                    } else {
                        self.visibility = TooltipVisibilityState::Hidden;
                    }
                } else {
                    self.visibility = TooltipVisibilityState::PendingShow {
                        target_id,
                        remaining_ms: next_remaining,
                    };
                }
            }
            TooltipVisibilityState::Visible(_) => {
                self.fast_switch_remaining_ms = 0;
            }
            TooltipVisibilityState::PendingHide {
                tooltip,
                remaining_ms,
            } => {
                let next_remaining = remaining_ms.saturating_sub(dt_ms);
                if next_remaining == 0 {
                    let leftover_dt = dt_ms.saturating_sub(remaining_ms);
                    self.visibility = TooltipVisibilityState::Hidden;
                    self.pending_spec = None;
                    self.fast_switch_remaining_ms = self
                        .timing
                        .fast_switch_window_ms
                        .saturating_sub(leftover_dt);
                } else {
                    self.visibility = TooltipVisibilityState::PendingHide {
                        tooltip,
                        remaining_ms: next_remaining,
                    };
                }
            }
        }
        self.visibility
    }

    pub fn reset_for_pie(&mut self) {
        self.avoid_rects.clear();
        self.visibility = TooltipVisibilityState::Hidden;
        self.pending_spec = None;
        self.fast_switch_remaining_ms = 0;
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(TOOLTIP_ANCHOR_PLACER_STATE_HASH_DOMAIN);

        hasher.write_i32(self.viewport_size.0);
        hasher.write_i32(self.viewport_size.1);

        hasher.write_u32(self.timing.show_delay_ms);
        hasher.write_u32(self.timing.hide_grace_ms);
        hasher.write_u32(self.timing.fast_switch_window_ms);

        hasher.write_u64(self.avoid_rects.len() as u64);
        for rect in &self.avoid_rects {
            write_rect_hash(&mut hasher, *rect);
        }

        match self.visibility {
            TooltipVisibilityState::Hidden => {
                hasher.write_u32(0);
            }
            TooltipVisibilityState::PendingShow {
                target_id,
                remaining_ms,
            } => {
                hasher.write_u32(1);
                hasher.write_u64(target_id);
                hasher.write_u32(remaining_ms);
            }
            TooltipVisibilityState::Visible(placed) => {
                hasher.write_u32(2);
                write_placed_tooltip_hash(&mut hasher, placed);
            }
            TooltipVisibilityState::PendingHide {
                tooltip,
                remaining_ms,
            } => {
                hasher.write_u32(3);
                write_placed_tooltip_hash(&mut hasher, tooltip);
                hasher.write_u32(remaining_ms);
            }
        }

        match self.pending_spec {
            None => hasher.write_bool(false),
            Some(spec) => {
                hasher.write_bool(true);
                hasher.write_u64(spec.target_id);
                write_rect_hash(&mut hasher, spec.anchor_rect);
                hasher.write_i32(spec.tooltip_size.0);
                hasher.write_i32(spec.tooltip_size.1);
                for placement in spec.preferred_order {
                    hasher.write_u32(placement.hash_discriminant());
                }
                hasher.write_i32(spec.gap_px);
                hasher.write_i32(spec.safe_margin_px);
            }
        }

        hasher.write_u32(self.fast_switch_remaining_ms);

        hasher.finalize()
    }

    #[must_use]
    pub fn state_hash_hex(&self) -> String {
        hash_to_hex(&self.state_hash())
    }

    fn recompute_active_placement(&mut self) {
        let Some(spec) = self.pending_spec else {
            return;
        };
        match self.visibility {
            TooltipVisibilityState::Visible(_) => {
                let placed = self.compute_placement(&spec);
                self.visibility = TooltipVisibilityState::Visible(placed);
            }
            TooltipVisibilityState::PendingHide { remaining_ms, .. } => {
                let placed = self.compute_placement(&spec);
                self.visibility = TooltipVisibilityState::PendingHide {
                    tooltip: placed,
                    remaining_ms,
                };
            }
            TooltipVisibilityState::Hidden | TooltipVisibilityState::PendingShow { .. } => {}
        }
    }
}

impl PieParticipant for TooltipAnchorPlacer {
    fn participant_name(&self) -> &'static str {
        TOOLTIP_ANCHOR_PLACER_PIE_PARTICIPANT_NAME
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(TooltipAnchorPlacerPieSnapshot {
            viewport_size: self.viewport_size,
            avoid_rects: self.avoid_rects.clone(),
            timing: self.timing,
            visibility: self.visibility,
            pending_spec: self.pending_spec,
            fast_switch_remaining_ms: self.fast_switch_remaining_ms,
        });
    }

    fn reset_pie_state(&mut self) {
        self.reset_for_pie();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.viewport_size = snapshot.viewport_size;
            self.avoid_rects = snapshot.avoid_rects;
            self.timing = snapshot.timing;
            self.visibility = snapshot.visibility;
            self.pending_spec = snapshot.pending_spec;
            self.fast_switch_remaining_ms = snapshot.fast_switch_remaining_ms;
        } else {
            self.reset_for_pie();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        TooltipAnchorPlacer::state_hash(self)
    }
}

#[inline]
const fn sanitize_viewport_size(viewport_size: (i32, i32)) -> (i32, i32) {
    let w = if viewport_size.0 > 0 {
        viewport_size.0
    } else {
        0
    };
    let h = if viewport_size.1 > 0 {
        viewport_size.1
    } else {
        0
    };
    (w, h)
}

#[inline]
const fn clamp_i64_to_i32(value: i64) -> i32 {
    if value < i32::MIN as i64 {
        i32::MIN
    } else if value > i32::MAX as i64 {
        i32::MAX
    } else {
        value as i32
    }
}

#[inline]
const fn clamp_axis_i64(
    raw_pos: i64,
    tooltip_extent: i64,
    viewport_extent: i64,
    safe_margin: i64,
) -> (i64, bool) {
    let safe_min = safe_margin;
    let safe_max = viewport_extent - safe_margin;
    if safe_min <= safe_max {
        let max_pos = safe_max - tooltip_extent;
        if safe_min <= max_pos {
            let clamped = if raw_pos < safe_min {
                safe_min
            } else if raw_pos > max_pos {
                max_pos
            } else {
                raw_pos
            };
            return (clamped, clamped != raw_pos);
        }
    }

    if tooltip_extent <= viewport_extent {
        let max_pos = viewport_extent - tooltip_extent;
        let clamped = if raw_pos < 0 {
            0
        } else if raw_pos > max_pos {
            max_pos
        } else {
            raw_pos
        };
        (clamped, true)
    } else {
        (0, true)
    }
}

#[inline]
fn write_rect_hash(hasher: &mut Blake3Hasher, rect: RectPx) {
    hasher.write_i32(rect.x);
    hasher.write_i32(rect.y);
    hasher.write_i32(rect.width);
    hasher.write_i32(rect.height);
}

#[inline]
fn write_placed_tooltip_hash(hasher: &mut Blake3Hasher, placed: PlacedTooltip) {
    hasher.write_u64(placed.target_id);
    write_rect_hash(hasher, placed.rect);
    hasher.write_u32(placed.chosen_placement.hash_discriminant());
    hasher.write_bool(placed.clamped_to_viewport);
    hasher.write_u64(placed.overlap_area_px2);
}
