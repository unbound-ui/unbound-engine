//! 确定性浮动面板 / Tooltip 锚点防裁切定位与多 HUD 浮标重叠避让布局。
//!
//! 本模块严格避免 `HashMap` / `HashSet`，所有排序、方向翻转、安全区 clamp、重叠避让
//! 与状态哈希均基于稳定 ID 与确定性浮点清洗，确保极端纵横比与 `NaN`/`±Inf` 输入下零 panic。

use core::cmp::Reverse;

use unbound_engine_core::{DeterministicHasher, Vec2};

use crate::projection::ScreenLayoutMetrics;

/// 浮点边界容差，用于判定是否发生裁切或 clamp。
const LAYOUT_EPSILON: f32 = 1e-4;

/// 默认多 HUD 浮标避让最小间距（逻辑像素）。
pub const DEFAULT_FLOATING_MIN_SPACING: f32 = 4.0;

/// 默认单个浮标的最大确定性避让步进环数。
pub const DEFAULT_MAX_AVOIDANCE_STEPS: u32 = 16;

/// 浮动面板 / Tooltip 相对宿主锚点的首选放置方向。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum FloatingPlacement {
    /// 放置于锚点下方。
    #[default]
    Bottom,
    /// 放置于锚点上方。
    Top,
    /// 放置于锚点右侧。
    Right,
    /// 放置于锚点左侧。
    Left,
}

impl FloatingPlacement {
    /// 返回与当前方向相反的自动翻转方向（Bottom <-> Top，Right <-> Left）。
    #[must_use]
    pub const fn opposite(self) -> Self {
        match self {
            Self::Bottom => Self::Top,
            Self::Top => Self::Bottom,
            Self::Right => Self::Left,
            Self::Left => Self::Right,
        }
    }

    /// 返回当前首选方向对应的确定性回退顺序（先主轴翻转，再正交轴双向）。
    #[must_use]
    pub const fn fallback_order(self) -> [Self; 4] {
        match self {
            Self::Bottom => [Self::Bottom, Self::Top, Self::Right, Self::Left],
            Self::Top => [Self::Top, Self::Bottom, Self::Right, Self::Left],
            Self::Right => [Self::Right, Self::Left, Self::Bottom, Self::Top],
            Self::Left => [Self::Left, Self::Right, Self::Bottom, Self::Top],
        }
    }

    /// 返回稳定枚举编码，用于确定性哈希。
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

/// 逻辑画布坐标系下的 2D 轴对齐矩形（左上角为原点，+X 向右，+Y 向下）。
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct FloatingRect {
    /// 左上角 X 坐标。
    pub x: f32,
    /// 左上角 Y 坐标。
    pub y: f32,
    /// 矩形宽度（非负有限值）。
    pub width: f32,
    /// 矩形高度（非负有限值）。
    pub height: f32,
}

impl FloatingRect {
    /// 构造经非有限与负尺寸清洗的 [`FloatingRect`]。
    #[must_use]
    pub fn new(x: f32, y: f32, width: f32, height: f32) -> Self {
        Self {
            x: sanitize_coord(x),
            y: sanitize_coord(y),
            width: sanitize_non_neg(width),
            height: sanitize_non_neg(height),
        }
    }

    /// 由中心点与尺寸构造经清洗的 [`FloatingRect`]。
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

    /// 返回矩形左上角坐标。
    #[must_use]
    pub const fn min(self) -> Vec2 {
        Vec2::new(self.x, self.y)
    }

    /// 返回矩形右下角坐标（若加法溢出则回退为左上角坐标以保证有限性）。
    #[must_use]
    pub fn max(self) -> Vec2 {
        let max_x = self.x + self.width;
        let max_y = self.y + self.height;
        Vec2::new(
            if max_x.is_finite() { max_x } else { self.x },
            if max_y.is_finite() { max_y } else { self.y },
        )
    }

    /// 返回矩形中心点坐标。
    #[must_use]
    pub fn center(self) -> Vec2 {
        let max = self.max();
        Vec2::new((self.x + max.x) * 0.5, (self.y + max.y) * 0.5)
    }

    /// 返回矩形宽高向量。
    #[must_use]
    pub const fn size(self) -> Vec2 {
        Vec2::new(self.width, self.height)
    }

    /// 矩形所有分量是否严格有限。
    #[must_use]
    pub const fn is_finite(self) -> bool {
        self.x.is_finite()
            && self.y.is_finite()
            && self.width.is_finite()
            && self.height.is_finite()
    }

    /// 返回矩形面积（非负有限值）。
    #[must_use]
    pub fn area(self) -> f32 {
        let a = self.width * self.height;
        if a.is_finite() && a > 0.0 { a } else { 0.0 }
    }

    /// 判断两个矩形是否存在严格正面积重叠。
    #[must_use]
    pub fn intersects(self, other: Self) -> bool {
        self.intersects_with_gap(other, 0.0)
    }

    /// 判断两个矩形在额外膨胀 `gap` 间距后是否发生重叠。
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

    /// 计算两个矩形在膨胀 `gap` 后的重叠面积，用于高密度场景下的最小冲突择优。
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

    /// 判断当前矩形是否完全落于 `bounds` 之内（允许 `epsilon` 浮点误差）。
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

/// 单个浮动面板 / Tooltip 的锚点防裁切定位请求。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TooltipAnchorRequest {
    /// 宿主锚点矩形（可退化为 0x0 宽高，表示点锚点）。
    pub anchor_rect: FloatingRect,
    /// 待放置浮动面板 / Tooltip 的尺寸 `(width, height)`。
    pub panel_size: Vec2,
    /// 首选放置方向。
    pub preferred: FloatingPlacement,
    /// 浮动面板与宿主锚点之间的主轴间距（逻辑像素）。
    pub gap: f32,
    /// 在安全区基础上额外内缩的边界留白（逻辑像素）。
    pub safe_margin: Vec2,
    /// 交叉轴对齐因子：`0.0` 起始对齐，`0.5` 居中，`1.0` 末尾对齐。
    pub cross_axis_align: f32,
}

impl TooltipAnchorRequest {
    /// 以单个逻辑点作为锚点构造 Tooltip 定位请求。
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

    /// 以宿主控件矩形作为锚点构造 Tooltip 定位请求。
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

    /// 设置面板与宿主锚点之间的间距。
    #[must_use]
    pub const fn with_gap(mut self, gap: f32) -> Self {
        self.gap = gap;
        self
    }

    /// 设置安全区内部额外留白。
    #[must_use]
    pub const fn with_safe_margin(mut self, margin: Vec2) -> Self {
        self.safe_margin = margin;
        self
    }

    /// 设置交叉轴对齐因子（`[0.0, 1.0]`）。
    #[must_use]
    pub const fn with_cross_axis_align(mut self, align: f32) -> Self {
        self.cross_axis_align = align;
        self
    }
}

/// 浮动面板 / Tooltip 防裁切定位求解结果。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TooltipAnchorLayout {
    /// 最终放置矩形（严格有限且已按安全区边界 clamp）。
    pub rect: FloatingRect,
    /// 实际生效的放置方向。
    pub placement: FloatingPlacement,
    /// 是否偏离首选方向发生自动翻转。
    pub flipped: bool,
    /// 是否触发安全区边界 clamp。
    pub clamped: bool,
}

/// 批量多 HUD 浮标布局的单个输入项。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FloatingAnchorItem {
    /// 稳定实体/浮标 ID（同优先级下用于确定性避让排序与最终输出排序）。
    pub id: u64,
    /// 浮标绑定的逻辑画布锚点坐标。
    pub anchor_position: Vec2,
    /// 浮标包围盒尺寸 `(width, height)`。
    pub size: Vec2,
    /// 首选放置方向。
    pub preferred: FloatingPlacement,
    /// 相对锚点的主轴偏移间距。
    pub gap: f32,
    /// 避让优先级（数值越大越优先占据理想位置；同优先级按 `id` 升序稳定决胜）。
    pub priority: i32,
}

impl FloatingAnchorItem {
    /// 构造默认优先级为 `0` 的多 HUD 浮标布局输入项。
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

    /// 设置相对锚点的主轴偏移间距。
    #[must_use]
    pub const fn with_gap(mut self, gap: f32) -> Self {
        self.gap = gap;
        self
    }

    /// 设置重叠避让优先级。
    #[must_use]
    pub const fn with_priority(mut self, priority: i32) -> Self {
        self.priority = priority;
        self
    }
}

/// 批量多 HUD 浮标布局配置参数。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FloatingAnchorLayoutConfig {
    /// 安全区额外内缩留白（逻辑像素）。
    pub safe_margin: Vec2,
    /// 多浮标之间的最小防重叠间距（逻辑像素）。
    pub min_spacing: f32,
    /// 单个浮标的最大避让步进环数（保证有界确定性耗时）。
    pub max_avoidance_steps: u32,
    /// 是否启用多浮标重叠避让。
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

/// 批量多 HUD 浮标防裁切与重叠避让后的确定性结果。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ResolvedFloatingAnchor {
    /// 对应输入项的稳定标识 ID。
    pub id: u64,
    /// 避让优先级。
    pub priority: i32,
    /// 最终防裁切且避让后的布局矩形。
    pub rect: FloatingRect,
    /// 实际生效的放置方向。
    pub placement: FloatingPlacement,
    /// 是否触发了自动翻转。
    pub flipped: bool,
    /// 是否触发了安全区边界 clamp。
    pub clamped: bool,
    /// 是否因与其他浮标冲突而发生了避让位移或重定位。
    pub displaced: bool,
}

/// 求解单个浮动面板 / Tooltip 的防裁切锚点布局。
///
/// 求解顺序：
/// 1. 清洗安全区、额外留白、锚点矩形、面板尺寸与非有限输入，保证零 panic。
/// 2. 按 `request.preferred.fallback_order()` 依次评估 4 个方向：
///    - 优先选择双轴均不越界的首个方向；
///    - 其次选择主轴不越界的首个方向（交叉轴由安全区 clamp 贴合）；
///    - 若面板超大导致 4 个方向均越界，则选择主轴溢出量最小（同溢出量再比总溢出量）的方向。
/// 3. 对最终位置执行安全区边界 clamp，确保结果严格有限。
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

/// 批量求解多个 HUD 浮标的防裁切定位与重叠避让，输出严格按稳定 `id` 升序排列。
///
/// 无论输入切片顺序如何打乱，本函数均先按 `(priority 降序, id 升序)` 确定性分配位置，
/// 最后再按 `id` 升序输出至复用缓冲区 `out`，保证无序输入下双跑逐比特一致。
pub fn resolve_floating_anchors_batch(
    items: &[FloatingAnchorItem],
    metrics: &ScreenLayoutMetrics,
    config: FloatingAnchorLayoutConfig,
    out: &mut Vec<ResolvedFloatingAnchor>,
) {
    out.clear();
    if items.is_empty() {
        return;
    }

    let mut ordered = items.to_vec();
    ordered.sort_by_key(|item| (Reverse(item.priority), item.id));

    let bounds = sanitized_padded_safe_rect(metrics.safe_area_rect, config.safe_margin);
    let min_spacing = sanitize_non_neg(config.min_spacing);
    out.reserve(ordered.len());

    for item in ordered {
        let request = TooltipAnchorRequest::at_point(item.anchor_position, item.size, item.preferred)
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

            // 先尝试其余三个方向，若翻转到安全区内即可零重叠则优先采用。
            let anchor = FloatingRect::new(
                request.anchor_rect.x,
                request.anchor_rect.y,
                0.0,
                0.0,
            );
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

            // 若四方向均发生重叠，则在安全区内执行确定性离散环状步进避让。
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

    out.sort_by_key(|entry| entry.id);
}

/// 对批量浮动锚点求解结果计算确定性 64 位状态哈希，用于双跑逐比特回归验证。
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

/// 候选方向评分：`(tier, primary_overflow, total_overflow)`。
/// `tier = 0` 双轴完全适配，`tier = 1` 主轴适配，`tier = 2` 主轴溢出。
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
    // tier 0 或 tier 1 时保持 fallback_order 先来先赢，避免破坏首选/对向优先语义。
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

fn clamp_panel_origin(
    raw: Vec2,
    panel_w: f32,
    panel_h: f32,
    bounds: FloatingRect,
) -> (Vec2, bool) {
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
