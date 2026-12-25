//! 确定性编队目标槽位分配与可行走安全投影辅助。
//!
//! 面向百级单位编队行军场景，提供：
//! - 确定性几何偏移生成（楔形 [`FormationPattern::Wedge`]、方阵 [`FormationPattern::Grid`]、
//!   同心圆形 [`FormationPattern::Circle`]）；
//! - 靠墙/障碍边界安全留白与连通分量感知的可行走点投影（零 `HashMap`/`HashSet`）；
//! - 严格防重叠槽位分配与可复用零残留 [`FormationPlanner`]（实现 [`PieParticipant`]）；
//! - 畸形输入（`NaN`/`±Inf`/负间距/零人数/零朝向/越界锚点）全零 panic 清洗。

use std::collections::VecDeque;

use unbound_engine_core::PieParticipant;
use unbound_engine_core::math::Vec2;

use crate::flow_field::{FlowFieldGrid, GridCoord};
use crate::region_graph::HierarchicalRegionGraph;

/// 默认编队槽位间距（世界单位）。
pub const DEFAULT_FORMATION_SPACING: f32 = 1.5;

/// 默认障碍投影 BFS 最大搜索半径（单位：网格单元）。
pub const DEFAULT_MAX_PROJECTION_RADIUS_CELLS: u32 = 24;

/// 4 方向正交邻域偏移（固定顺序确保投影 BFS 确定性）。
const CARDINAL_OFFSETS: [(i32, i32); 4] = [(0, -1), (1, 0), (0, 1), (-1, 0)];

/// 编队几何阵型。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FormationPattern {
    /// 楔形（V 字突击阵型），领队位于顶点，两翼对称向后展开。
    Wedge,
    /// 方阵（行列对齐阵型）；当 `columns == 0` 时自动按 `ceil(sqrt(unit_count))` 计算列数。
    Grid {
        /// 每行列数（`0` 表示自动方阵）。
        columns: u32,
    },
    /// 同心圆形阵型（中心 1 人，第 `r` 环均匀排布 `6 * r` 个槽位）。
    Circle,
}

/// 编队槽位分配配置。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FormationConfig {
    /// 编队阵型。
    pub pattern: FormationPattern,
    /// 相邻槽位期望间距（世界单位；非有限或 `<= 0.0` 时自动清洗为安全正值）。
    pub spacing: f32,
    /// 单位碰撞半径（世界单位；非有限或 `< 0.0` 时自动清洗为 `0.0`）。
    pub unit_radius: f32,
    /// 槽位落入障碍或越界时的最大局部投影搜索半径（网格单元数）。
    pub max_projection_radius_cells: u32,
    /// 传入 [`HierarchicalRegionGraph`] 时，是否强制所有槽位位于与锚点相同的连通分量内。
    pub enforce_connectivity_to_anchor: bool,
}

impl Default for FormationConfig {
    fn default() -> Self {
        Self {
            pattern: FormationPattern::Grid { columns: 0 },
            spacing: DEFAULT_FORMATION_SPACING,
            unit_radius: 0.35,
            max_projection_radius_cells: DEFAULT_MAX_PROJECTION_RADIUS_CELLS,
            enforce_connectivity_to_anchor: true,
        }
    }
}

/// 单个编队目标槽位的分配结果。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FormationSlot {
    /// 槽位序号（`0..unit_count`）。
    pub slot_index: usize,
    /// 未经障碍投影前的理想世界坐标。
    pub ideal_world_pos: Vec2,
    /// 最终可行走、靠墙留白且与其他槽位无重叠的世界坐标。
    pub world_pos: Vec2,
    /// `world_pos` 所在的可行走网格坐标。
    pub grid_coord: GridCoord,
    /// 是否因障碍、越界、墙边留白或重叠而发生过位置投影/重定位。
    pub projected: bool,
}

/// 清洗朝向向量；非有限或近零向量回退为 `+Y`（北方）。
#[must_use]
fn sanitize_facing(facing: Vec2) -> Vec2 {
    if !facing.is_finite() {
        return Vec2::Y;
    }
    let len_sq = facing.length_squared();
    if !len_sq.is_finite() || len_sq <= 1e-12 {
        return Vec2::Y;
    }
    let inv_len = len_sq.sqrt().recip();
    let dir = facing * inv_len;
    if dir.is_finite() { dir } else { Vec2::Y }
}

/// 清洗单位半径；非有限或负值归零。
#[must_use]
fn sanitize_unit_radius(unit_radius: f32) -> f32 {
    if unit_radius.is_finite() && unit_radius > 0.0 {
        unit_radius
    } else {
        0.0
    }
}

/// 清洗槽位间距；非有限或非正值回退为默认间距，并保证不小于 `min_floor`。
#[must_use]
fn sanitize_spacing(spacing: f32, min_floor: f32) -> f32 {
    let base = if spacing.is_finite() && spacing > 0.0 {
        spacing
    } else {
        DEFAULT_FORMATION_SPACING
    };
    let floor = if min_floor.is_finite() && min_floor > 0.0 {
        min_floor
    } else {
        0.0
    };
    base.max(floor)
}

/// 清洗锚点世界坐标；非有限时回退为网格几何中心。
#[must_use]
fn sanitize_anchor(grid: &FlowFieldGrid, anchor: Vec2) -> Vec2 {
    if anchor.is_finite() {
        anchor
    } else {
        grid.origin()
            + Vec2::new(
                grid.width() as f32 * 0.5 * grid.cell_size(),
                grid.height() as f32 * 0.5 * grid.cell_size(),
            )
    }
}

/// 生成相对锚点 `(0, 0)` 的确定性编队几何偏移列表（零 panic 清洗畸形输入）。
#[must_use]
pub fn generate_formation_offsets(
    pattern: FormationPattern,
    unit_count: usize,
    spacing: f32,
    facing: Vec2,
) -> Vec<Vec2> {
    if unit_count == 0 {
        return Vec::new();
    }
    let safe_spacing = sanitize_spacing(spacing, 0.05);
    let forward = sanitize_facing(facing);
    // 2D 右手法则：朝向 `forward` 顺时针旋转 90° 为右向量 `(forward.y, -forward.x)`。
    let right = Vec2::new(forward.y, -forward.x);

    let mut offsets = Vec::with_capacity(unit_count);
    match pattern {
        FormationPattern::Wedge => {
            offsets.push(Vec2::ZERO);
            // 沿 ±45° 两翼向后展开，步长系数 0.75 使相邻槽位欧氏距离 >= 1.06 * spacing。
            let wing_step = safe_spacing * 0.75;
            for i in 1..unit_count {
                let rank = ((i - 1) / 2 + 1) as f32;
                let side = if (i - 1).is_multiple_of(2) { -1.0 } else { 1.0 };
                let local_right = side * rank * wing_step;
                let local_forward = -rank * wing_step;
                let offset = right * local_right + forward * local_forward;
                offsets.push(if offset.is_finite() {
                    offset
                } else {
                    Vec2::ZERO
                });
            }
        }
        FormationPattern::Grid { columns } => {
            let cols = if columns == 0 {
                let root = (unit_count as f32).sqrt().ceil();
                (root as usize).max(1)
            } else {
                (columns as usize).max(1)
            };
            for i in 0..unit_count {
                let row = i / cols;
                let col = i % cols;
                let row_len = (unit_count - row * cols).min(cols);
                let local_right = (col as f32 - (row_len as f32 - 1.0) * 0.5) * safe_spacing;
                let local_forward = -(row as f32) * safe_spacing;
                let offset = right * local_right + forward * local_forward;
                offsets.push(if offset.is_finite() {
                    offset
                } else {
                    Vec2::ZERO
                });
            }
        }
        FormationPattern::Circle => {
            offsets.push(Vec2::ZERO);
            let mut placed = 1_usize;
            let mut ring = 1_usize;
            while placed < unit_count {
                let ring_cap = ring.saturating_mul(6).max(6);
                let radius = ring as f32 * safe_spacing;
                let count_in_ring = (unit_count - placed).min(ring_cap);
                let angle_step = std::f32::consts::TAU / ring_cap as f32;
                for k in 0..count_in_ring {
                    let angle = k as f32 * angle_step;
                    let (sin_a, cos_a) = angle.sin_cos();
                    let offset = forward * (cos_a * radius) + right * (sin_a * radius);
                    offsets.push(if offset.is_finite() {
                        offset
                    } else {
                        Vec2::ZERO
                    });
                }
                placed += count_in_ring;
                ring += 1;
            }
        }
    }
    offsets
}

/// 将任意世界坐标钳制到网格合法边界内对应的最近网格单元。
#[must_use]
fn clamp_world_to_grid_coord(grid: &FlowFieldGrid, world_pos: Vec2) -> GridCoord {
    let rel = (world_pos - grid.origin()) / grid.cell_size();
    let max_x = grid.width().saturating_sub(1);
    let max_y = grid.height().saturating_sub(1);
    let gx = if !rel.x.is_finite() || rel.x <= 0.0 {
        0
    } else if rel.x >= grid.width() as f32 {
        max_x
    } else {
        (rel.x.floor() as u32).min(max_x)
    };
    let gy = if !rel.y.is_finite() || rel.y <= 0.0 {
        0
    } else if rel.y >= grid.height() as f32 {
        max_y
    } else {
        (rel.y.floor() as u32).min(max_y)
    };
    GridCoord::new(gx, gy)
}

/// 对可行走单元格内的候选世界点执行靠墙/越界安全留白钳制。
///
/// 若某方向邻格为障碍物或网格边界，则将点向单元格内侧缩进 `wall_margin`，避免单位贴墙穿模。
#[must_use]
fn clamp_point_with_wall_margin(
    grid: &FlowFieldGrid,
    coord: GridCoord,
    raw_pos: Vec2,
    wall_margin: f32,
) -> Vec2 {
    let cell_size = grid.cell_size();
    let margin = wall_margin.clamp(0.0, cell_size * 0.45);
    let min_x = grid.origin().x + coord.x as f32 * cell_size;
    let max_x = min_x + cell_size;
    let min_y = grid.origin().y + coord.y as f32 * cell_size;
    let max_y = min_y + cell_size;

    let left_blocked = coord.x == 0 || !grid.is_walkable(GridCoord::new(coord.x - 1, coord.y));
    let right_blocked =
        coord.x + 1 >= grid.width() || !grid.is_walkable(GridCoord::new(coord.x + 1, coord.y));
    let bottom_blocked = coord.y == 0 || !grid.is_walkable(GridCoord::new(coord.x, coord.y - 1));
    let top_blocked =
        coord.y + 1 >= grid.height() || !grid.is_walkable(GridCoord::new(coord.x, coord.y + 1));

    let safe_min_x = if left_blocked {
        min_x + margin
    } else {
        min_x + 1e-4
    };
    let safe_max_x = if right_blocked {
        max_x - margin
    } else {
        max_x - 1e-4
    };
    let safe_min_y = if bottom_blocked {
        min_y + margin
    } else {
        min_y + 1e-4
    };
    let safe_max_y = if top_blocked {
        max_y - margin
    } else {
        max_y - 1e-4
    };

    let cx = if safe_min_x <= safe_max_x {
        raw_pos.x.clamp(safe_min_x, safe_max_x)
    } else {
        (min_x + max_x) * 0.5
    };
    let cy = if safe_min_y <= safe_max_y {
        raw_pos.y.clamp(safe_min_y, safe_max_y)
    } else {
        (min_y + max_y) * 0.5
    };
    Vec2::new(cx, cy)
}

/// 进入 PIE 前保存的编队规划器快照。
#[derive(Debug, Clone)]
struct FormationPlannerSnapshot {
    last_slots: Vec<FormationSlot>,
    allocation_count: u64,
}

/// 确定性编队槽位分配器（复用内部 BFS 缓冲，支持 [`PieParticipant`] 零残留复位）。
#[derive(Debug, Clone, Default)]
pub struct FormationPlanner {
    bfs_queue: VecDeque<(GridCoord, u32)>,
    bfs_visited: Vec<u32>,
    visit_epoch: u32,
    occupied_cells: Vec<u32>,
    occupied_epoch: u32,
    last_slots: Vec<FormationSlot>,
    allocation_count: u64,
    pie_snapshot: Option<FormationPlannerSnapshot>,
}

impl FormationPlanner {
    /// 创建空的编队槽位分配器。
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// 返回最近一次分配得到的编队槽位切片。
    #[must_use]
    pub fn last_slots(&self) -> &[FormationSlot] {
        &self.last_slots
    }

    /// 返回累计执行编队分配的次数。
    #[must_use]
    pub const fn allocation_count(&self) -> u64 {
        self.allocation_count
    }

    /// 为 `unit_count` 个单位分配可行走、靠墙留白、无重叠且（可选）与锚点连通的编队目标槽位。
    ///
    /// 对 `NaN`/`±Inf`/负间距/零人数/越界锚点等畸形输入执行全零 panic 清洗。
    pub fn allocate_slots(
        &mut self,
        grid: &FlowFieldGrid,
        region_graph: Option<&HierarchicalRegionGraph>,
        anchor: Vec2,
        facing: Vec2,
        unit_count: usize,
        config: FormationConfig,
    ) -> &[FormationSlot] {
        self.last_slots.clear();
        self.allocation_count = self.allocation_count.saturating_add(1);
        if unit_count == 0 {
            return &self.last_slots;
        }

        let cell_count = grid.width() as usize * grid.height() as usize;
        if self.bfs_visited.len() != cell_count {
            self.bfs_visited.resize(cell_count, 0);
            self.visit_epoch = 0;
        }
        if self.occupied_cells.len() != cell_count {
            self.occupied_cells.resize(cell_count, 0);
            self.occupied_epoch = 0;
        }
        self.bump_occupied_epoch();

        let safe_radius = sanitize_unit_radius(config.unit_radius);
        let min_sep = if safe_radius > 0.0 {
            2.0 * safe_radius
        } else {
            (grid.cell_size() * 0.2).max(0.05)
        };
        let min_sep_sq = min_sep * min_sep;
        let safe_spacing = sanitize_spacing(config.spacing, min_sep);
        let safe_anchor = sanitize_anchor(grid, anchor);
        let safe_facing = sanitize_facing(facing);
        let wall_margin = safe_radius.min(grid.cell_size() * 0.45);
        let single_slot_per_cell = min_sep >= grid.cell_size() * 0.5;

        // 1. 解析锚点所在的可行走基准格及连通分量。
        let start_anchor_coord = clamp_world_to_grid_coord(grid, safe_anchor);
        let Some(resolved_anchor_coord) = self.find_nearest_walkable_cell(grid, start_anchor_coord)
        else {
            return &self.last_slots;
        };
        let required_component = if config.enforce_connectivity_to_anchor {
            region_graph.and_then(|rg| rg.component_id(resolved_anchor_coord))
        } else {
            None
        };

        // 2. 生成理想几何偏移并逐一安全投影与防重叠落位。
        let offsets =
            generate_formation_offsets(config.pattern, unit_count, safe_spacing, safe_facing);
        let search_radius = config.max_projection_radius_cells.max(1);
        let max_full_radius = grid.width().saturating_add(grid.height());

        for (slot_index, offset) in offsets.into_iter().enumerate() {
            let raw_ideal = safe_anchor + offset;
            let ideal_world_pos = if raw_ideal.is_finite() {
                raw_ideal
            } else {
                safe_anchor
            };

            // 快速路径：理想位置落在合法可行走格、连通分量匹配且无重叠。
            if let Some(coord) = grid.world_to_grid(ideal_world_pos)
                && grid.is_walkable(coord)
                && component_matches(region_graph, coord, required_component)
            {
                let candidate =
                    clamp_point_with_wall_margin(grid, coord, ideal_world_pos, wall_margin);
                if self.is_non_overlapping(candidate, min_sep_sq) {
                    if single_slot_per_cell && let Some(idx) = grid.cell_index(coord) {
                        self.occupied_cells[idx] = self.occupied_epoch;
                    }
                    let projected = (candidate - ideal_world_pos).length_squared() > 1e-6;
                    self.last_slots.push(FormationSlot {
                        slot_index,
                        ideal_world_pos,
                        world_pos: candidate,
                        grid_coord: coord,
                        projected,
                    });
                    continue;
                }
            }

            // 局部投影 BFS：优先从理想位置对应的钳制格向外搜索；若未找到再从锚点连通域兜底搜索。
            let seed = clamp_world_to_grid_coord(grid, ideal_world_pos);
            let found = self
                .find_free_slot_bfs(
                    grid,
                    region_graph,
                    seed,
                    required_component,
                    wall_margin,
                    min_sep_sq,
                    single_slot_per_cell,
                    search_radius,
                )
                .or_else(|| {
                    self.find_free_slot_bfs(
                        grid,
                        region_graph,
                        resolved_anchor_coord,
                        required_component,
                        wall_margin,
                        min_sep_sq,
                        single_slot_per_cell,
                        max_full_radius,
                    )
                });

            if let Some((coord, world_pos)) = found {
                if single_slot_per_cell && let Some(idx) = grid.cell_index(coord) {
                    self.occupied_cells[idx] = self.occupied_epoch;
                }
                self.last_slots.push(FormationSlot {
                    slot_index,
                    ideal_world_pos,
                    world_pos,
                    grid_coord: coord,
                    projected: true,
                });
            }
        }

        &self.last_slots
    }

    fn bump_visit_epoch(&mut self) {
        if self.visit_epoch == u32::MAX {
            self.bfs_visited.fill(0);
            self.visit_epoch = 1;
        } else {
            self.visit_epoch += 1;
        }
    }

    fn bump_occupied_epoch(&mut self) {
        if self.occupied_epoch == u32::MAX {
            self.occupied_cells.fill(0);
            self.occupied_epoch = 1;
        } else {
            self.occupied_epoch += 1;
        }
    }

    fn is_non_overlapping(&self, candidate: Vec2, min_sep_sq: f32) -> bool {
        self.last_slots
            .iter()
            .all(|slot| slot.world_pos.distance_squared(candidate) >= min_sep_sq)
    }

    fn find_nearest_walkable_cell(
        &mut self,
        grid: &FlowFieldGrid,
        start: GridCoord,
    ) -> Option<GridCoord> {
        if grid.is_walkable(start) {
            return Some(start);
        }
        let start_idx = grid.cell_index(start)?;
        self.bump_visit_epoch();
        self.bfs_queue.clear();
        self.bfs_visited[start_idx] = self.visit_epoch;
        self.bfs_queue.push_back((start, 0));

        let w = grid.width() as i32;
        let h = grid.height() as i32;
        while let Some((coord, dist)) = self.bfs_queue.pop_front() {
            if grid.is_walkable(coord) {
                return Some(coord);
            }
            for &(dx, dy) in &CARDINAL_OFFSETS {
                let nx = coord.x as i32 + dx;
                let ny = coord.y as i32 + dy;
                if nx < 0 || ny < 0 || nx >= w || ny >= h {
                    continue;
                }
                let next = GridCoord::new(nx as u32, ny as u32);
                if let Some(nidx) = grid.cell_index(next)
                    && self.bfs_visited[nidx] != self.visit_epoch
                {
                    self.bfs_visited[nidx] = self.visit_epoch;
                    self.bfs_queue.push_back((next, dist + 1));
                }
            }
        }
        None
    }

    #[allow(clippy::too_many_arguments)]
    fn find_free_slot_bfs(
        &mut self,
        grid: &FlowFieldGrid,
        region_graph: Option<&HierarchicalRegionGraph>,
        start: GridCoord,
        required_component: Option<u32>,
        wall_margin: f32,
        min_sep_sq: f32,
        single_slot_per_cell: bool,
        max_radius: u32,
    ) -> Option<(GridCoord, Vec2)> {
        let start_idx = grid.cell_index(start)?;
        self.bump_visit_epoch();
        self.bfs_queue.clear();
        self.bfs_visited[start_idx] = self.visit_epoch;
        self.bfs_queue.push_back((start, 0));

        let w = grid.width() as i32;
        let h = grid.height() as i32;
        let quarter = grid.cell_size() * 0.25;
        let sub_offsets = [
            Vec2::ZERO,
            Vec2::new(-quarter, -quarter),
            Vec2::new(quarter, -quarter),
            Vec2::new(quarter, quarter),
            Vec2::new(-quarter, quarter),
        ];

        while let Some((coord, dist)) = self.bfs_queue.pop_front() {
            if grid.is_walkable(coord) && component_matches(region_graph, coord, required_component)
            {
                let cell_occupied = single_slot_per_cell
                    && grid
                        .cell_index(coord)
                        .is_some_and(|idx| self.occupied_cells[idx] == self.occupied_epoch);
                if !cell_occupied && let Some(center) = grid.grid_to_world_center(coord) {
                    let candidates: &[Vec2] = if single_slot_per_cell {
                        &sub_offsets[..1]
                    } else {
                        &sub_offsets
                    };
                    for &sub in candidates {
                        let candidate =
                            clamp_point_with_wall_margin(grid, coord, center + sub, wall_margin);
                        if self.is_non_overlapping(candidate, min_sep_sq) {
                            return Some((coord, candidate));
                        }
                    }
                }
            }

            if dist >= max_radius {
                continue;
            }
            for &(dx, dy) in &CARDINAL_OFFSETS {
                let nx = coord.x as i32 + dx;
                let ny = coord.y as i32 + dy;
                if nx < 0 || ny < 0 || nx >= w || ny >= h {
                    continue;
                }
                let next = GridCoord::new(nx as u32, ny as u32);
                if let Some(nidx) = grid.cell_index(next)
                    && self.bfs_visited[nidx] != self.visit_epoch
                {
                    self.bfs_visited[nidx] = self.visit_epoch;
                    self.bfs_queue.push_back((next, dist + 1));
                }
            }
        }
        None
    }
}

#[inline]
fn component_matches(
    region_graph: Option<&HierarchicalRegionGraph>,
    coord: GridCoord,
    required_component: Option<u32>,
) -> bool {
    match (region_graph, required_component) {
        (Some(rg), Some(req)) => rg.component_id(coord) == Some(req),
        _ => true,
    }
}

impl PieParticipant for FormationPlanner {
    fn participant_name(&self) -> &'static str {
        "unbound_engine_nav::formation_planner"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(FormationPlannerSnapshot {
            last_slots: self.last_slots.clone(),
            allocation_count: self.allocation_count,
        });
    }

    fn reset_pie_state(&mut self) {
        self.bfs_queue.clear();
        self.bfs_visited.fill(0);
        self.visit_epoch = 0;
        self.occupied_cells.fill(0);
        self.occupied_epoch = 0;
        self.last_slots.clear();
        self.allocation_count = 0;
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(saved) = self.pie_snapshot.take() {
            self.last_slots = saved.last_slots;
            self.allocation_count = saved.allocation_count;
            self.bfs_queue.clear();
            self.bfs_visited.fill(0);
            self.visit_epoch = 0;
            self.occupied_cells.fill(0);
            self.occupied_epoch = 0;
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(&self.allocation_count.to_le_bytes());
        hasher.update(&(self.last_slots.len() as u64).to_le_bytes());
        for slot in &self.last_slots {
            hasher.update(&(slot.slot_index as u64).to_le_bytes());
            hasher.update(&canonical_f32_bits(slot.ideal_world_pos.x).to_le_bytes());
            hasher.update(&canonical_f32_bits(slot.ideal_world_pos.y).to_le_bytes());
            hasher.update(&canonical_f32_bits(slot.world_pos.x).to_le_bytes());
            hasher.update(&canonical_f32_bits(slot.world_pos.y).to_le_bytes());
            hasher.update(&slot.grid_coord.x.to_le_bytes());
            hasher.update(&slot.grid_coord.y.to_le_bytes());
            hasher.update(&[u8::from(slot.projected)]);
        }
        *hasher.finalize().as_bytes()
    }
}

#[inline]
fn canonical_f32_bits(v: f32) -> u32 {
    if v == 0.0 {
        0.0_f32.to_bits()
    } else {
        v.to_bits()
    }
}

/// 便捷函数：一次性分配可行走且无重叠的编队目标槽位。
#[must_use]
pub fn allocate_formation_slots(
    grid: &FlowFieldGrid,
    region_graph: Option<&HierarchicalRegionGraph>,
    anchor: Vec2,
    facing: Vec2,
    unit_count: usize,
    config: FormationConfig,
) -> Vec<FormationSlot> {
    let mut planner = FormationPlanner::new();
    planner
        .allocate_slots(grid, region_graph, anchor, facing, unit_count, config)
        .to_vec()
}

/// 将单位位置与编队槽位做确定性一对一最近邻分配（零 `HashMap`/`HashSet`，非有限坐标安全返回 `None`）。
///
/// 返回与 `unit_positions` 等长的向量，`Some(slot_idx)` 表示分配给该单位的槽位索引。
#[must_use]
pub fn assign_units_to_slots_deterministic(
    unit_positions: &[Vec2],
    slots: &[FormationSlot],
) -> Vec<Option<usize>> {
    let mut assignments = vec![None; unit_positions.len()];
    if unit_positions.is_empty() || slots.is_empty() {
        return assignments;
    }

    let mut slot_taken = vec![false; slots.len()];
    for (unit_idx, &pos) in unit_positions.iter().enumerate() {
        if !pos.is_finite() {
            continue;
        }
        let mut best: Option<(u32, usize)> = None;
        for (slot_idx, slot) in slots.iter().enumerate() {
            if slot_taken[slot_idx] || !slot.world_pos.is_finite() {
                continue;
            }
            let dist_sq = pos.distance_squared(slot.world_pos);
            if !dist_sq.is_finite() {
                continue;
            }
            let dist_key = canonical_f32_bits(dist_sq);
            let is_better = match best {
                None => true,
                Some((best_key, best_slot)) => {
                    dist_key < best_key || (dist_key == best_key && slot_idx < best_slot)
                }
            };
            if is_better {
                best = Some((dist_key, slot_idx));
            }
        }
        if let Some((_, chosen_slot)) = best {
            slot_taken[chosen_slot] = true;
            assignments[unit_idx] = Some(chosen_slot);
        }
    }
    assignments
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn malformed_inputs_never_panic_and_return_finite_slots() {
        let Ok(grid) = FlowFieldGrid::new(16, 16, Vec2::ZERO, 1.0) else {
            return;
        };

        // 零人数安全返回空列表。
        let empty = allocate_formation_slots(
            &grid,
            None,
            Vec2::new(8.0, 8.0),
            Vec2::Y,
            0,
            FormationConfig::default(),
        );
        assert!(empty.is_empty());

        // NaN / ±Inf / 负间距 / 负半径 / 零朝向 全零 panic 清洗。
        let malformed_cfg = FormationConfig {
            pattern: FormationPattern::Wedge,
            spacing: f32::NAN,
            unit_radius: f32::NEG_INFINITY,
            max_projection_radius_cells: 0,
            enforce_connectivity_to_anchor: true,
        };
        let slots = allocate_formation_slots(
            &grid,
            None,
            Vec2::new(f32::NAN, f32::INFINITY),
            Vec2::ZERO,
            12,
            malformed_cfg,
        );
        assert_eq!(slots.len(), 12);
        for slot in &slots {
            assert!(slot.world_pos.is_finite());
            assert!(grid.is_walkable(slot.grid_coord));
        }

        // 负间距同样清洗为正间距。
        let neg_offsets =
            generate_formation_offsets(FormationPattern::Circle, 8, -5.0, Vec2::new(f32::NAN, 0.0));
        assert_eq!(neg_offsets.len(), 8);
        assert!(neg_offsets.iter().all(|v| v.is_finite()));
    }
}
