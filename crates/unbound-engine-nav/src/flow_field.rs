//! 全整数二维 Flow Field 导航场实现。
//!
//! 面向千级大群同屏追击场景，代价场、积分场与流向场全程采用整数运算与确定性平票规则，
//! 零浮点非确定性漂移，并支持与 `unbound_engine_core::spatial` 分离力协同。

use std::cmp::Reverse;
use std::collections::{BinaryHeap, VecDeque};
use std::fmt;

use unbound_engine_core::math::Vec2;
use unbound_engine_core::spatial::{CircleBody, SpatialHashGrid, solve_circle_separations};

/// 正交四邻域基础移动代价。
pub const CARDINAL_COST: u32 = 10;

/// 对角四邻域基础移动代价（整数近似 `10 * sqrt(2)`）。
pub const DIAGONAL_COST: u32 = 14;

/// 不可达网格单元的积分场哨兵值。
pub const UNREACHABLE_COST: u32 = u32::MAX;

/// 障碍物（不可通行）网格单元的代价标记。
pub const IMPASSABLE_CELL: u8 = u8::MAX;

/// 默认可行走网格单元的地形代价倍率。
pub const DEFAULT_WALKABLE_COST: u8 = 1;

/// 允许的最大网格单元总数，防止异常配置导致内存溢出。
const MAX_GRID_CELLS: usize = 1_048_576;

/// 固定顺序的 8 方向邻域偏移：前 4 个为正交方向，后 4 个为对角方向。
///
/// 平票时优先选择正交方向并按数组下标顺序确定性决胜。
const NEIGHBOR_OFFSETS: [(i8, i8, u32); 8] = [
    (0, -1, CARDINAL_COST),
    (1, 0, CARDINAL_COST),
    (0, 1, CARDINAL_COST),
    (-1, 0, CARDINAL_COST),
    (1, -1, DIAGONAL_COST),
    (1, 1, DIAGONAL_COST),
    (-1, 1, DIAGONAL_COST),
    (-1, -1, DIAGONAL_COST),
];

/// 二维网格坐标。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct GridCoord {
    /// 网格列索引（沿世界 X 轴）。
    pub x: u32,
    /// 网格行索引（沿世界 Y 轴）。
    pub y: u32,
}

impl GridCoord {
    /// 构造网格坐标。
    #[must_use]
    pub const fn new(x: u32, y: u32) -> Self {
        Self { x, y }
    }
}

/// 离散 8 方向整数流向矢量。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FlowDir {
    /// X 轴方向分量，取值为 `-1`、`0` 或 `1`。
    pub dx: i8,
    /// Y 轴方向分量，取值为 `-1`、`0` 或 `1`。
    pub dy: i8,
}

impl FlowDir {
    /// 零矢量，表示目标格或不可达区域。
    pub const ZERO: Self = Self { dx: 0, dy: 0 };

    /// 构造离散整数流向矢量。
    #[must_use]
    pub const fn new(dx: i8, dy: i8) -> Self {
        Self { dx, dy }
    }

    /// 判断流向是否为零矢量。
    #[must_use]
    pub const fn is_zero(self) -> bool {
        self.dx == 0 && self.dy == 0
    }

    /// 转换为定点数缩放整数矢量（基准缩放 `1000`，对角分量 `707`），用于纯整数移动积分。
    #[must_use]
    pub const fn to_fixed_milli(self) -> (i32, i32) {
        let scale = if self.dx != 0 && self.dy != 0 {
            707
        } else {
            1000
        };
        (self.dx as i32 * scale, self.dy as i32 * scale)
    }

    /// 转换为单位二维浮点方向矢量，供运动学或分离力合成使用。
    #[must_use]
    pub fn to_vec2(self) -> Vec2 {
        let (fx, fy) = self.to_fixed_milli();
        Vec2::new(fx as f32 * 0.001, fy as f32 * 0.001)
    }
}

/// Flow Field 构造与参数校验错误。
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum FlowFieldError {
    /// 网格宽或高为零。
    InvalidDimensions { width: u32, height: u32 },
    /// 单元格物理尺寸非有限正数。
    InvalidCellSize(f32),
    /// 网格总单元数超过安全上限。
    GridTooLarge { width: u32, height: u32 },
}

impl fmt::Display for FlowFieldError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::InvalidDimensions { width, height } => {
                write!(f, "invalid flow field dimensions: {width}x{height}")
            }
            Self::InvalidCellSize(size) => {
                write!(f, "invalid flow field cell size: {size}")
            }
            Self::GridTooLarge { width, height } => {
                write!(
                    f,
                    "flow field grid {width}x{height} exceeds maximum cell limit"
                )
            }
        }
    }
}

impl std::error::Error for FlowFieldError {}

/// 全整数二维 Flow Field 网格。
///
/// 维护代价场、积分场与离散流向场，并复用求解缓存以降低热路径堆分配。
#[derive(Debug, Clone)]
pub struct FlowFieldGrid {
    width: u32,
    height: u32,
    origin: Vec2,
    cell_size: f32,
    cost_field: Vec<u8>,
    integration_field: Vec<u32>,
    flow_field: Vec<FlowDir>,
    goals: Vec<GridCoord>,
    dirty: bool,
    last_rebuild_tick: Option<u64>,
    min_rebuild_interval_ticks: u64,
    open_heap: BinaryHeap<Reverse<(u32, usize)>>,
    bfs_queue: VecDeque<usize>,
    bfs_visited: Vec<u8>,
}

impl FlowFieldGrid {
    /// 创建指定尺寸的全整数 Flow Field 网格。
    pub fn new(
        width: u32,
        height: u32,
        origin: Vec2,
        cell_size: f32,
    ) -> Result<Self, FlowFieldError> {
        if width == 0 || height == 0 {
            return Err(FlowFieldError::InvalidDimensions { width, height });
        }
        if !cell_size.is_finite() || cell_size <= 0.0 {
            return Err(FlowFieldError::InvalidCellSize(cell_size));
        }
        let cell_count = (width as usize)
            .checked_mul(height as usize)
            .ok_or(FlowFieldError::GridTooLarge { width, height })?;
        if cell_count > MAX_GRID_CELLS {
            return Err(FlowFieldError::GridTooLarge { width, height });
        }

        Ok(Self {
            width,
            height,
            origin,
            cell_size,
            cost_field: vec![DEFAULT_WALKABLE_COST; cell_count],
            integration_field: vec![UNREACHABLE_COST; cell_count],
            flow_field: vec![FlowDir::ZERO; cell_count],
            goals: Vec::new(),
            dirty: true,
            last_rebuild_tick: None,
            min_rebuild_interval_ticks: 0,
            open_heap: BinaryHeap::new(),
            bfs_queue: VecDeque::new(),
            bfs_visited: vec![0; cell_count],
        })
    }

    /// 返回网格宽度（列数）。
    #[must_use]
    pub const fn width(&self) -> u32 {
        self.width
    }

    /// 返回网格高度（行数）。
    #[must_use]
    pub const fn height(&self) -> u32 {
        self.height
    }

    /// 返回网格世界空间原点（左下角）。
    #[must_use]
    pub const fn origin(&self) -> Vec2 {
        self.origin
    }

    /// 返回单元格边长。
    #[must_use]
    pub const fn cell_size(&self) -> f32 {
        self.cell_size
    }

    /// 返回是否需要重建积分场与流向场。
    #[must_use]
    pub const fn is_dirty(&self) -> bool {
        self.dirty
    }

    /// 设置最小重建间隔 Tick（用于大群场景刷新预算控制）。
    pub fn set_min_rebuild_interval_ticks(&mut self, ticks: u64) {
        self.min_rebuild_interval_ticks = ticks;
    }

    /// 判断网格坐标是否在有效边界内。
    #[must_use]
    pub const fn in_bounds(&self, coord: GridCoord) -> bool {
        coord.x < self.width && coord.y < self.height
    }

    /// 将网格坐标转换为一维数组下标。
    #[must_use]
    pub fn cell_index(&self, coord: GridCoord) -> Option<usize> {
        if self.in_bounds(coord) {
            Some(coord.y as usize * self.width as usize + coord.x as usize)
        } else {
            None
        }
    }

    /// 将一维数组下标还原为网格坐标。
    #[must_use]
    fn coord_from_index(&self, idx: usize) -> GridCoord {
        let width = self.width as usize;
        GridCoord {
            x: (idx % width) as u32,
            y: (idx / width) as u32,
        }
    }

    /// 将世界坐标映射到网格坐标；超出边界时返回 `None`。
    #[must_use]
    pub fn world_to_grid(&self, world_pos: Vec2) -> Option<GridCoord> {
        let rel = (world_pos - self.origin) / self.cell_size;
        if !rel.x.is_finite() || !rel.y.is_finite() || rel.x < 0.0 || rel.y < 0.0 {
            return None;
        }
        let gx = rel.x.floor() as u32;
        let gy = rel.y.floor() as u32;
        let coord = GridCoord::new(gx, gy);
        self.in_bounds(coord).then_some(coord)
    }

    /// 返回指定网格单元中心的世界坐标。
    #[must_use]
    pub fn grid_to_world_center(&self, coord: GridCoord) -> Option<Vec2> {
        if !self.in_bounds(coord) {
            return None;
        }
        Some(
            self.origin
                + Vec2::new(
                    (coord.x as f32 + 0.5) * self.cell_size,
                    (coord.y as f32 + 0.5) * self.cell_size,
                ),
        )
    }

    /// 设置单元格代价；`0` 会自动钳制为 `DEFAULT_WALKABLE_COST`，`IMPASSABLE_CELL` 表示障碍。
    pub fn set_cost(&mut self, coord: GridCoord, cost: u8) -> bool {
        let Some(idx) = self.cell_index(coord) else {
            return false;
        };
        let normalized = if cost == 0 {
            DEFAULT_WALKABLE_COST
        } else {
            cost
        };
        if self.cost_field[idx] != normalized {
            self.cost_field[idx] = normalized;
            self.dirty = true;
        }
        true
    }

    /// 将指定单元格标记为障碍或恢复为默认可行走格。
    pub fn set_blocked(&mut self, coord: GridCoord, blocked: bool) -> bool {
        let cost = if blocked {
            IMPASSABLE_CELL
        } else {
            DEFAULT_WALKABLE_COST
        };
        self.set_cost(coord, cost)
    }

    /// 批量将矩形区域标记为障碍或可行走。
    pub fn fill_rect_blocked(&mut self, min: GridCoord, max_inclusive: GridCoord, blocked: bool) {
        let x0 = min.x.min(max_inclusive.x);
        let x1 = min.x.max(max_inclusive.x).min(self.width.saturating_sub(1));
        let y0 = min.y.min(max_inclusive.y);
        let y1 = min
            .y
            .max(max_inclusive.y)
            .min(self.height.saturating_sub(1));
        for y in y0..=y1 {
            for x in x0..=x1 {
                let _ = self.set_blocked(GridCoord::new(x, y), blocked);
            }
        }
    }

    /// 读取指定单元格的代价。
    #[must_use]
    pub fn cost(&self, coord: GridCoord) -> Option<u8> {
        self.cell_index(coord).map(|idx| self.cost_field[idx])
    }

    /// 判断单元格是否可行走。
    #[must_use]
    pub fn is_walkable(&self, coord: GridCoord) -> bool {
        self.cost(coord).is_some_and(|cost| cost != IMPASSABLE_CELL)
    }

    /// 设置单目标或多目标集合（自动去重并排序，仅在目标变更时标脏）。
    pub fn set_goals(&mut self, goals: &[GridCoord]) {
        let mut normalized: Vec<GridCoord> = goals
            .iter()
            .copied()
            .filter(|coord| self.in_bounds(*coord))
            .collect();
        normalized.sort_unstable();
        normalized.dedup();
        if self.goals != normalized {
            self.goals = normalized;
            self.dirty = true;
        }
    }

    /// 返回当前已注册的目标格列表。
    #[must_use]
    pub fn goals(&self) -> &[GridCoord] {
        &self.goals
    }

    /// 按冷却预算条件重建积分场与流向场；实际执行重建时返回 `true`。
    pub fn rebuild_if_needed(&mut self, current_tick: u64) -> bool {
        if !self.dirty {
            return false;
        }
        if let Some(last_tick) = self.last_rebuild_tick
            && current_tick.saturating_sub(last_tick) < self.min_rebuild_interval_ticks
        {
            return false;
        }
        self.rebuild();
        self.last_rebuild_tick = Some(current_tick);
        true
    }

    /// 立即执行全整数多源 Dijkstra 积分场求解与 8 方向无切角流向场生成。
    ///
    /// 若某目标格落在障碍物内，会通过确定性 BFS 选取最近的可行走代理格作为汇聚点，
    /// 避免目标置墙内导致全图失效或崩溃。
    pub fn rebuild(&mut self) {
        self.integration_field.fill(UNREACHABLE_COST);
        self.flow_field.fill(FlowDir::ZERO);
        self.open_heap.clear();

        let goals_snapshot = self.goals.clone();
        for goal in goals_snapshot {
            let resolved_idx = match self.cell_index(goal) {
                Some(idx) if self.cost_field[idx] != IMPASSABLE_CELL => Some(idx),
                Some(idx) => self.find_nearest_walkable_bfs(idx),
                None => None,
            };
            if let Some(idx) = resolved_idx
                && self.integration_field[idx] != 0
            {
                self.integration_field[idx] = 0;
                self.open_heap.push(Reverse((0, idx)));
            }
        }

        // 全整数多源 Dijkstra，按 `(cost, cell_index)` 字典序出队确保 100% 确定性。
        while let Some(Reverse((current_cost, current_idx))) = self.open_heap.pop() {
            if current_cost > self.integration_field[current_idx] {
                continue;
            }
            let coord = self.coord_from_index(current_idx);
            for &(dx, dy, step_cost) in &NEIGHBOR_OFFSETS {
                let Some(next_coord) = self.step_neighbor(coord, dx, dy) else {
                    continue;
                };
                if !self.can_traverse_step(coord, dx, dy) {
                    continue;
                }
                let Some(next_idx) = self.cell_index(next_coord) else {
                    continue;
                };
                let cell_cost = u32::from(self.cost_field[next_idx]);
                let candidate = current_cost.saturating_add(step_cost.saturating_mul(cell_cost));
                if candidate < self.integration_field[next_idx] {
                    self.integration_field[next_idx] = candidate;
                    self.open_heap.push(Reverse((candidate, next_idx)));
                }
            }
        }

        // 生成离散整数流向场：仅对可行走且可达的非目标格选择积分代价最小邻居。
        let cell_count = self.cost_field.len();
        for idx in 0..cell_count {
            let current_cost = self.integration_field[idx];
            if current_cost == 0
                || current_cost == UNREACHABLE_COST
                || self.cost_field[idx] == IMPASSABLE_CELL
            {
                self.flow_field[idx] = FlowDir::ZERO;
                continue;
            }

            let coord = self.coord_from_index(idx);
            let mut best_cost = current_cost;
            let mut best_dir = FlowDir::ZERO;

            for &(dx, dy, _) in &NEIGHBOR_OFFSETS {
                let Some(next_coord) = self.step_neighbor(coord, dx, dy) else {
                    continue;
                };
                if !self.can_traverse_step(coord, dx, dy) {
                    continue;
                }
                let Some(next_idx) = self.cell_index(next_coord) else {
                    continue;
                };
                let neighbor_cost = self.integration_field[next_idx];
                if neighbor_cost < best_cost {
                    best_cost = neighbor_cost;
                    best_dir = FlowDir::new(dx, dy);
                }
            }

            self.flow_field[idx] = best_dir;
        }

        self.dirty = false;
    }

    /// 查询指定网格坐标的积分场代价；不可达返回 `UNREACHABLE_COST`。
    #[must_use]
    pub fn integration_cost(&self, coord: GridCoord) -> Option<u32> {
        self.cell_index(coord)
            .map(|idx| self.integration_field[idx])
    }

    /// 判断指定网格坐标是否可达任一目标。
    #[must_use]
    pub fn is_reachable(&self, coord: GridCoord) -> bool {
        self.integration_cost(coord)
            .is_some_and(|cost| cost != UNREACHABLE_COST)
    }

    /// 查询指定网格坐标的离散整数流向矢量。
    #[must_use]
    pub fn flow_dir(&self, coord: GridCoord) -> Option<FlowDir> {
        self.cell_index(coord).map(|idx| self.flow_field[idx])
    }

    /// 在世界坐标处采样流向矢量（越界或不可达返回零矢量）。
    #[must_use]
    pub fn sample_flow_vec2(&self, world_pos: Vec2) -> Vec2 {
        self.world_to_grid(world_pos)
            .and_then(|coord| self.flow_dir(coord))
            .map_or(Vec2::ZERO, FlowDir::to_vec2)
    }

    /// 计算当前 Flow Field 完整状态的确定性 BLAKE3 哈希。
    #[must_use]
    pub fn deterministic_hash(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(&self.width.to_le_bytes());
        hasher.update(&self.height.to_le_bytes());
        hasher.update(&self.cost_field);
        for &cost in &self.integration_field {
            hasher.update(&cost.to_le_bytes());
        }
        for dir in &self.flow_field {
            hasher.update(&[dir.dx as u8, dir.dy as u8]);
        }
        *hasher.finalize().as_bytes()
    }

    /// 计算偏移后的邻居坐标。
    fn step_neighbor(&self, coord: GridCoord, dx: i8, dy: i8) -> Option<GridCoord> {
        let nx = i64::from(coord.x) + i64::from(dx);
        let ny = i64::from(coord.y) + i64::from(dy);
        if nx < 0 || ny < 0 || nx >= i64::from(self.width) || ny >= i64::from(self.height) {
            return None;
        }
        Some(GridCoord::new(nx as u32, ny as u32))
    }

    /// 检查从 `coord` 沿 `(dx, dy)` 移动是否合法，并严格禁止对角拐角切角。
    fn can_traverse_step(&self, coord: GridCoord, dx: i8, dy: i8) -> bool {
        let Some(target) = self.step_neighbor(coord, dx, dy) else {
            return false;
        };
        if !self.is_walkable(target) {
            return false;
        }
        if dx != 0 && dy != 0 {
            let ortho_x = self
                .step_neighbor(coord, dx, 0)
                .is_some_and(|c| self.is_walkable(c));
            let ortho_y = self
                .step_neighbor(coord, 0, dy)
                .is_some_and(|c| self.is_walkable(c));
            return ortho_x && ortho_y;
        }
        true
    }

    /// 当目标格位于障碍内时，使用确定性 BFS 寻找最近的可行走代理格。
    fn find_nearest_walkable_bfs(&mut self, start_idx: usize) -> Option<usize> {
        self.bfs_queue.clear();
        self.bfs_visited.fill(0);
        self.bfs_visited[start_idx] = 1;
        self.bfs_queue.push_back(start_idx);

        while let Some(idx) = self.bfs_queue.pop_front() {
            if self.cost_field[idx] != IMPASSABLE_CELL {
                return Some(idx);
            }
            let coord = self.coord_from_index(idx);
            for &(dx, dy, _) in &NEIGHBOR_OFFSETS[..4] {
                if let Some(next_coord) = self.step_neighbor(coord, dx, dy)
                    && let Some(next_idx) = self.cell_index(next_coord)
                    && self.bfs_visited[next_idx] == 0
                {
                    self.bfs_visited[next_idx] = 1;
                    self.bfs_queue.push_back(next_idx);
                }
            }
        }
        None
    }
}

/// 将 Flow Field 采样方向与 `core::spatial` 确定性分离力合成最终大群速度。
///
/// 非有限输入（NaN/Inf）会被安全归零；当 `move_speed <= 0.0` 时允许保留分离力以推开重叠单位。
#[must_use]
pub fn combine_flow_and_separation(
    grid: &FlowFieldGrid,
    position: Vec2,
    move_speed: f32,
    separation_push: Vec2,
    separation_weight: f32,
) -> Vec2 {
    let safe_speed = if move_speed.is_finite() {
        move_speed.max(0.0)
    } else {
        0.0
    };
    let safe_weight = if separation_weight.is_finite() {
        separation_weight
    } else {
        0.0
    };
    let safe_sep = if separation_push.is_finite() {
        separation_push
    } else {
        Vec2::ZERO
    };
    let flow = grid.sample_flow_vec2(position);
    let combined = flow * safe_speed + safe_sep * safe_weight;
    if !combined.is_finite() {
        return Vec2::ZERO;
    }
    let len_sq = combined.length_squared();
    if safe_speed > 0.0 && len_sq > safe_speed * safe_speed {
        combined.normalize_or_zero() * safe_speed
    } else {
        combined
    }
}

/// 批量计算大群实体速度：先使用 `SpatialHashGrid` 求解确定性圆碰撞分离力，再叠加 Flow Field。
#[must_use]
pub fn compute_crowd_velocities(
    grid: &FlowFieldGrid,
    spatial_grid: &mut SpatialHashGrid,
    bodies: &[CircleBody],
    move_speed: f32,
    separation_weight: f32,
) -> Vec<Vec2> {
    if bodies.is_empty() {
        return Vec::new();
    }
    let max_radius = bodies
        .iter()
        .map(|body| {
            if body.radius.is_finite() {
                body.radius.max(0.0)
            } else {
                0.0
            }
        })
        .fold(0.0_f32, f32::max);
    let mut separated = bodies.to_vec();
    let mut scratch = Vec::new();
    solve_circle_separations(&mut separated, spatial_grid, &mut scratch, max_radius, 0.5);
    bodies
        .iter()
        .zip(separated.iter())
        .map(|(body, resolved)| {
            let sep = resolved.position - body.position;
            combine_flow_and_separation(grid, body.position, move_speed, sep, separation_weight)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flow_field_routes_around_wall_without_corner_cutting() {
        let mut grid = FlowFieldGrid::new(7, 5, Vec2::ZERO, 1.0).ok();
        assert!(grid.is_some());
        if let Some(ref mut grid) = grid {
            // 竖墙阻挡 x = 3 的 y = 0..=3，仅留 y = 4 作为通道。
            grid.fill_rect_blocked(GridCoord::new(3, 0), GridCoord::new(3, 3), true);
            grid.set_goals(&[GridCoord::new(5, 1)]);
            grid.rebuild();

            let mut cur = GridCoord::new(1, 1);
            let mut steps = 0_u32;
            while cur != GridCoord::new(5, 1) && steps < 32 {
                let dir = grid.flow_dir(cur).unwrap_or(FlowDir::ZERO);
                assert!(!dir.is_zero());
                // 验证每一步都不切入障碍角。
                assert!(grid.can_traverse_step(cur, dir.dx, dir.dy));
                cur = GridCoord::new(
                    (i64::from(cur.x) + i64::from(dir.dx)) as u32,
                    (i64::from(cur.y) + i64::from(dir.dy)) as u32,
                );
                assert!(grid.is_walkable(cur));
                steps += 1;
            }
            assert_eq!(cur, GridCoord::new(5, 1));
        }
    }

    #[test]
    fn flow_field_marks_enclosed_region_unreachable() {
        let Ok(mut grid) = FlowFieldGrid::new(6, 6, Vec2::ZERO, 1.0) else {
            return;
        };
        // 将 (1, 1) 四周完全封死。
        grid.fill_rect_blocked(GridCoord::new(0, 0), GridCoord::new(2, 2), true);
        grid.set_blocked(GridCoord::new(1, 1), false);
        grid.set_goals(&[GridCoord::new(5, 5)]);
        grid.rebuild();

        assert!(!grid.is_reachable(GridCoord::new(1, 1)));
        assert_eq!(
            grid.integration_cost(GridCoord::new(1, 1)),
            Some(UNREACHABLE_COST)
        );
        assert_eq!(grid.flow_dir(GridCoord::new(1, 1)), Some(FlowDir::ZERO));
        assert!(grid.is_reachable(GridCoord::new(4, 4)));
    }
}
