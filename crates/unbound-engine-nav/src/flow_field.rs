//! 全整数二维 Flow Field 导航场实现。
//!
//! 面向千级大群同屏追击场景，代价场、积分场与流向场全程采用整数运算与确定性平票规则，
//! 零浮点非确定性漂移，支持固定帧刷新预算、不可达目标 BFS 代理格回退、
//! `unbound_engine_core::spatial` 零分配分离缓冲协同，以及 `PieParticipant` 零泄漏清理。

use std::cmp::Reverse;
use std::collections::{BinaryHeap, VecDeque};
use std::fmt;

use unbound_engine_core::PieParticipant;
use unbound_engine_core::math::Vec2;
use unbound_engine_core::spatial::{
    CircleBody, SpatialHashGrid, solve_circle_separations_with_scratch,
};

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

/// 大群场景推荐的默认最小重建间隔 Tick（60 Hz 下约 `133ms`，落在 `6–10` Tick 预算区间内）。
pub const DEFAULT_REBUILD_INTERVAL_TICKS: u64 = 8;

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

/// 轴对齐的二维脏区包围盒（闭区间 `[min, max_inclusive]`），用于追踪动态障碍与代价增量更新范围。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DirtyRegion {
    /// 脏区最小网格坐标（含）。
    pub min: GridCoord,
    /// 脏区最大网格坐标（含）。
    pub max_inclusive: GridCoord,
}

impl DirtyRegion {
    /// 构造单格脏区。
    #[must_use]
    pub const fn single(coord: GridCoord) -> Self {
        Self {
            min: coord,
            max_inclusive: coord,
        }
    }

    /// 将单个网格坐标并入脏区包围盒。
    #[must_use]
    pub fn union_coord(self, coord: GridCoord) -> Self {
        Self {
            min: GridCoord::new(self.min.x.min(coord.x), self.min.y.min(coord.y)),
            max_inclusive: GridCoord::new(
                self.max_inclusive.x.max(coord.x),
                self.max_inclusive.y.max(coord.y),
            ),
        }
    }

    /// 判断网格坐标是否位于当前脏区内。
    #[must_use]
    pub const fn contains(self, coord: GridCoord) -> bool {
        coord.x >= self.min.x
            && coord.x <= self.max_inclusive.x
            && coord.y >= self.min.y
            && coord.y <= self.max_inclusive.y
    }

    /// 返回当前脏区覆盖的单元格总数。
    #[must_use]
    pub const fn cell_count(self) -> usize {
        let w = (self.max_inclusive.x - self.min.x) as usize + 1;
        let h = (self.max_inclusive.y - self.min.y) as usize + 1;
        w.saturating_mul(h)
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
    /// 网格世界原点包含非有限浮点分量。
    InvalidOrigin(Vec2),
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
            Self::InvalidOrigin(origin) => {
                write!(f, "invalid flow field origin: ({}, {})", origin.x, origin.y)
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

/// 进入 PIE 前保存的 Flow Field 只读编辑态快照。
#[derive(Debug, Clone)]
struct FlowFieldPieSnapshot {
    cost_field: Vec<u8>,
    extra_cost_field: Vec<u16>,
    integration_field: Vec<u32>,
    flow_field: Vec<FlowDir>,
    goals: Vec<GridCoord>,
    resolved_goals: Vec<GridCoord>,
    dirty: bool,
    goals_dirty: bool,
    dirty_region: Option<DirtyRegion>,
    last_rebuild_tick: Option<u64>,
    min_rebuild_interval_ticks: u64,
    rebuild_count: u64,
}

/// 全整数二维 Flow Field 网格。
///
/// 维护代价场、积分场与离散流向场，并预留求解与目标规范化工作缓冲，
/// 保证稳态刷新路径零堆分配。
#[derive(Debug, Clone)]
pub struct FlowFieldGrid {
    width: u32,
    height: u32,
    origin: Vec2,
    cell_size: f32,
    cost_field: Vec<u8>,
    extra_cost_field: Vec<u16>,
    integration_field: Vec<u32>,
    flow_field: Vec<FlowDir>,
    goals: Vec<GridCoord>,
    resolved_goals: Vec<GridCoord>,
    goals_scratch: Vec<GridCoord>,
    dirty: bool,
    goals_dirty: bool,
    dirty_region: Option<DirtyRegion>,
    last_rebuild_tick: Option<u64>,
    min_rebuild_interval_ticks: u64,
    rebuild_count: u64,
    open_heap: BinaryHeap<Reverse<(u32, usize)>>,
    bfs_queue: VecDeque<usize>,
    bfs_visited: Vec<u8>,
    dirty_queue: VecDeque<usize>,
    affected_marks: Vec<u8>,
    affected_cells: Vec<usize>,
    pie_snapshot: Option<FlowFieldPieSnapshot>,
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
        if !origin.is_finite() {
            return Err(FlowFieldError::InvalidOrigin(origin));
        }
        let cell_count = (width as usize)
            .checked_mul(height as usize)
            .ok_or(FlowFieldError::GridTooLarge { width, height })?;
        if cell_count > MAX_GRID_CELLS {
            return Err(FlowFieldError::GridTooLarge { width, height });
        }

        let scratch_cap = cell_count.min(16_384);
        Ok(Self {
            width,
            height,
            origin,
            cell_size,
            cost_field: vec![DEFAULT_WALKABLE_COST; cell_count],
            extra_cost_field: vec![0; cell_count],
            integration_field: vec![UNREACHABLE_COST; cell_count],
            flow_field: vec![FlowDir::ZERO; cell_count],
            goals: Vec::with_capacity(8),
            resolved_goals: Vec::with_capacity(8),
            goals_scratch: Vec::with_capacity(8),
            dirty: true,
            goals_dirty: true,
            dirty_region: None,
            last_rebuild_tick: None,
            min_rebuild_interval_ticks: 0,
            rebuild_count: 0,
            open_heap: BinaryHeap::with_capacity(scratch_cap),
            bfs_queue: VecDeque::with_capacity(scratch_cap),
            bfs_visited: vec![0; cell_count],
            dirty_queue: VecDeque::with_capacity(scratch_cap),
            affected_marks: vec![0; cell_count],
            affected_cells: Vec::with_capacity(scratch_cap),
            pie_snapshot: None,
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

    /// 返回当前累积的待重烘焙脏区包围盒（无局部变更或已完成重建时返回 `None`）。
    #[must_use]
    pub const fn dirty_region(&self) -> Option<DirtyRegion> {
        self.dirty_region
    }

    /// 将单个合法网格坐标并入脏区包围盒。
    fn mark_dirty_coord(&mut self, coord: GridCoord) {
        self.dirty = true;
        self.dirty_region = Some(match self.dirty_region {
            Some(region) => region.union_coord(coord),
            None => DirtyRegion::single(coord),
        });
    }

    /// 设置最小重建间隔 Tick（用于大群场景固定帧刷新预算控制）。
    pub fn set_min_rebuild_interval_ticks(&mut self, ticks: u64) {
        self.min_rebuild_interval_ticks = ticks;
    }

    /// 返回当前配置的最小重建间隔 Tick。
    #[must_use]
    pub const fn min_rebuild_interval_ticks(&self) -> u64 {
        self.min_rebuild_interval_ticks
    }

    /// 返回最近一次执行重建的逻辑 Tick。
    #[must_use]
    pub const fn last_rebuild_tick(&self) -> Option<u64> {
        self.last_rebuild_tick
    }

    /// 返回累计执行重建的次数（用于预算节流诊断与测试）。
    #[must_use]
    pub const fn rebuild_count(&self) -> u64 {
        self.rebuild_count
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
        if !world_pos.is_finite() {
            return None;
        }
        let rel = (world_pos - self.origin) / self.cell_size;
        if !rel.x.is_finite()
            || !rel.y.is_finite()
            || rel.x < 0.0
            || rel.y < 0.0
            || rel.x >= self.width as f32
            || rel.y >= self.height as f32
        {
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
            self.mark_dirty_coord(coord);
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
        let _ = self.apply_dynamic_obstacle_rect(min, max_inclusive, blocked);
    }

    /// 动态插入或移除矩形障碍区域并自动并入脏区追踪；仅在实际修改了至少一个网格单元时返回 `true`。
    ///
    /// 越界或反转坐标会被安全钳制，绝不 panic，稳态零堆分配。
    pub fn apply_dynamic_obstacle_rect(
        &mut self,
        min: GridCoord,
        max_inclusive: GridCoord,
        blocked: bool,
    ) -> bool {
        let x0 = min.x.min(max_inclusive.x);
        let x1 = min.x.max(max_inclusive.x).min(self.width.saturating_sub(1));
        let y0 = min.y.min(max_inclusive.y);
        let y1 = min
            .y
            .max(max_inclusive.y)
            .min(self.height.saturating_sub(1));
        if x0 > x1 || y0 > y1 {
            return false;
        }
        let target_cost = if blocked {
            IMPASSABLE_CELL
        } else {
            DEFAULT_WALKABLE_COST
        };
        let mut changed = false;
        let w = self.width as usize;
        for y in y0..=y1 {
            let row_offset = y as usize * w;
            for x in x0..=x1 {
                let idx = row_offset + x as usize;
                if self.cost_field[idx] != target_cost {
                    self.cost_field[idx] = target_cost;
                    self.mark_dirty_coord(GridCoord::new(x, y));
                    changed = true;
                }
            }
        }
        changed
    }

    /// 批量覆写矩形区域的附加整数通行代价并自动并入脏区追踪；仅在实际发生变化时返回 `true`。
    ///
    /// 越界或反转坐标会被安全钳制，绝不 panic，稳态零堆分配。
    pub fn set_rect_traversal_cost(
        &mut self,
        min: GridCoord,
        max_inclusive: GridCoord,
        extra_cost: u16,
    ) -> bool {
        let x0 = min.x.min(max_inclusive.x);
        let x1 = min.x.max(max_inclusive.x).min(self.width.saturating_sub(1));
        let y0 = min.y.min(max_inclusive.y);
        let y1 = min
            .y
            .max(max_inclusive.y)
            .min(self.height.saturating_sub(1));
        if x0 > x1 || y0 > y1 {
            return false;
        }
        let mut changed = false;
        let w = self.width as usize;
        for y in y0..=y1 {
            let row_offset = y as usize * w;
            for x in x0..=x1 {
                let idx = row_offset + x as usize;
                if self.extra_cost_field[idx] != extra_cost {
                    self.extra_cost_field[idx] = extra_cost;
                    self.mark_dirty_coord(GridCoord::new(x, y));
                    changed = true;
                }
            }
        }
        changed
    }

    /// Overrides the additive integer traversal penalty for `(x, y)` (such as hazard or mud zones).
    ///
    /// Returns `false` if the coordinate is out of bounds. Marks the field dirty only when the
    /// stored value changes and performs zero heap allocations.
    pub fn set_cell_traversal_cost(&mut self, x: u32, y: u32, extra_cost: u16) -> bool {
        let coord = GridCoord::new(x, y);
        let Some(idx) = self.cell_index(coord) else {
            return false;
        };
        if self.extra_cost_field[idx] != extra_cost {
            self.extra_cost_field[idx] = extra_cost;
            self.mark_dirty_coord(coord);
        }
        true
    }

    /// Returns the additive integer traversal penalty for `(x, y)`, or `None` if out of bounds.
    #[must_use]
    pub fn cell_traversal_cost(&self, x: u32, y: u32) -> Option<u16> {
        self.cell_index(GridCoord::new(x, y))
            .map(|idx| self.extra_cost_field[idx])
    }

    /// Clears all dynamic traversal cost overrides in place without heap allocation.
    pub fn clear_extra_costs(&mut self) {
        let w = self.width as usize;
        let mut any_changed = false;
        for idx in 0..self.extra_cost_field.len() {
            if self.extra_cost_field[idx] != 0 {
                self.extra_cost_field[idx] = 0;
                let coord = GridCoord::new((idx % w) as u32, (idx / w) as u32);
                self.mark_dirty_coord(coord);
                any_changed = true;
            }
        }
        if any_changed {
            self.dirty = true;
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

    /// 设置单目标或多目标集合（复用内部 scratch 缓冲去重排序，稳态零堆分配，仅在目标变更时标脏）。
    pub fn set_goals(&mut self, goals: &[GridCoord]) {
        self.goals_scratch.clear();
        for &coord in goals {
            if self.in_bounds(coord) {
                self.goals_scratch.push(coord);
            }
        }
        self.goals_scratch.sort_unstable();
        self.goals_scratch.dedup();
        if self.goals != self.goals_scratch {
            self.goals.clear();
            self.goals.extend_from_slice(&self.goals_scratch);
            self.dirty = true;
            self.goals_dirty = true;
            self.dirty_region = Some(DirtyRegion {
                min: GridCoord::new(0, 0),
                max_inclusive: GridCoord::new(
                    self.width.saturating_sub(1),
                    self.height.saturating_sub(1),
                ),
            });
        }
    }

    /// 返回当前已注册的目标格列表。
    #[must_use]
    pub fn goals(&self) -> &[GridCoord] {
        &self.goals
    }

    /// 返回最近一次重建实际解析后的有效目标格列表（含不可达目标的 BFS 代理格）。
    #[must_use]
    pub fn resolved_goals(&self) -> &[GridCoord] {
        &self.resolved_goals
    }

    /// 按固定冷却帧预算条件重建积分场与流向场；实际执行重建时返回 `true`。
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

    /// 立即执行全整数多源 Dijkstra 积分场求解与 8 方向无切角流向场生成（稳态零堆分配）。
    ///
    /// 若某目标格落在障碍物内，会通过确定性 BFS 选取最近的可行走代理格作为汇聚点，
    /// 避免目标置墙内导致全图失效或崩溃。
    pub fn rebuild(&mut self) {
        self.integration_field.fill(UNREACHABLE_COST);
        self.flow_field.fill(FlowDir::ZERO);
        self.open_heap.clear();
        self.resolved_goals.clear();

        for goal_pos in 0..self.goals.len() {
            let goal = self.goals[goal_pos];
            let resolved_idx = match self.cell_index(goal) {
                Some(idx) if self.cost_field[idx] != IMPASSABLE_CELL => Some(idx),
                Some(idx) => self.find_nearest_walkable_bfs(idx),
                None => None,
            };
            if let Some(idx) = resolved_idx {
                let resolved_coord = self.coord_from_index(idx);
                if !self.resolved_goals.contains(&resolved_coord) {
                    self.resolved_goals.push(resolved_coord);
                }
                if self.integration_field[idx] != 0 {
                    self.integration_field[idx] = 0;
                    self.open_heap.push(Reverse((0, idx)));
                }
            }
        }

        let w = self.width as usize;
        let h = self.height as usize;
        let w_isize = w as isize;
        let h_isize = h as isize;

        // 全整数多源 Dijkstra，按 `(cost, cell_index)` 字典序出队确保 100% 确定性。
        while let Some(Reverse((current_cost, current_idx))) = self.open_heap.pop() {
            if current_cost > self.integration_field[current_idx] {
                continue;
            }
            let cx = current_idx % w;
            let cy = current_idx / w;
            let cx_isize = cx as isize;
            let cy_isize = cy as isize;

            for &(dx, dy, step_cost) in &NEIGHBOR_OFFSETS {
                let nx_i = cx_isize + isize::from(dx);
                let ny_i = cy_isize + isize::from(dy);
                if nx_i < 0 || ny_i < 0 || nx_i >= w_isize || ny_i >= h_isize {
                    continue;
                }
                let nx = nx_i as usize;
                let ny = ny_i as usize;
                let next_idx = ny * w + nx;
                let raw_cost = self.cost_field[next_idx];
                if raw_cost == IMPASSABLE_CELL {
                    continue;
                }
                if dx != 0 && dy != 0 {
                    let ortho_x_idx = cy * w + nx;
                    let ortho_y_idx = ny * w + cx;
                    if self.cost_field[ortho_x_idx] == IMPASSABLE_CELL
                        || self.cost_field[ortho_y_idx] == IMPASSABLE_CELL
                    {
                        continue;
                    }
                }
                let effective_cost =
                    u32::from(raw_cost).saturating_add(u32::from(self.extra_cost_field[next_idx]));
                let candidate = current_cost
                    .saturating_add(step_cost.saturating_mul(effective_cost))
                    .min(UNREACHABLE_COST - 1);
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

            let cx = idx % w;
            let cy = idx / w;
            let cx_isize = cx as isize;
            let cy_isize = cy as isize;
            let mut best_cost = current_cost;
            let mut best_dir = FlowDir::ZERO;

            for &(dx, dy, _) in &NEIGHBOR_OFFSETS {
                let nx_i = cx_isize + isize::from(dx);
                let ny_i = cy_isize + isize::from(dy);
                if nx_i < 0 || ny_i < 0 || nx_i >= w_isize || ny_i >= h_isize {
                    continue;
                }
                let nx = nx_i as usize;
                let ny = ny_i as usize;
                let next_idx = ny * w + nx;
                if self.cost_field[next_idx] == IMPASSABLE_CELL {
                    continue;
                }
                if dx != 0 && dy != 0 {
                    let ortho_x_idx = cy * w + nx;
                    let ortho_y_idx = ny * w + cx;
                    if self.cost_field[ortho_x_idx] == IMPASSABLE_CELL
                        || self.cost_field[ortho_y_idx] == IMPASSABLE_CELL
                    {
                        continue;
                    }
                }
                let neighbor_cost = self.integration_field[next_idx];
                if neighbor_cost < best_cost {
                    best_cost = neighbor_cost;
                    best_dir = FlowDir::new(dx, dy);
                }
            }

            self.flow_field[idx] = best_dir;
        }

        self.dirty = false;
        self.goals_dirty = false;
        self.dirty_region = None;
        self.rebuild_count = self.rebuild_count.saturating_add(1);
    }

    /// 按固定冷却帧预算条件执行局部脏区增量重烘焙；实际执行重烘焙时返回 `true`。
    pub fn rebuild_dirty_region_if_needed(&mut self, current_tick: u64) -> bool {
        if !self.dirty {
            return false;
        }
        if let Some(last_tick) = self.last_rebuild_tick
            && current_tick.saturating_sub(last_tick) < self.min_rebuild_interval_ticks
        {
            return false;
        }
        let rebuilt = self.rebuild_dirty_region();
        if rebuilt {
            self.last_rebuild_tick = Some(current_tick);
        }
        rebuilt
    }

    /// 基于当前累积的 `DirtyRegion` 执行确定性局部增量重烘焙（稳态零堆分配）。
    ///
    /// 仅重新求解受动态障碍或附加代价变更影响的波前子图及其邻域流向，
    /// 保证最终积分场、流向场与全图 [`Self::rebuild`] 100% 逐比特一致；
    /// 当目标发生变更、首次求解或脏区覆盖面积过大时自动回退至全图 [`Self::rebuild`]。
    pub fn rebuild_dirty_region(&mut self) -> bool {
        if !self.dirty {
            return false;
        }

        let Some(region) = self.dirty_region else {
            self.rebuild();
            return true;
        };

        let cell_count = self.cost_field.len();
        let expanded = DirtyRegion {
            min: GridCoord::new(region.min.x.saturating_sub(1), region.min.y.saturating_sub(1)),
            max_inclusive: GridCoord::new(
                region
                    .max_inclusive
                    .x
                    .saturating_add(1)
                    .min(self.width.saturating_sub(1)),
                region
                    .max_inclusive
                    .y
                    .saturating_add(1)
                    .min(self.height.saturating_sub(1)),
            ),
        };

        let goal_in_region = self
            .goals
            .iter()
            .chain(self.resolved_goals.iter())
            .any(|&g| expanded.contains(g));

        if self.rebuild_count == 0
            || self.goals_dirty
            || self.resolved_goals != self.goals
            || goal_in_region
            || expanded.cell_count().saturating_mul(2) > cell_count
        {
            self.rebuild();
            return true;
        }

        let w = self.width as usize;
        let h = self.height as usize;
        let w_isize = w as isize;
        let h_isize = h as isize;

        self.open_heap.clear();
        self.dirty_queue.clear();
        self.affected_cells.clear();
        self.affected_marks.fill(0);

        // 1. 将外扩 1 格后的脏区全部标记为失效（2 = invalidated），并把其外围邻居排入检查队列。
        for y in expanded.min.y..=expanded.max_inclusive.y {
            let row_offset = y as usize * w;
            for x in expanded.min.x..=expanded.max_inclusive.x {
                let idx = row_offset + x as usize;
                self.affected_marks[idx] = 2;
                self.affected_cells.push(idx);
                self.integration_field[idx] = UNREACHABLE_COST;
            }
        }

        for &idx in &self.affected_cells {
            let cx = (idx % w) as isize;
            let cy = (idx / w) as isize;
            for &(dx, dy, _) in &NEIGHBOR_OFFSETS {
                let nx_i = cx + isize::from(dx);
                let ny_i = cy + isize::from(dy);
                if nx_i < 0 || ny_i < 0 || nx_i >= w_isize || ny_i >= h_isize {
                    continue;
                }
                let next_idx = ny_i as usize * w + nx_i as usize;
                if self.affected_marks[next_idx] == 0 {
                    self.affected_marks[next_idx] = 1;
                    self.dirty_queue.push_back(next_idx);
                }
            }
        }

        // 2. 确定性失效传播：若某可达格不存在任何未失效且严格更低代价的合法前驱，则级联失效。
        while let Some(u) = self.dirty_queue.pop_front() {
            if self.affected_marks[u] == 2 {
                continue;
            }
            let u_cost = self.integration_field[u];
            if u_cost == 0
                || u_cost == UNREACHABLE_COST
                || self.cost_field[u] == IMPASSABLE_CELL
            {
                continue;
            }

            let ux = u % w;
            let uy = u / w;
            let ux_i = ux as isize;
            let uy_i = uy as isize;
            let u_effective =
                u32::from(self.cost_field[u]).saturating_add(u32::from(self.extra_cost_field[u]));

            let mut has_valid_parent = false;
            if u_cost < UNREACHABLE_COST - 1 {
                for &(dx, dy, step_cost) in &NEIGHBOR_OFFSETS {
                    let vx_i = ux_i + isize::from(dx);
                    let vy_i = uy_i + isize::from(dy);
                    if vx_i < 0 || vy_i < 0 || vx_i >= w_isize || vy_i >= h_isize {
                        continue;
                    }
                    let vx = vx_i as usize;
                    let vy = vy_i as usize;
                    let v = vy * w + vx;
                    if self.affected_marks[v] == 2 || self.cost_field[v] == IMPASSABLE_CELL {
                        continue;
                    }
                    if dx != 0 && dy != 0 {
                        let ortho_x = uy * w + vx;
                        let ortho_y = vy * w + ux;
                        if self.cost_field[ortho_x] == IMPASSABLE_CELL
                            || self.cost_field[ortho_y] == IMPASSABLE_CELL
                        {
                            continue;
                        }
                    }
                    let v_cost = self.integration_field[v];
                    if v_cost < u_cost {
                        let expected = v_cost
                            .saturating_add(step_cost.saturating_mul(u_effective))
                            .min(UNREACHABLE_COST - 1);
                        if expected == u_cost {
                            has_valid_parent = true;
                            break;
                        }
                    }
                }
            }

            if !has_valid_parent {
                self.affected_marks[u] = 2;
                self.affected_cells.push(u);
                self.integration_field[u] = UNREACHABLE_COST;
                for &(dx, dy, _) in &NEIGHBOR_OFFSETS {
                    let wx_i = ux_i + isize::from(dx);
                    let wy_i = uy_i + isize::from(dy);
                    if wx_i < 0 || wy_i < 0 || wx_i >= w_isize || wy_i >= h_isize {
                        continue;
                    }
                    let next_w = wy_i as usize * w + wx_i as usize;
                    if self.affected_marks[next_w] == 0 {
                        self.affected_marks[next_w] = 1;
                        self.dirty_queue.push_back(next_w);
                    }
                }
            }
        }

        // 3. 将所有与失效子图相邻的未失效可达边界格作为种子压入优先队列（3 = boundary_seed）。
        for &u in &self.affected_cells {
            let ux_i = (u % w) as isize;
            let uy_i = (u / w) as isize;
            for &(dx, dy, _) in &NEIGHBOR_OFFSETS {
                let vx_i = ux_i + isize::from(dx);
                let vy_i = uy_i + isize::from(dy);
                if vx_i < 0 || vy_i < 0 || vx_i >= w_isize || vy_i >= h_isize {
                    continue;
                }
                let v = vy_i as usize * w + vx_i as usize;
                if self.affected_marks[v] != 2
                    && self.affected_marks[v] != 3
                    && self.cost_field[v] != IMPASSABLE_CELL
                    && self.integration_field[v] != UNREACHABLE_COST
                {
                    self.affected_marks[v] = 3;
                    self.open_heap.push(Reverse((self.integration_field[v], v)));
                }
            }
        }

        // 4. 局部增量 Dijkstra 波前松弛（与全图 rebuild 使用完全一致的松弛与平票规则）。
        while let Some(Reverse((current_cost, current_idx))) = self.open_heap.pop() {
            if current_cost > self.integration_field[current_idx] {
                continue;
            }
            let cx = current_idx % w;
            let cy = current_idx / w;
            let cx_isize = cx as isize;
            let cy_isize = cy as isize;

            for &(dx, dy, step_cost) in &NEIGHBOR_OFFSETS {
                let nx_i = cx_isize + isize::from(dx);
                let ny_i = cy_isize + isize::from(dy);
                if nx_i < 0 || ny_i < 0 || nx_i >= w_isize || ny_i >= h_isize {
                    continue;
                }
                let nx = nx_i as usize;
                let ny = ny_i as usize;
                let next_idx = ny * w + nx;
                let raw_cost = self.cost_field[next_idx];
                if raw_cost == IMPASSABLE_CELL {
                    continue;
                }
                if dx != 0 && dy != 0 {
                    let ortho_x_idx = cy * w + nx;
                    let ortho_y_idx = ny * w + cx;
                    if self.cost_field[ortho_x_idx] == IMPASSABLE_CELL
                        || self.cost_field[ortho_y_idx] == IMPASSABLE_CELL
                    {
                        continue;
                    }
                }
                let effective_cost =
                    u32::from(raw_cost).saturating_add(u32::from(self.extra_cost_field[next_idx]));
                let candidate = current_cost
                    .saturating_add(step_cost.saturating_mul(effective_cost))
                    .min(UNREACHABLE_COST - 1);
                if candidate < self.integration_field[next_idx] {
                    self.integration_field[next_idx] = candidate;
                    if self.affected_marks[next_idx] != 2 {
                        self.affected_marks[next_idx] = 2;
                        self.affected_cells.push(next_idx);
                    }
                    self.open_heap.push(Reverse((candidate, next_idx)));
                }
            }
        }

        // 5. 仅重算受影响单元及其 8 邻域的离散流向矢量。
        self.affected_marks.fill(0);
        for i in 0..self.affected_cells.len() {
            let idx = self.affected_cells[i];
            if self.affected_marks[idx] == 0 {
                self.affected_marks[idx] = 1;
                self.flow_field[idx] = self.compute_cell_flow_dir(idx);
            }
            let cx_i = (idx % w) as isize;
            let cy_i = (idx / w) as isize;
            for &(dx, dy, _) in &NEIGHBOR_OFFSETS {
                let nx_i = cx_i + isize::from(dx);
                let ny_i = cy_i + isize::from(dy);
                if nx_i < 0 || ny_i < 0 || nx_i >= w_isize || ny_i >= h_isize {
                    continue;
                }
                let nb = ny_i as usize * w + nx_i as usize;
                if self.affected_marks[nb] == 0 {
                    self.affected_marks[nb] = 1;
                    self.flow_field[nb] = self.compute_cell_flow_dir(nb);
                }
            }
        }
        self.affected_marks.fill(0);

        self.dirty = false;
        self.goals_dirty = false;
        self.dirty_region = None;
        self.rebuild_count = self.rebuild_count.saturating_add(1);
        true
    }

    /// 计算单个网格单元的离散整数流向矢量（严格禁止对角切角，按 `NEIGHBOR_OFFSETS` 确定性决胜）。
    #[must_use]
    fn compute_cell_flow_dir(&self, idx: usize) -> FlowDir {
        let current_cost = self.integration_field[idx];
        if current_cost == 0
            || current_cost == UNREACHABLE_COST
            || self.cost_field[idx] == IMPASSABLE_CELL
        {
            return FlowDir::ZERO;
        }

        let w = self.width as usize;
        let h = self.height as usize;
        let w_isize = w as isize;
        let h_isize = h as isize;
        let cx = idx % w;
        let cy = idx / w;
        let cx_isize = cx as isize;
        let cy_isize = cy as isize;
        let mut best_cost = current_cost;
        let mut best_dir = FlowDir::ZERO;

        for &(dx, dy, _) in &NEIGHBOR_OFFSETS {
            let nx_i = cx_isize + isize::from(dx);
            let ny_i = cy_isize + isize::from(dy);
            if nx_i < 0 || ny_i < 0 || nx_i >= w_isize || ny_i >= h_isize {
                continue;
            }
            let nx = nx_i as usize;
            let ny = ny_i as usize;
            let next_idx = ny * w + nx;
            if self.cost_field[next_idx] == IMPASSABLE_CELL {
                continue;
            }
            if dx != 0 && dy != 0 {
                let ortho_x_idx = cy * w + nx;
                let ortho_y_idx = ny * w + cx;
                if self.cost_field[ortho_x_idx] == IMPASSABLE_CELL
                    || self.cost_field[ortho_y_idx] == IMPASSABLE_CELL
                {
                    continue;
                }
            }
            let neighbor_cost = self.integration_field[next_idx];
            if neighbor_cost < best_cost {
                best_cost = neighbor_cost;
                best_dir = FlowDir::new(dx, dy);
            }
        }

        best_dir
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
        // Mix extra_cost_field only when any non-zero traversal penalty exists so
        // default all-zero grids stay byte-for-byte hash-compatible with golden replays.
        if self.extra_cost_field.iter().any(|&c| c != 0) {
            for &extra_cost in &self.extra_cost_field {
                hasher.update(&extra_cost.to_le_bytes());
            }
        }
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
    #[cfg(test)]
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

impl PieParticipant for FlowFieldGrid {
    fn participant_name(&self) -> &'static str {
        "unbound_engine_nav::flow_field"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(FlowFieldPieSnapshot {
            cost_field: self.cost_field.clone(),
            extra_cost_field: self.extra_cost_field.clone(),
            integration_field: self.integration_field.clone(),
            flow_field: self.flow_field.clone(),
            goals: self.goals.clone(),
            resolved_goals: self.resolved_goals.clone(),
            dirty: self.dirty,
            goals_dirty: self.goals_dirty,
            dirty_region: self.dirty_region,
            last_rebuild_tick: self.last_rebuild_tick,
            min_rebuild_interval_ticks: self.min_rebuild_interval_ticks,
            rebuild_count: self.rebuild_count,
        });
    }

    fn reset_pie_state(&mut self) {
        self.extra_cost_field.fill(0);
        self.integration_field.fill(UNREACHABLE_COST);
        self.flow_field.fill(FlowDir::ZERO);
        self.goals.clear();
        self.resolved_goals.clear();
        self.goals_scratch.clear();
        self.open_heap.clear();
        self.bfs_queue.clear();
        self.bfs_visited.fill(0);
        self.dirty_queue.clear();
        self.affected_marks.fill(0);
        self.affected_cells.clear();
        self.dirty = true;
        self.goals_dirty = true;
        self.dirty_region = None;
        self.last_rebuild_tick = None;
        self.rebuild_count = 0;
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(saved) = self.pie_snapshot.take() {
            self.cost_field = saved.cost_field;
            self.extra_cost_field = saved.extra_cost_field;
            self.integration_field = saved.integration_field;
            self.flow_field = saved.flow_field;
            self.goals = saved.goals;
            self.resolved_goals = saved.resolved_goals;
            self.dirty = saved.dirty;
            self.goals_dirty = saved.goals_dirty;
            self.dirty_region = saved.dirty_region;
            self.last_rebuild_tick = saved.last_rebuild_tick;
            self.min_rebuild_interval_ticks = saved.min_rebuild_interval_ticks;
            self.rebuild_count = saved.rebuild_count;
            self.goals_scratch.clear();
            self.open_heap.clear();
            self.bfs_queue.clear();
            self.bfs_visited.fill(0);
            self.dirty_queue.clear();
            self.affected_marks.fill(0);
            self.affected_cells.clear();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(&self.deterministic_hash());
        hasher.update(&(self.goals.len() as u64).to_le_bytes());
        for goal in &self.goals {
            hasher.update(&goal.x.to_le_bytes());
            hasher.update(&goal.y.to_le_bytes());
        }
        hasher.update(&(self.resolved_goals.len() as u64).to_le_bytes());
        for goal in &self.resolved_goals {
            hasher.update(&goal.x.to_le_bytes());
            hasher.update(&goal.y.to_le_bytes());
        }
        hasher.update(&[u8::from(self.dirty)]);
        match self.last_rebuild_tick {
            Some(tick) => {
                hasher.update(&[1]);
                hasher.update(&tick.to_le_bytes());
            }
            None => {
                hasher.update(&[0]);
            }
        }
        hasher.update(&self.min_rebuild_interval_ticks.to_le_bytes());
        hasher.update(&self.rebuild_count.to_le_bytes());
        *hasher.finalize().as_bytes()
    }
}

/// 大群 Flow Field 与 `core::spatial` 确定性分离力协同的可复用零分配工作缓冲。
#[derive(Debug, Clone, Default)]
pub struct CrowdFlowScratch {
    separated_bodies: Vec<CircleBody>,
    valid_indices: Vec<usize>,
    query_scratch: Vec<u64>,
    offsets_scratch: Vec<Vec2>,
}

impl CrowdFlowScratch {
    /// 创建空的工作缓冲。
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// 按预期大群实体数量预分配容量，确保稳态热路径零堆分配。
    #[must_use]
    pub fn with_capacity(entity_capacity: usize) -> Self {
        Self {
            separated_bodies: Vec::with_capacity(entity_capacity),
            valid_indices: Vec::with_capacity(entity_capacity),
            query_scratch: Vec::with_capacity(64),
            offsets_scratch: Vec::with_capacity(entity_capacity),
        }
    }

    /// 清空全部临时缓冲内容并保留容量。
    pub fn clear(&mut self) {
        self.separated_bodies.clear();
        self.valid_indices.clear();
        self.query_scratch.clear();
        self.offsets_scratch.clear();
    }
}

/// 将 Flow Field 采样方向与 `core::spatial` 确定性分离力合成最终大群速度。
///
/// 非有限输入（NaN/Inf）或负分离权重会被安全清洗；当 `move_speed <= 0.0` 时允许保留分离力以推开重叠单位。
#[must_use]
pub fn combine_flow_and_separation(
    grid: &FlowFieldGrid,
    position: Vec2,
    move_speed: f32,
    separation_push: Vec2,
    separation_weight: f32,
) -> Vec2 {
    if !position.is_finite() {
        return Vec2::ZERO;
    }
    let safe_speed = if move_speed.is_finite() {
        move_speed.max(0.0)
    } else {
        0.0
    };
    let safe_weight = if separation_weight.is_finite() {
        separation_weight.max(0.0)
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
        let clamped = combined.normalize_or_zero() * safe_speed;
        if clamped.is_finite() {
            clamped
        } else {
            Vec2::ZERO
        }
    } else {
        combined
    }
}

/// 零分配批量计算大群实体速度：直接复用 `core::spatial` scratch 分离缓冲与调用方输出缓冲。
///
/// 含非有限坐标的畸形单位会被隔离并输出 `Vec2::ZERO`，绝不向正常邻近单位传播 `NaN`/`Inf` 推力。
pub fn compute_crowd_velocities_into(
    grid: &FlowFieldGrid,
    spatial_grid: &mut SpatialHashGrid,
    bodies: &[CircleBody],
    move_speed: f32,
    separation_weight: f32,
    scratch: &mut CrowdFlowScratch,
    out_velocities: &mut Vec<Vec2>,
) {
    out_velocities.clear();
    if bodies.is_empty() {
        scratch.clear();
        return;
    }

    scratch.separated_bodies.clear();
    scratch.valid_indices.clear();
    let mut max_radius = 0.0_f32;
    for (idx, body) in bodies.iter().enumerate() {
        if !body.position.is_finite() {
            continue;
        }
        let safe_radius = if body.radius.is_finite() {
            body.radius.max(0.0)
        } else {
            0.0
        };
        if safe_radius > max_radius {
            max_radius = safe_radius;
        }
        scratch.valid_indices.push(idx);
        scratch.separated_bodies.push(CircleBody {
            position: body.position,
            radius: safe_radius,
        });
    }

    solve_circle_separations_with_scratch(
        &mut scratch.separated_bodies,
        spatial_grid,
        &mut scratch.query_scratch,
        &mut scratch.offsets_scratch,
        max_radius,
        0.5,
    );

    out_velocities.resize(bodies.len(), Vec2::ZERO);
    for (&orig_idx, resolved) in scratch
        .valid_indices
        .iter()
        .zip(scratch.separated_bodies.iter())
    {
        let body = bodies[orig_idx];
        let sep = resolved.position - body.position;
        out_velocities[orig_idx] = combine_flow_and_separation(
            grid,
            body.position,
            move_speed,
            sep,
            separation_weight,
        );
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
    let mut scratch = CrowdFlowScratch::with_capacity(bodies.len());
    let mut out = Vec::with_capacity(bodies.len());
    compute_crowd_velocities_into(
        grid,
        spatial_grid,
        bodies,
        move_speed,
        separation_weight,
        &mut scratch,
        &mut out,
    );
    out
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

    #[test]
    fn state_hash_preserves_backward_compat_when_extra_cost_field_is_all_zero() {
        let mut default_grid = FlowFieldGrid::new(6, 6, Vec2::ZERO, 1.0)
            .unwrap_or_else(|err| panic!("failed to create default grid: {err}"));
        default_grid.set_goals(&[GridCoord::new(5, 5)]);
        default_grid.rebuild();

        // Compute the legacy deterministic_hash (before extra_cost_field existed).
        let mut legacy_hasher = blake3::Hasher::new();
        legacy_hasher.update(&default_grid.width.to_le_bytes());
        legacy_hasher.update(&default_grid.height.to_le_bytes());
        legacy_hasher.update(&default_grid.cost_field);
        for &cost in &default_grid.integration_field {
            legacy_hasher.update(&cost.to_le_bytes());
        }
        for dir in &default_grid.flow_field {
            legacy_hasher.update(&[dir.dx as u8, dir.dy as u8]);
        }
        let legacy_det_hash = *legacy_hasher.finalize().as_bytes();
        assert_eq!(default_grid.deterministic_hash(), legacy_det_hash);

        // An un-rebuilt grid with all-zero extra costs matches an untouched default grid,
        // changes hash when a non-zero cost is written, and restores its hash once cleared.
        let untouched = FlowFieldGrid::new(6, 6, Vec2::ZERO, 1.0)
            .unwrap_or_else(|err| panic!("failed to create untouched grid: {err}"));
        let mut grid = FlowFieldGrid::new(6, 6, Vec2::ZERO, 1.0)
            .unwrap_or_else(|err| panic!("failed to create grid: {err}"));
        assert!(grid.set_cell_traversal_cost(2, 2, 0));
        assert_eq!(grid.deterministic_hash(), untouched.deterministic_hash());
        assert_eq!(grid.state_hash(), untouched.state_hash());

        let base_det_hash = grid.deterministic_hash();
        let base_state_hash = grid.state_hash();

        assert!(grid.set_cell_traversal_cost(2, 2, 25));
        let weighted_det_hash = grid.deterministic_hash();
        let weighted_state_hash = grid.state_hash();
        assert_ne!(weighted_det_hash, base_det_hash);
        assert_ne!(weighted_state_hash, base_state_hash);

        // Distinct non-zero weight layouts must produce distinct hashes.
        assert!(grid.set_cell_traversal_cost(3, 2, 25));
        assert_ne!(grid.deterministic_hash(), weighted_det_hash);
        assert_ne!(grid.state_hash(), weighted_state_hash);

        // Zeroing extra_cost_field restores both deterministic_hash and state_hash.
        grid.clear_extra_costs();
        assert_eq!(grid.deterministic_hash(), base_det_hash);
        assert_eq!(grid.state_hash(), base_state_hash);
    }
}
