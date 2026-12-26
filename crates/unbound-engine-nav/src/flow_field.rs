use std::cmp::Reverse;
use std::collections::{BinaryHeap, VecDeque};
use std::fmt;

use unbound_engine_core::math::Vec2;
use unbound_engine_core::spatial::{
    CircleBody, SpatialHashGrid, solve_circle_separations_with_scratch,
};
use unbound_engine_core::{HashLayer, PieParticipant, TimeMachineError, TimeMachineParticipant};

pub const CARDINAL_COST: u32 = 10;

pub const DIAGONAL_COST: u32 = 14;

pub const UNREACHABLE_COST: u32 = u32::MAX;

pub const IMPASSABLE_CELL: u8 = u8::MAX;

pub const DEFAULT_WALKABLE_COST: u8 = 1;

pub const DEFAULT_REBUILD_INTERVAL_TICKS: u64 = 8;

const MAX_GRID_CELLS: usize = 1_048_576;

const FLOW_FIELD_SNAPSHOT_MAGIC: [u8; 4] = *b"UEFF";
const FLOW_FIELD_SNAPSHOT_VERSION: u32 = 1;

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

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct GridCoord {
    pub x: u32,
    pub y: u32,
}

impl GridCoord {
    #[must_use]
    pub const fn new(x: u32, y: u32) -> Self {
        Self { x, y }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DirtyRegion {
    pub min: GridCoord,
    pub max_inclusive: GridCoord,
}

impl DirtyRegion {
    #[must_use]
    pub const fn single(coord: GridCoord) -> Self {
        Self {
            min: coord,
            max_inclusive: coord,
        }
    }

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

    #[must_use]
    pub const fn contains(self, coord: GridCoord) -> bool {
        coord.x >= self.min.x
            && coord.x <= self.max_inclusive.x
            && coord.y >= self.min.y
            && coord.y <= self.max_inclusive.y
    }

    #[must_use]
    pub const fn cell_count(self) -> usize {
        let w = (self.max_inclusive.x - self.min.x) as usize + 1;
        let h = (self.max_inclusive.y - self.min.y) as usize + 1;
        w.saturating_mul(h)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FlowDir {
    pub dx: i8,
    pub dy: i8,
}

impl FlowDir {
    pub const ZERO: Self = Self { dx: 0, dy: 0 };

    #[must_use]
    pub const fn new(dx: i8, dy: i8) -> Self {
        Self { dx, dy }
    }

    #[must_use]
    pub const fn is_zero(self) -> bool {
        self.dx == 0 && self.dy == 0
    }

    #[must_use]
    pub const fn to_fixed_milli(self) -> (i32, i32) {
        let scale = if self.dx != 0 && self.dy != 0 {
            707
        } else {
            1000
        };
        (self.dx as i32 * scale, self.dy as i32 * scale)
    }

    #[must_use]
    pub fn to_vec2(self) -> Vec2 {
        let (fx, fy) = self.to_fixed_milli();
        Vec2::new(fx as f32 * 0.001, fy as f32 * 0.001)
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum FlowFieldError {
    InvalidDimensions { width: u32, height: u32 },
    InvalidCellSize(f32),
    InvalidOrigin(Vec2),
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

    #[must_use]
    pub const fn width(&self) -> u32 {
        self.width
    }

    #[must_use]
    pub const fn height(&self) -> u32 {
        self.height
    }

    #[must_use]
    pub const fn origin(&self) -> Vec2 {
        self.origin
    }

    #[must_use]
    pub const fn cell_size(&self) -> f32 {
        self.cell_size
    }

    #[must_use]
    pub const fn is_dirty(&self) -> bool {
        self.dirty
    }

    #[must_use]
    pub const fn dirty_region(&self) -> Option<DirtyRegion> {
        self.dirty_region
    }

    fn mark_dirty_coord(&mut self, coord: GridCoord) {
        self.dirty = true;
        self.dirty_region = Some(match self.dirty_region {
            Some(region) => region.union_coord(coord),
            None => DirtyRegion::single(coord),
        });
    }

    pub fn set_min_rebuild_interval_ticks(&mut self, ticks: u64) {
        self.min_rebuild_interval_ticks = ticks;
    }

    #[must_use]
    pub const fn min_rebuild_interval_ticks(&self) -> u64 {
        self.min_rebuild_interval_ticks
    }

    #[must_use]
    pub const fn last_rebuild_tick(&self) -> Option<u64> {
        self.last_rebuild_tick
    }

    #[must_use]
    pub const fn rebuild_count(&self) -> u64 {
        self.rebuild_count
    }

    #[must_use]
    pub const fn in_bounds(&self, coord: GridCoord) -> bool {
        coord.x < self.width && coord.y < self.height
    }

    #[must_use]
    pub fn cell_index(&self, coord: GridCoord) -> Option<usize> {
        if self.in_bounds(coord) {
            Some(coord.y as usize * self.width as usize + coord.x as usize)
        } else {
            None
        }
    }

    #[must_use]
    fn coord_from_index(&self, idx: usize) -> GridCoord {
        let width = self.width as usize;
        GridCoord {
            x: (idx % width) as u32,
            y: (idx / width) as u32,
        }
    }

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

    pub fn set_blocked(&mut self, coord: GridCoord, blocked: bool) -> bool {
        let cost = if blocked {
            IMPASSABLE_CELL
        } else {
            DEFAULT_WALKABLE_COST
        };
        self.set_cost(coord, cost)
    }

    pub fn fill_rect_blocked(&mut self, min: GridCoord, max_inclusive: GridCoord, blocked: bool) {
        let _ = self.apply_dynamic_obstacle_rect(min, max_inclusive, blocked);
    }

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

    #[must_use]
    pub fn cell_traversal_cost(&self, x: u32, y: u32) -> Option<u16> {
        self.cell_index(GridCoord::new(x, y))
            .map(|idx| self.extra_cost_field[idx])
    }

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

    #[must_use]
    pub fn cost(&self, coord: GridCoord) -> Option<u8> {
        self.cell_index(coord).map(|idx| self.cost_field[idx])
    }

    #[must_use]
    pub fn is_walkable(&self, coord: GridCoord) -> bool {
        self.cost(coord).is_some_and(|cost| cost != IMPASSABLE_CELL)
    }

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

    #[must_use]
    pub fn goals(&self) -> &[GridCoord] {
        &self.goals
    }

    #[must_use]
    pub fn resolved_goals(&self) -> &[GridCoord] {
        &self.resolved_goals
    }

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

    pub fn rebuild_dirty_region(&mut self) -> bool {
        if !self.dirty {
            return false;
        }

        let Some(region) = self.dirty_region else {
            self.rebuild();
            return true;
        };

        let cell_count = self.cost_field.len();
        let max_x = self.width.saturating_sub(1);
        let max_y = self.height.saturating_sub(1);
        let expanded = DirtyRegion {
            min: GridCoord::new(
                region.min.x.saturating_sub(1).min(max_x),
                region.min.y.saturating_sub(1).min(max_y),
            ),
            max_inclusive: GridCoord::new(
                region.max_inclusive.x.saturating_add(1).min(max_x),
                region.max_inclusive.y.saturating_add(1).min(max_y),
            ),
        };
        if expanded.min.x > expanded.max_inclusive.x || expanded.min.y > expanded.max_inclusive.y {
            self.rebuild();
            return true;
        }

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

        while let Some(u) = self.dirty_queue.pop_front() {
            if self.affected_marks[u] == 2 {
                continue;
            }
            let u_cost = self.integration_field[u];
            if u_cost == 0 || u_cost == UNREACHABLE_COST || self.cost_field[u] == IMPASSABLE_CELL {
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

    #[must_use]
    pub fn integration_cost(&self, coord: GridCoord) -> Option<u32> {
        self.cell_index(coord)
            .map(|idx| self.integration_field[idx])
    }

    #[must_use]
    pub fn is_reachable(&self, coord: GridCoord) -> bool {
        self.integration_cost(coord)
            .is_some_and(|cost| cost != UNREACHABLE_COST)
    }

    #[must_use]
    pub fn flow_dir(&self, coord: GridCoord) -> Option<FlowDir> {
        self.cell_index(coord).map(|idx| self.flow_field[idx])
    }

    #[must_use]
    pub fn sample_flow_vec2(&self, world_pos: Vec2) -> Vec2 {
        self.world_to_grid(world_pos)
            .and_then(|coord| self.flow_dir(coord))
            .map_or(Vec2::ZERO, FlowDir::to_vec2)
    }

    #[must_use]
    pub fn deterministic_hash(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(&self.width.to_le_bytes());
        hasher.update(&self.height.to_le_bytes());
        hasher.update(&self.cost_field);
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

    fn step_neighbor(&self, coord: GridCoord, dx: i8, dy: i8) -> Option<GridCoord> {
        let nx = i64::from(coord.x) + i64::from(dx);
        let ny = i64::from(coord.y) + i64::from(dy);
        if nx < 0 || ny < 0 || nx >= i64::from(self.width) || ny >= i64::from(self.height) {
            return None;
        }
        Some(GridCoord::new(nx as u32, ny as u32))
    }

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

impl TimeMachineParticipant for FlowFieldGrid {
    fn hash_layer(&self) -> HashLayer {
        HashLayer::Nav
    }

    fn encode_snapshot_blob(&self) -> Vec<u8> {
        let cell_count = self.cost_field.len();
        let mut out = Vec::with_capacity(64 + cell_count * 9);
        out.extend_from_slice(&FLOW_FIELD_SNAPSHOT_MAGIC);
        out.extend_from_slice(&FLOW_FIELD_SNAPSHOT_VERSION.to_le_bytes());
        out.extend_from_slice(&self.width.to_le_bytes());
        out.extend_from_slice(&self.height.to_le_bytes());
        out.extend_from_slice(&canonical_f32_bits(self.origin.x).to_le_bytes());
        out.extend_from_slice(&canonical_f32_bits(self.origin.y).to_le_bytes());
        out.extend_from_slice(&canonical_f32_bits(self.cell_size).to_le_bytes());

        out.extend_from_slice(&self.cost_field);
        for &extra in &self.extra_cost_field {
            out.extend_from_slice(&extra.to_le_bytes());
        }
        for &cost in &self.integration_field {
            out.extend_from_slice(&cost.to_le_bytes());
        }
        for &dir in &self.flow_field {
            out.push(dir.dx as u8);
            out.push(dir.dy as u8);
        }

        out.extend_from_slice(&(self.goals.len() as u32).to_le_bytes());
        for &goal in &self.goals {
            out.extend_from_slice(&goal.x.to_le_bytes());
            out.extend_from_slice(&goal.y.to_le_bytes());
        }

        out.extend_from_slice(&(self.resolved_goals.len() as u32).to_le_bytes());
        for &goal in &self.resolved_goals {
            out.extend_from_slice(&goal.x.to_le_bytes());
            out.extend_from_slice(&goal.y.to_le_bytes());
        }

        out.push(u8::from(self.dirty));
        out.push(u8::from(self.goals_dirty));
        match self.dirty_region {
            Some(region) => {
                out.push(1);
                out.extend_from_slice(&region.min.x.to_le_bytes());
                out.extend_from_slice(&region.min.y.to_le_bytes());
                out.extend_from_slice(&region.max_inclusive.x.to_le_bytes());
                out.extend_from_slice(&region.max_inclusive.y.to_le_bytes());
            }
            None => out.push(0),
        }
        match self.last_rebuild_tick {
            Some(tick) => {
                out.push(1);
                out.extend_from_slice(&tick.to_le_bytes());
            }
            None => out.push(0),
        }
        out.extend_from_slice(&self.min_rebuild_interval_ticks.to_le_bytes());
        out.extend_from_slice(&self.rebuild_count.to_le_bytes());
        out
    }

    fn decode_snapshot_blob(&mut self, bytes: &[u8]) -> Result<(), TimeMachineError> {
        let participant_name = self.participant_name();
        let mut reader = FlowFieldSnapshotReader::new(bytes, participant_name);

        let magic = reader.read_exact::<4>()?;
        if magic != FLOW_FIELD_SNAPSHOT_MAGIC {
            return Err(reader.err("invalid flow field snapshot magic"));
        }
        let version = reader.read_u32()?;
        if version != FLOW_FIELD_SNAPSHOT_VERSION {
            return Err(reader.err(format!("unsupported flow field snapshot version {version}")));
        }

        let width = reader.read_u32()?;
        let height = reader.read_u32()?;
        if width == 0 || height == 0 {
            return Err(reader.err("flow field snapshot has zero dimension"));
        }
        let cell_count = (width as usize)
            .checked_mul(height as usize)
            .ok_or_else(|| reader.err("flow field snapshot cell count overflow"))?;
        if cell_count > MAX_GRID_CELLS {
            return Err(reader.err("flow field snapshot exceeds max cell limit"));
        }

        let origin_x = reader.read_f32()?;
        let origin_y = reader.read_f32()?;
        let cell_size = reader.read_f32()?;
        if cell_size <= 0.0 {
            return Err(reader.err("flow field snapshot cell_size must be positive"));
        }

        let required_field_bytes = cell_count
            .checked_mul(9)
            .ok_or_else(|| reader.err("flow field snapshot byte size overflow"))?;
        if required_field_bytes > reader.remaining() {
            return Err(reader.err("truncated field arrays in flow field snapshot"));
        }

        let cost_field = reader.read_slice(cell_count)?.to_vec();
        let mut extra_cost_field = Vec::with_capacity(cell_count);
        for _ in 0..cell_count {
            extra_cost_field.push(reader.read_u16()?);
        }
        let mut integration_field = Vec::with_capacity(cell_count);
        for _ in 0..cell_count {
            integration_field.push(reader.read_u32()?);
        }
        let mut flow_field = Vec::with_capacity(cell_count);
        for _ in 0..cell_count {
            let pair = reader.read_exact::<2>()?;
            flow_field.push(FlowDir::new(pair[0] as i8, pair[1] as i8));
        }

        let goals_len = reader.read_checked_count(8)?;
        let mut goals = Vec::with_capacity(goals_len);
        for _ in 0..goals_len {
            let x = reader.read_u32()?;
            let y = reader.read_u32()?;
            if x >= width || y >= height {
                return Err(reader.err("flow field snapshot goal coordinate out of bounds"));
            }
            goals.push(GridCoord::new(x, y));
        }

        let resolved_len = reader.read_checked_count(8)?;
        let mut resolved_goals = Vec::with_capacity(resolved_len);
        for _ in 0..resolved_len {
            let x = reader.read_u32()?;
            let y = reader.read_u32()?;
            if x >= width || y >= height {
                return Err(reader.err("flow field snapshot resolved goal out of bounds"));
            }
            resolved_goals.push(GridCoord::new(x, y));
        }

        let dirty = reader.read_bool()?;
        let goals_dirty = reader.read_bool()?;
        let dirty_region = if reader.read_bool()? {
            let min_x = reader.read_u32()?;
            let min_y = reader.read_u32()?;
            let max_x = reader.read_u32()?;
            let max_y = reader.read_u32()?;
            if min_x > max_x || min_y > max_y || max_x >= width || max_y >= height {
                return Err(reader.err("flow field snapshot dirty_region out of bounds"));
            }
            Some(DirtyRegion {
                min: GridCoord::new(min_x, min_y),
                max_inclusive: GridCoord::new(max_x, max_y),
            })
        } else {
            None
        };
        let last_rebuild_tick = if reader.read_bool()? {
            Some(reader.read_u64()?)
        } else {
            None
        };
        let min_rebuild_interval_ticks = reader.read_u64()?;
        let rebuild_count = reader.read_u64()?;

        if !reader.is_eof() {
            return Err(reader.err("unexpected trailing bytes in flow field snapshot"));
        }

        self.width = width;
        self.height = height;
        self.origin = Vec2::new(origin_x, origin_y);
        self.cell_size = cell_size;
        self.cost_field = cost_field;
        self.extra_cost_field = extra_cost_field;
        self.integration_field = integration_field;
        self.flow_field = flow_field;
        self.goals = goals;
        self.resolved_goals = resolved_goals;
        self.dirty = dirty;
        self.goals_dirty = goals_dirty;
        self.dirty_region = dirty_region;
        self.last_rebuild_tick = last_rebuild_tick;
        self.min_rebuild_interval_ticks = min_rebuild_interval_ticks;
        self.rebuild_count = rebuild_count;
        self.goals_scratch.clear();
        self.open_heap.clear();
        self.bfs_queue.clear();
        self.bfs_visited.resize(cell_count, 0);
        self.bfs_visited.fill(0);
        self.dirty_queue.clear();
        self.affected_marks.resize(cell_count, 0);
        self.affected_marks.fill(0);
        self.affected_cells.clear();
        self.pie_snapshot = None;
        Ok(())
    }
}

#[inline]
fn canonical_f32_bits(value: f32) -> u32 {
    if value.is_nan() {
        0x7FC0_0000
    } else if value == 0.0 {
        0.0_f32.to_bits()
    } else {
        value.to_bits()
    }
}

struct FlowFieldSnapshotReader<'a> {
    data: &'a [u8],
    offset: usize,
    participant_name: &'static str,
}

impl<'a> FlowFieldSnapshotReader<'a> {
    const fn new(data: &'a [u8], participant_name: &'static str) -> Self {
        Self {
            data,
            offset: 0,
            participant_name,
        }
    }

    const fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.offset)
    }

    const fn is_eof(&self) -> bool {
        self.offset == self.data.len()
    }

    fn err(&self, detail: impl Into<String>) -> TimeMachineError {
        TimeMachineError::ParticipantDecodeFailed {
            participant_name: self.participant_name.to_owned(),
            detail: detail.into(),
        }
    }

    fn read_exact<const N: usize>(&mut self) -> Result<[u8; N], TimeMachineError> {
        let end = self
            .offset
            .checked_add(N)
            .ok_or_else(|| self.err("flow field snapshot cursor overflow"))?;
        let slice = self
            .data
            .get(self.offset..end)
            .ok_or_else(|| self.err("unexpected end of flow field snapshot"))?;
        self.offset = end;
        let mut out = [0_u8; N];
        out.copy_from_slice(slice);
        Ok(out)
    }

    fn read_slice(&mut self, len: usize) -> Result<&'a [u8], TimeMachineError> {
        let end = self
            .offset
            .checked_add(len)
            .ok_or_else(|| self.err("flow field snapshot slice overflow"))?;
        let slice = self
            .data
            .get(self.offset..end)
            .ok_or_else(|| self.err("truncated slice in flow field snapshot"))?;
        self.offset = end;
        Ok(slice)
    }

    fn read_bool(&mut self) -> Result<bool, TimeMachineError> {
        match self.read_exact::<1>()?[0] {
            0 => Ok(false),
            1 => Ok(true),
            other => Err(self.err(format!(
                "invalid boolean byte in flow field snapshot: {other}"
            ))),
        }
    }

    fn read_u16(&mut self) -> Result<u16, TimeMachineError> {
        Ok(u16::from_le_bytes(self.read_exact::<2>()?))
    }

    fn read_u32(&mut self) -> Result<u32, TimeMachineError> {
        Ok(u32::from_le_bytes(self.read_exact::<4>()?))
    }

    fn read_u64(&mut self) -> Result<u64, TimeMachineError> {
        Ok(u64::from_le_bytes(self.read_exact::<8>()?))
    }

    fn read_f32(&mut self) -> Result<f32, TimeMachineError> {
        let value = f32::from_le_bytes(self.read_exact::<4>()?);
        if !value.is_finite() {
            return Err(self.err("non-finite float in flow field snapshot"));
        }
        Ok(value)
    }

    fn read_checked_count(&mut self, min_bytes_per_item: usize) -> Result<usize, TimeMachineError> {
        let count = self.read_u32()? as usize;
        let required = count
            .checked_mul(min_bytes_per_item)
            .ok_or_else(|| self.err("count overflow in flow field snapshot"))?;
        if required > self.remaining() {
            return Err(self.err("truncated table in flow field snapshot"));
        }
        Ok(count)
    }
}

#[derive(Debug, Clone, Default)]
pub struct CrowdFlowScratch {
    separated_bodies: Vec<CircleBody>,
    valid_indices: Vec<usize>,
    query_scratch: Vec<u64>,
    offsets_scratch: Vec<Vec2>,
}

impl CrowdFlowScratch {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn with_capacity(entity_capacity: usize) -> Self {
        Self {
            separated_bodies: Vec::with_capacity(entity_capacity),
            valid_indices: Vec::with_capacity(entity_capacity),
            query_scratch: Vec::with_capacity(64),
            offsets_scratch: Vec::with_capacity(entity_capacity),
        }
    }

    pub fn clear(&mut self) {
        self.separated_bodies.clear();
        self.valid_indices.clear();
        self.query_scratch.clear();
        self.offsets_scratch.clear();
    }
}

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
            id: body.id,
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
        out_velocities[orig_idx] =
            combine_flow_and_separation(grid, body.position, move_speed, sep, separation_weight);
    }
}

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
            grid.fill_rect_blocked(GridCoord::new(3, 0), GridCoord::new(3, 3), true);
            grid.set_goals(&[GridCoord::new(5, 1)]);
            grid.rebuild();

            let mut cur = GridCoord::new(1, 1);
            let mut steps = 0_u32;
            while cur != GridCoord::new(5, 1) && steps < 32 {
                let dir = grid.flow_dir(cur).unwrap_or(FlowDir::ZERO);
                assert!(!dir.is_zero());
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

        assert!(grid.set_cell_traversal_cost(3, 2, 25));
        assert_ne!(grid.deterministic_hash(), weighted_det_hash);
        assert_ne!(grid.state_hash(), weighted_state_hash);

        grid.clear_extra_costs();
        assert_eq!(grid.deterministic_hash(), base_det_hash);
        assert_eq!(grid.state_hash(), base_state_hash);
    }

    #[test]
    fn decode_snapshot_rejects_truncated_large_grid_and_oob_goals() {
        let mut grid = FlowFieldGrid::new(4, 4, Vec2::ZERO, 1.0)
            .unwrap_or_else(|err| panic!("failed to create grid: {err}"));

        // Craft a truncated blob claiming 1024x1024 cells with only header bytes.
        let mut truncated = Vec::new();
        truncated.extend_from_slice(&FLOW_FIELD_SNAPSHOT_MAGIC);
        truncated.extend_from_slice(&FLOW_FIELD_SNAPSHOT_VERSION.to_le_bytes());
        truncated.extend_from_slice(&1024_u32.to_le_bytes());
        truncated.extend_from_slice(&1024_u32.to_le_bytes());
        truncated.extend_from_slice(&0.0_f32.to_le_bytes());
        truncated.extend_from_slice(&0.0_f32.to_le_bytes());
        truncated.extend_from_slice(&1.0_f32.to_le_bytes());
        assert!(grid.decode_snapshot_blob(&truncated).is_err());

        // Craft a valid 4x4 snapshot, then corrupt its goal coordinate to be out of bounds.
        grid.set_goals(&[GridCoord::new(2, 2)]);
        grid.rebuild();
        let mut blob = grid.encode_snapshot_blob();
        // Header is 4+4+4+4+12 = 28 bytes; field arrays are 16*9 = 144 bytes; goals_len is 4 bytes.
        let first_goal_x_offset = 28 + 16 * 9 + 4;
        blob[first_goal_x_offset..first_goal_x_offset + 4].copy_from_slice(&99_u32.to_le_bytes());
        assert!(grid.decode_snapshot_blob(&blob).is_err());
    }
}
