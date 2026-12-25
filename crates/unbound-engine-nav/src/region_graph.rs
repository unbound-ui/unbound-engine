//! 分层导航区域与跨区连通缓存。
//!
//! 将 [`FlowFieldGrid`] 按固定块尺寸切分为二维分块（Chunk）：
//! - **Level 0（块内局部区域）**：对每个分块内部的可行走单元按 4 邻域做确定性行主序连通分量划分
//!   （与 `FlowFieldGrid` 严格禁止对角切角的 8 邻域可达性数学等价）。
//! - **Level 1（跨块门户图与全局连通分量）**：仅扫描相邻分块共享边界生成有序门户边，
//!   在抽象区域图上通过扁平并查集计算规范连通分量编号，实现 `O(1)` 任意两点连通性查询。
//!
//! 动态障碍变更时只需调用 [`HierarchicalRegionGraph::refresh_dirty_region`] 或
//! [`HierarchicalRegionGraph::refresh_from_grid_dirty`]，仅重算受脏区影响的分块与相邻边界，
//! 最终缓存状态与全量重建保持 100% 逐比特一致；全程零 `HashMap`/`HashSet`，并实现
//! [`PieParticipant`] 以保障 PIE 复位零残留。

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;

use unbound_engine_core::PieParticipant;
use unbound_engine_core::math::Vec2;

use crate::flow_field::{DirtyRegion, FlowFieldGrid, GridCoord};

/// 默认分块边长（单位：网格单元）。
pub const DEFAULT_REGION_CHUNK_SIZE: u32 = 16;

/// 不可行走或无效网格单元的区域编号哨兵值。
pub const NO_REGION: u32 = u32::MAX;

/// 4 方向正交邻域偏移（固定顺序确保 BFS 确定性）。
const CARDINAL_OFFSETS: [(i32, i32); 4] = [(0, -1), (1, 0), (0, 1), (-1, 0)];

/// 分层区域连通图构造与刷新错误。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegionGraphError {
    /// 分块尺寸为零。
    InvalidChunkSize(u32),
    /// 传入的 `FlowFieldGrid` 尺寸与当前连通图不匹配。
    DimensionMismatch {
        /// 连通图期望宽度。
        expected_width: u32,
        /// 连通图期望高度。
        expected_height: u32,
        /// 实际网格宽度。
        actual_width: u32,
        /// 实际网格高度。
        actual_height: u32,
    },
}

impl fmt::Display for RegionGraphError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::InvalidChunkSize(size) => {
                write!(
                    f,
                    "region graph chunk size must be greater than zero, got {size}"
                )
            }
            Self::DimensionMismatch {
                expected_width,
                expected_height,
                actual_width,
                actual_height,
            } => {
                write!(
                    f,
                    "region graph dimension mismatch: expected {expected_width}x{expected_height}, got {actual_width}x{actual_height}"
                )
            }
        }
    }
}

impl std::error::Error for RegionGraphError {}

/// 进入 PIE 前保存的分层区域连通图快照。
#[derive(Debug, Clone)]
struct RegionGraphPieSnapshot {
    cell_local_region: Vec<u32>,
    chunk_local_counts: Vec<u32>,
    chunk_node_bases: Vec<u32>,
    east_portals: Vec<Vec<(u32, u32)>>,
    south_portals: Vec<Vec<(u32, u32)>>,
    region_component: Vec<u32>,
    total_regions: usize,
    component_count: usize,
    portal_edge_count: usize,
    last_refreshed_chunks: usize,
    refresh_count: u64,
}

/// 分层导航区域与跨区连通性缓存。
///
/// 独立于 [`FlowFieldGrid::deterministic_hash`] 与 [`FlowFieldGrid::state_hash`]，
/// 不破坏既有黄金回放哈希兼容性，同时支持动态障碍变更后的局部脏块刷新与 `O(1)` 连通查询。
#[derive(Debug, Clone)]
pub struct HierarchicalRegionGraph {
    width: u32,
    height: u32,
    chunk_size: u32,
    chunks_x: u32,
    chunks_y: u32,
    /// 每个网格单元在其所属分块内的局部区域编号（不可行走时为 [`NO_REGION`]）。
    cell_local_region: Vec<u32>,
    /// 每个分块包含的局部区域数量。
    chunk_local_counts: Vec<u32>,
    /// 每个分块在全局抽象区域节点表中的起始偏移。
    chunk_node_bases: Vec<u32>,
    /// 每个分块与其东侧相邻分块之间的有序去重门户边 `(left_local_region, right_local_region)`。
    east_portals: Vec<Vec<(u32, u32)>>,
    /// 每个分块与其南侧相邻分块之间的有序去重门户边 `(top_local_region, bottom_local_region)`。
    south_portals: Vec<Vec<(u32, u32)>>,
    /// 每个全局抽象区域节点对应的规范连通分量编号（按最小节点编号升序紧凑编排）。
    region_component: Vec<u32>,
    total_regions: usize,
    component_count: usize,
    portal_edge_count: usize,
    last_refreshed_chunks: usize,
    refresh_count: u64,
    /// 块内 BFS 复用队列，稳态零额外分配。
    bfs_queue: VecDeque<(u32, u32)>,
    /// 抽象图并查集父节点复用缓冲。
    dsu_parent: Vec<u32>,
    /// 根节点到紧凑规范分量编号的复用映射缓冲。
    root_remap: Vec<u32>,
    pie_snapshot: Option<RegionGraphPieSnapshot>,
}

impl HierarchicalRegionGraph {
    /// 基于给定 [`FlowFieldGrid`] 与分块边长构造并完成首次全量区域连通图构建。
    pub fn from_grid(grid: &FlowFieldGrid, chunk_size: u32) -> Result<Self, RegionGraphError> {
        if chunk_size == 0 {
            return Err(RegionGraphError::InvalidChunkSize(chunk_size));
        }
        let width = grid.width();
        let height = grid.height();
        let chunks_x = width.div_ceil(chunk_size);
        let chunks_y = height.div_ceil(chunk_size);
        let cell_count = width as usize * height as usize;
        let chunk_count = chunks_x as usize * chunks_y as usize;

        let mut graph = Self {
            width,
            height,
            chunk_size,
            chunks_x,
            chunks_y,
            cell_local_region: vec![NO_REGION; cell_count],
            chunk_local_counts: vec![0; chunk_count],
            chunk_node_bases: vec![0; chunk_count],
            east_portals: vec![Vec::new(); chunk_count],
            south_portals: vec![Vec::new(); chunk_count],
            region_component: Vec::new(),
            total_regions: 0,
            component_count: 0,
            portal_edge_count: 0,
            last_refreshed_chunks: 0,
            refresh_count: 0,
            bfs_queue: VecDeque::with_capacity(
                (chunk_size as usize)
                    .saturating_mul(chunk_size as usize)
                    .min(4096),
            ),
            dsu_parent: Vec::new(),
            root_remap: Vec::new(),
            pie_snapshot: None,
        };
        graph.rebuild_from_grid(grid)?;
        Ok(graph)
    }

    /// 使用默认分块尺寸（[`DEFAULT_REGION_CHUNK_SIZE`]）从 [`FlowFieldGrid`] 构建分层区域连通图。
    pub fn from_grid_default(grid: &FlowFieldGrid) -> Result<Self, RegionGraphError> {
        Self::from_grid(grid, DEFAULT_REGION_CHUNK_SIZE)
    }

    /// 返回关联网格宽度。
    #[must_use]
    pub const fn width(&self) -> u32 {
        self.width
    }

    /// 返回关联网格高度。
    #[must_use]
    pub const fn height(&self) -> u32 {
        self.height
    }

    /// 返回分块边长。
    #[must_use]
    pub const fn chunk_size(&self) -> u32 {
        self.chunk_size
    }

    /// 返回 X 方向分块数。
    #[must_use]
    pub const fn chunks_x(&self) -> u32 {
        self.chunks_x
    }

    /// 返回 Y 方向分块数。
    #[must_use]
    pub const fn chunks_y(&self) -> u32 {
        self.chunks_y
    }

    /// 返回 Level-0 分块局部区域节点总数。
    #[must_use]
    pub const fn total_regions(&self) -> usize {
        self.total_regions
    }

    /// 返回 Level-1 全局连通分量总数。
    #[must_use]
    pub const fn component_count(&self) -> usize {
        self.component_count
    }

    /// 返回跨块门户边总数。
    #[must_use]
    pub const fn portal_edge_count(&self) -> usize {
        self.portal_edge_count
    }

    /// 返回最近一次全量构建或局部刷新重算的分块数量。
    #[must_use]
    pub const fn last_refreshed_chunks(&self) -> usize {
        self.last_refreshed_chunks
    }

    /// 返回累计构建/刷新次数。
    #[must_use]
    pub const fn refresh_count(&self) -> u64 {
        self.refresh_count
    }

    /// 对整张网格执行确定性全量重建。
    pub fn rebuild_from_grid(&mut self, grid: &FlowFieldGrid) -> Result<(), RegionGraphError> {
        self.validate_grid_dimensions(grid)?;
        for cy in 0..self.chunks_y {
            for cx in 0..self.chunks_x {
                self.rebuild_chunk_regions(grid, cx, cy);
            }
        }
        for cy in 0..self.chunks_y {
            for cx in 0..self.chunks_x {
                if cx + 1 < self.chunks_x {
                    self.rebuild_east_portals(grid, cx, cy);
                }
                if cy + 1 < self.chunks_y {
                    self.rebuild_south_portals(grid, cx, cy);
                }
            }
        }
        self.recompute_global_components();
        self.last_refreshed_chunks = self.chunks_x as usize * self.chunks_y as usize;
        self.refresh_count = self.refresh_count.saturating_add(1);
        Ok(())
    }

    /// 仅对给定 [`DirtyRegion`] 覆盖的分块及其相邻跨块门户执行局部刷新。
    ///
    /// 返回本次实际重算的分块数量；最终缓存状态与全量 [`Self::rebuild_from_grid`] 100% 逐比特一致。
    pub fn refresh_dirty_region(
        &mut self,
        grid: &FlowFieldGrid,
        region: DirtyRegion,
    ) -> Result<usize, RegionGraphError> {
        self.validate_grid_dimensions(grid)?;

        let max_x = self.width.saturating_sub(1);
        let max_y = self.height.saturating_sub(1);
        let min_x = region.min.x.min(region.max_inclusive.x).min(max_x);
        let max_x_clamped = region.min.x.max(region.max_inclusive.x).min(max_x);
        let min_y = region.min.y.min(region.max_inclusive.y).min(max_y);
        let max_y_clamped = region.min.y.max(region.max_inclusive.y).min(max_y);

        let cx0 = min_x / self.chunk_size;
        let cx1 = max_x_clamped / self.chunk_size;
        let cy0 = min_y / self.chunk_size;
        let cy1 = max_y_clamped / self.chunk_size;

        let mut refreshed = 0_usize;
        for cy in cy0..=cy1 {
            for cx in cx0..=cx1 {
                self.rebuild_chunk_regions(grid, cx, cy);
                refreshed += 1;
            }
        }

        // 仅刷新与脏分块相邻的东侧与南侧跨块门户。
        let east_cx0 = cx0.saturating_sub(1);
        for cy in cy0..=cy1 {
            for cx in east_cx0..=cx1 {
                if cx + 1 < self.chunks_x {
                    self.rebuild_east_portals(grid, cx, cy);
                }
            }
        }
        let south_cy0 = cy0.saturating_sub(1);
        for cy in south_cy0..=cy1 {
            if cy + 1 < self.chunks_y {
                for cx in cx0..=cx1 {
                    self.rebuild_south_portals(grid, cx, cy);
                }
            }
        }

        self.recompute_global_components();
        self.last_refreshed_chunks = refreshed;
        self.refresh_count = self.refresh_count.saturating_add(1);
        Ok(refreshed)
    }

    /// 读取 [`FlowFieldGrid::dirty_region`] 自动执行局部刷新；若无脏区但网格标脏则执行全量重建。
    ///
    /// 返回是否执行了刷新操作。
    pub fn refresh_from_grid_dirty(
        &mut self,
        grid: &FlowFieldGrid,
    ) -> Result<bool, RegionGraphError> {
        self.validate_grid_dimensions(grid)?;
        if let Some(region) = grid.dirty_region() {
            let _ = self.refresh_dirty_region(grid, region)?;
            Ok(true)
        } else if grid.is_dirty() {
            self.rebuild_from_grid(grid)?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// 查询网格坐标所属的全局抽象区域节点编号；越界或不可行走时返回 `None`。
    #[must_use]
    pub fn region_id(&self, coord: GridCoord) -> Option<u32> {
        if coord.x >= self.width || coord.y >= self.height {
            return None;
        }
        let idx = coord.y as usize * self.width as usize + coord.x as usize;
        let local = self.cell_local_region[idx];
        if local == NO_REGION {
            return None;
        }
        let chunk_idx = self.chunk_index(coord.x / self.chunk_size, coord.y / self.chunk_size);
        Some(self.chunk_node_bases[chunk_idx] + local)
    }

    /// 查询网格坐标所属的规范全局连通分量编号；越界或不可行走时返回 `None`。
    #[must_use]
    pub fn component_id(&self, coord: GridCoord) -> Option<u32> {
        let region = self.region_id(coord)? as usize;
        self.region_component.get(region).copied()
    }

    /// `O(1)` 判定两个网格坐标是否位于同一可行走连通分量内。
    ///
    /// 任一坐标越界或不可行走时返回 `false`。
    #[must_use]
    pub fn are_connected(&self, a: GridCoord, b: GridCoord) -> bool {
        match (self.component_id(a), self.component_id(b)) {
            (Some(ca), Some(cb)) => ca == cb,
            _ => false,
        }
    }

    /// `O(1)` 判定两个世界坐标是否位于同一可行走连通分量内；畸形浮点（NaN/Inf）安全返回 `false`。
    #[must_use]
    pub fn are_world_points_connected(&self, grid: &FlowFieldGrid, a: Vec2, b: Vec2) -> bool {
        let Some(ca) = grid.world_to_grid(a) else {
            return false;
        };
        let Some(cb) = grid.world_to_grid(b) else {
            return false;
        };
        self.are_connected(ca, cb)
    }

    /// 导出抽象区域图的确定性邻接表（键与邻接集均按全局区域编号升序排列，零 `HashMap`/`HashSet`）。
    #[must_use]
    pub fn abstract_adjacency(&self) -> BTreeMap<u32, BTreeSet<u32>> {
        let mut adj: BTreeMap<u32, BTreeSet<u32>> = BTreeMap::new();
        for node in 0..self.total_regions {
            adj.entry(node as u32).or_default();
        }
        for cy in 0..self.chunks_y {
            for cx in 0..self.chunks_x {
                let cidx = self.chunk_index(cx, cy);
                let base_a = self.chunk_node_bases[cidx];
                if cx + 1 < self.chunks_x {
                    let base_b = self.chunk_node_bases[self.chunk_index(cx + 1, cy)];
                    for &(la, lb) in &self.east_portals[cidx] {
                        let na = base_a + la;
                        let nb = base_b + lb;
                        adj.entry(na).or_default().insert(nb);
                        adj.entry(nb).or_default().insert(na);
                    }
                }
                if cy + 1 < self.chunks_y {
                    let base_b = self.chunk_node_bases[self.chunk_index(cx, cy + 1)];
                    for &(la, lb) in &self.south_portals[cidx] {
                        let na = base_a + la;
                        let nb = base_b + lb;
                        adj.entry(na).or_default().insert(nb);
                        adj.entry(nb).or_default().insert(na);
                    }
                }
            }
        }
        adj
    }

    /// 计算当前分层区域连通图的确定性 BLAKE3 哈希。
    #[must_use]
    pub fn deterministic_hash(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(&self.width.to_le_bytes());
        hasher.update(&self.height.to_le_bytes());
        hasher.update(&self.chunk_size.to_le_bytes());
        hasher.update(&(self.total_regions as u64).to_le_bytes());
        hasher.update(&(self.component_count as u64).to_le_bytes());
        hasher.update(&(self.portal_edge_count as u64).to_le_bytes());
        for &local in &self.cell_local_region {
            hasher.update(&local.to_le_bytes());
        }
        for &comp in &self.region_component {
            hasher.update(&comp.to_le_bytes());
        }
        *hasher.finalize().as_bytes()
    }

    fn validate_grid_dimensions(&self, grid: &FlowFieldGrid) -> Result<(), RegionGraphError> {
        if grid.width() != self.width || grid.height() != self.height {
            return Err(RegionGraphError::DimensionMismatch {
                expected_width: self.width,
                expected_height: self.height,
                actual_width: grid.width(),
                actual_height: grid.height(),
            });
        }
        Ok(())
    }

    #[inline]
    fn chunk_index(&self, cx: u32, cy: u32) -> usize {
        cy as usize * self.chunks_x as usize + cx as usize
    }

    fn rebuild_chunk_regions(&mut self, grid: &FlowFieldGrid, cx: u32, cy: u32) {
        let x0 = cx * self.chunk_size;
        let y0 = cy * self.chunk_size;
        let x1 = (x0 + self.chunk_size).min(self.width);
        let y1 = (y0 + self.chunk_size).min(self.height);
        let w = self.width as usize;

        for y in y0..y1 {
            let row_offset = y as usize * w;
            for x in x0..x1 {
                self.cell_local_region[row_offset + x as usize] = NO_REGION;
            }
        }

        let mut next_local_id = 0_u32;
        for y in y0..y1 {
            for x in x0..x1 {
                let idx = y as usize * w + x as usize;
                if self.cell_local_region[idx] != NO_REGION
                    || !grid.is_walkable(GridCoord::new(x, y))
                {
                    continue;
                }
                let local_id = next_local_id;
                next_local_id += 1;
                self.cell_local_region[idx] = local_id;
                self.bfs_queue.clear();
                self.bfs_queue.push_back((x, y));

                while let Some((ux, uy)) = self.bfs_queue.pop_front() {
                    let ux_i = ux as i32;
                    let uy_i = uy as i32;
                    for &(dx, dy) in &CARDINAL_OFFSETS {
                        let nx_i = ux_i + dx;
                        let ny_i = uy_i + dy;
                        if nx_i < x0 as i32
                            || nx_i >= x1 as i32
                            || ny_i < y0 as i32
                            || ny_i >= y1 as i32
                        {
                            continue;
                        }
                        let nx = nx_i as u32;
                        let ny = ny_i as u32;
                        let nidx = ny as usize * w + nx as usize;
                        if self.cell_local_region[nidx] == NO_REGION
                            && grid.is_walkable(GridCoord::new(nx, ny))
                        {
                            self.cell_local_region[nidx] = local_id;
                            self.bfs_queue.push_back((nx, ny));
                        }
                    }
                }
            }
        }

        let cidx = self.chunk_index(cx, cy);
        self.chunk_local_counts[cidx] = next_local_id;
    }

    fn rebuild_east_portals(&mut self, grid: &FlowFieldGrid, cx: u32, cy: u32) {
        let cidx = self.chunk_index(cx, cy);
        let portals = &mut self.east_portals[cidx];
        portals.clear();

        let left_x = (cx + 1) * self.chunk_size - 1;
        let right_x = left_x + 1;
        if right_x >= self.width {
            return;
        }
        let y0 = cy * self.chunk_size;
        let y1 = (y0 + self.chunk_size).min(self.height);
        let w = self.width as usize;

        for y in y0..y1 {
            let l_idx = y as usize * w + left_x as usize;
            let r_idx = y as usize * w + right_x as usize;
            let la = self.cell_local_region[l_idx];
            let rb = self.cell_local_region[r_idx];
            if la != NO_REGION
                && rb != NO_REGION
                && grid.is_walkable(GridCoord::new(left_x, y))
                && grid.is_walkable(GridCoord::new(right_x, y))
            {
                portals.push((la, rb));
            }
        }
        portals.sort_unstable();
        portals.dedup();
    }

    fn rebuild_south_portals(&mut self, grid: &FlowFieldGrid, cx: u32, cy: u32) {
        let cidx = self.chunk_index(cx, cy);
        let portals = &mut self.south_portals[cidx];
        portals.clear();

        let top_y = (cy + 1) * self.chunk_size - 1;
        let bottom_y = top_y + 1;
        if bottom_y >= self.height {
            return;
        }
        let x0 = cx * self.chunk_size;
        let x1 = (x0 + self.chunk_size).min(self.width);
        let w = self.width as usize;

        for x in x0..x1 {
            let t_idx = top_y as usize * w + x as usize;
            let b_idx = bottom_y as usize * w + x as usize;
            let ta = self.cell_local_region[t_idx];
            let bb = self.cell_local_region[b_idx];
            if ta != NO_REGION
                && bb != NO_REGION
                && grid.is_walkable(GridCoord::new(x, top_y))
                && grid.is_walkable(GridCoord::new(x, bottom_y))
            {
                portals.push((ta, bb));
            }
        }
        portals.sort_unstable();
        portals.dedup();
    }

    fn recompute_global_components(&mut self) {
        let mut cursor = 0_u32;
        for (base, &count) in self
            .chunk_node_bases
            .iter_mut()
            .zip(self.chunk_local_counts.iter())
        {
            *base = cursor;
            cursor = cursor.saturating_add(count);
        }

        let total = cursor as usize;
        self.total_regions = total;
        self.dsu_parent.clear();
        self.dsu_parent.extend(0..cursor);

        let mut portal_count = 0_usize;
        for cy in 0..self.chunks_y {
            for cx in 0..self.chunks_x {
                let cidx = self.chunk_index(cx, cy);
                let base_a = self.chunk_node_bases[cidx];
                if cx + 1 < self.chunks_x {
                    let base_b = self.chunk_node_bases[self.chunk_index(cx + 1, cy)];
                    let edges = &self.east_portals[cidx];
                    portal_count += edges.len();
                    for &(la, lb) in edges {
                        dsu_union(&mut self.dsu_parent, base_a + la, base_b + lb);
                    }
                }
                if cy + 1 < self.chunks_y {
                    let base_b = self.chunk_node_bases[self.chunk_index(cx, cy + 1)];
                    let edges = &self.south_portals[cidx];
                    portal_count += edges.len();
                    for &(la, lb) in edges {
                        dsu_union(&mut self.dsu_parent, base_a + la, base_b + lb);
                    }
                }
            }
        }
        self.portal_edge_count = portal_count;

        self.root_remap.clear();
        self.root_remap.resize(total, NO_REGION);
        self.region_component.clear();
        self.region_component.resize(total, NO_REGION);

        let mut next_comp = 0_u32;
        for node in 0..total {
            let root = dsu_find(&mut self.dsu_parent, node as u32) as usize;
            let comp = if self.root_remap[root] == NO_REGION {
                let assigned = next_comp;
                next_comp += 1;
                self.root_remap[root] = assigned;
                assigned
            } else {
                self.root_remap[root]
            };
            self.region_component[node] = comp;
        }
        self.component_count = next_comp as usize;
    }
}

#[inline]
fn dsu_find(parent: &mut [u32], mut x: u32) -> u32 {
    let mut root = x;
    while parent[root as usize] != root {
        root = parent[root as usize];
    }
    while parent[x as usize] != root {
        let next = parent[x as usize];
        parent[x as usize] = root;
        x = next;
    }
    root
}

#[inline]
fn dsu_union(parent: &mut [u32], a: u32, b: u32) {
    let ra = dsu_find(parent, a);
    let rb = dsu_find(parent, b);
    if ra != rb {
        // 严格以较小节点编号作为根，确保并查集合并结果与边遍历顺序无关。
        if ra < rb {
            parent[rb as usize] = ra;
        } else {
            parent[ra as usize] = rb;
        }
    }
}

impl PieParticipant for HierarchicalRegionGraph {
    fn participant_name(&self) -> &'static str {
        "unbound_engine_nav::region_graph"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(RegionGraphPieSnapshot {
            cell_local_region: self.cell_local_region.clone(),
            chunk_local_counts: self.chunk_local_counts.clone(),
            chunk_node_bases: self.chunk_node_bases.clone(),
            east_portals: self.east_portals.clone(),
            south_portals: self.south_portals.clone(),
            region_component: self.region_component.clone(),
            total_regions: self.total_regions,
            component_count: self.component_count,
            portal_edge_count: self.portal_edge_count,
            last_refreshed_chunks: self.last_refreshed_chunks,
            refresh_count: self.refresh_count,
        });
    }

    fn reset_pie_state(&mut self) {
        self.cell_local_region.fill(NO_REGION);
        self.chunk_local_counts.fill(0);
        self.chunk_node_bases.fill(0);
        for portals in &mut self.east_portals {
            portals.clear();
        }
        for portals in &mut self.south_portals {
            portals.clear();
        }
        self.region_component.clear();
        self.total_regions = 0;
        self.component_count = 0;
        self.portal_edge_count = 0;
        self.last_refreshed_chunks = 0;
        self.refresh_count = 0;
        self.bfs_queue.clear();
        self.dsu_parent.clear();
        self.root_remap.clear();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(saved) = self.pie_snapshot.take() {
            self.cell_local_region = saved.cell_local_region;
            self.chunk_local_counts = saved.chunk_local_counts;
            self.chunk_node_bases = saved.chunk_node_bases;
            self.east_portals = saved.east_portals;
            self.south_portals = saved.south_portals;
            self.region_component = saved.region_component;
            self.total_regions = saved.total_regions;
            self.component_count = saved.component_count;
            self.portal_edge_count = saved.portal_edge_count;
            self.last_refreshed_chunks = saved.last_refreshed_chunks;
            self.refresh_count = saved.refresh_count;
            self.bfs_queue.clear();
            self.dsu_parent.clear();
            self.root_remap.clear();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(&self.deterministic_hash());
        hasher.update(&(self.last_refreshed_chunks as u64).to_le_bytes());
        hasher.update(&self.refresh_count.to_le_bytes());
        *hasher.finalize().as_bytes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_zero_chunk_size() {
        let Ok(grid) = FlowFieldGrid::new(8, 8, Vec2::ZERO, 1.0) else {
            return;
        };
        assert_eq!(
            HierarchicalRegionGraph::from_grid(&grid, 0).err(),
            Some(RegionGraphError::InvalidChunkSize(0))
        );
    }

    #[test]
    fn local_dirty_refresh_matches_full_rebuild_bit_for_bit() {
        let Ok(mut grid) = FlowFieldGrid::new(32, 32, Vec2::ZERO, 1.0) else {
            return;
        };
        let Ok(mut graph) = HierarchicalRegionGraph::from_grid(&grid, 8) else {
            return;
        };
        assert_eq!(graph.component_count(), 1);
        assert!(graph.are_connected(GridCoord::new(2, 2), GridCoord::new(29, 29)));

        // 用完整竖墙将左右两半割裂。
        grid.apply_dynamic_obstacle_rect(GridCoord::new(15, 0), GridCoord::new(15, 31), true);
        let refreshed = graph.refresh_from_grid_dirty(&grid).unwrap_or(false);
        assert!(refreshed);
        assert_eq!(graph.component_count(), 2);
        assert!(!graph.are_connected(GridCoord::new(2, 2), GridCoord::new(29, 29)));

        let Ok(fresh) = HierarchicalRegionGraph::from_grid(&grid, 8) else {
            return;
        };
        assert_eq!(graph.deterministic_hash(), fresh.deterministic_hash());

        // 在墙中打开 1 格通道，仅刷新局部脏区即重连。
        grid.apply_dynamic_obstacle_rect(GridCoord::new(15, 16), GridCoord::new(15, 16), false);
        let _ = graph
            .refresh_dirty_region(&grid, DirtyRegion::single(GridCoord::new(15, 16)))
            .unwrap_or(0);
        assert_eq!(graph.last_refreshed_chunks(), 1);
        assert_eq!(graph.component_count(), 1);
        assert!(graph.are_connected(GridCoord::new(2, 2), GridCoord::new(29, 29)));

        let Ok(fresh_reconnected) = HierarchicalRegionGraph::from_grid(&grid, 8) else {
            return;
        };
        assert_eq!(
            graph.deterministic_hash(),
            fresh_reconnected.deterministic_hash()
        );
    }
}
