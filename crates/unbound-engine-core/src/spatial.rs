//! 二维/三维确定性空间哈希网格、批量圆碰撞分离与轻量投射物命中检测。

use std::collections::BTreeMap;

use crate::math::{Vec2, Vec3};

#[inline]
fn aabb_contains_2d(pos: Vec2, min: Vec2, max: Vec2) -> bool {
    pos.x >= min.x && pos.x <= max.x && pos.y >= min.y && pos.y <= max.y
}

#[inline]
fn aabb_contains_3d(pos: Vec3, min: Vec3, max: Vec3) -> bool {
    pos.x >= min.x
        && pos.x <= max.x
        && pos.y >= min.y
        && pos.y <= max.y
        && pos.z >= min.z
        && pos.z <= max.z
}

/// 参与二维空间查询与圆碰撞分离的轻量实体条目。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CircleBody {
    /// 逻辑实体或对象 ID。
    pub id: u64,
    /// 水平面中心坐标。
    pub position: Vec2,
    /// 碰撞半径。
    pub radius: f32,
}

/// 二维均匀网格空间索引（零 `HashMap`，面向同屏大群实体确定性近邻查询优化）。
///
/// 内部使用有序 `BTreeMap` 按固定格子边长分桶；查询按 `(gx, gy)` 坐标有序遍历，
/// 当插入顺序确定时，查询结果顺序也保持 100% 确定性。
#[derive(Debug)]
pub struct SpatialHashGrid {
    cell_size: f32,
    inv_cell_size: f32,
    buckets: BTreeMap<(i32, i32), Vec<(u64, Vec2)>>,
    separation_offsets: Vec<Vec2>,
}

/// Semantic 2D alias for [`SpatialHashGrid`].
pub type SpatialHashGrid2D = SpatialHashGrid;

impl SpatialHashGrid {
    /// 创建指定网格单元边长的空间索引。
    #[must_use]
    pub fn new(cell_size: f32) -> Self {
        let safe_size = if cell_size.is_finite() && cell_size > 0.0 {
            cell_size
        } else {
            2.0
        };
        Self {
            cell_size: safe_size,
            inv_cell_size: safe_size.recip(),
            buckets: BTreeMap::new(),
            separation_offsets: Vec::new(),
        }
    }

    /// 返回网格单元边长。
    #[must_use]
    pub const fn cell_size(&self) -> f32 {
        self.cell_size
    }

    /// 返回当前已分配的网格桶数量（供内存膨胀监控与测试断言使用）。
    #[must_use]
    pub fn bucket_count(&self) -> usize {
        self.buckets.len()
    }

    /// 清空当前帧全部桶数据并回收上一帧已空闲的空桶。
    ///
    /// 采用两代保留策略：本帧活跃过的桶会被原地清空并保留容量（维持稳态热路径零分配），
    /// 连续一帧未被重新填充的空桶会在下次 `clear()` 时被自动裁剪释放，防止长局大范围游走导致内存膨胀。
    pub fn clear(&mut self) {
        self.buckets.retain(|_, bucket| {
            if bucket.is_empty() {
                false
            } else {
                bucket.clear();
                true
            }
        });
    }

    /// 立即裁剪当前全部空桶（适用于场景切换或 PIE 退出后的彻底内存回收）。
    pub fn prune_empty_buckets(&mut self) {
        self.buckets.retain(|_, bucket| !bucket.is_empty());
    }

    /// 插入一个实体到其中心所在网格单元。
    pub fn insert(&mut self, id: u64, position: Vec2) {
        let key = self.cell_key(position);
        self.buckets.entry(key).or_default().push((id, position));
    }

    /// 查询覆盖指定圆形区域的候选实体 ID 列表（粗筛结果，调用方需再做精确距离判断）。
    pub fn query_radius(&self, center: Vec2, radius: f32, out: &mut Vec<u64>) {
        out.clear();
        let safe_radius = radius.max(0.0);
        let min_key = self.cell_key(Vec2::new(center.x - safe_radius, center.y - safe_radius));
        let max_key = self.cell_key(Vec2::new(center.x + safe_radius, center.y + safe_radius));

        for gx in min_key.0..=max_key.0 {
            for gy in min_key.1..=max_key.1 {
                if let Some(bucket) = self.buckets.get(&(gx, gy)) {
                    out.extend(bucket.iter().map(|&(id, _)| id));
                }
            }
        }
    }

    /// Queries all entity IDs within `radius` of `center`, writing sorted,
    /// deduplicated IDs into `out` with zero extra heap allocations in steady state.
    pub fn query_radius_into(&self, center: Vec2, radius: f32, out: &mut Vec<u64>) {
        out.clear();
        if self.buckets.is_empty() || !center.is_finite() || !radius.is_finite() || radius < 0.0 {
            return;
        }
        let radius_sq = radius * radius;
        let min_key = self.cell_key(Vec2::new(
            (center.x - radius).next_down(),
            (center.y - radius).next_down(),
        ));
        let max_key = self.cell_key(Vec2::new(
            (center.x + radius).next_up(),
            (center.y + radius).next_up(),
        ));

        let span_x = i64::from(max_key.0) - i64::from(min_key.0) + 1;
        let span_y = i64::from(max_key.1) - i64::from(min_key.1) + 1;
        if span_x.saturating_mul(span_y) > self.buckets.len() as i64 {
            for bucket in self.buckets.values() {
                for &(id, pos) in bucket {
                    if pos.distance_squared(center) <= radius_sq {
                        out.push(id);
                    }
                }
            }
        } else {
            for gx in min_key.0..=max_key.0 {
                for gy in min_key.1..=max_key.1 {
                    if let Some(bucket) = self.buckets.get(&(gx, gy)) {
                        for &(id, pos) in bucket {
                            if pos.distance_squared(center) <= radius_sq {
                                out.push(id);
                            }
                        }
                    }
                }
            }
        }

        out.sort_unstable();
        out.dedup();
    }

    /// Queries all entity IDs within the inclusive 2D AABB `[min, max]`, writing
    /// sorted, deduplicated IDs into `out` with zero extra heap allocations in steady state.
    pub fn query_aabb_into(&self, min: Vec2, max: Vec2, out: &mut Vec<u64>) {
        out.clear();
        if self.buckets.is_empty()
            || !min.is_finite()
            || !max.is_finite()
            || min.x > max.x
            || min.y > max.y
        {
            return;
        }
        let min_key = self.cell_key(min);
        let max_key = self.cell_key(max);

        let span_x = i64::from(max_key.0) - i64::from(min_key.0) + 1;
        let span_y = i64::from(max_key.1) - i64::from(min_key.1) + 1;
        if span_x.saturating_mul(span_y) > self.buckets.len() as i64 {
            for bucket in self.buckets.values() {
                for &(id, pos) in bucket {
                    if aabb_contains_2d(pos, min, max) {
                        out.push(id);
                    }
                }
            }
        } else {
            for gx in min_key.0..=max_key.0 {
                for gy in min_key.1..=max_key.1 {
                    if let Some(bucket) = self.buckets.get(&(gx, gy)) {
                        for &(id, pos) in bucket {
                            if aabb_contains_2d(pos, min, max) {
                                out.push(id);
                            }
                        }
                    }
                }
            }
        }

        out.sort_unstable();
        out.dedup();
    }

    fn cell_key(&self, pos: Vec2) -> (i32, i32) {
        let gx = (pos.x * self.inv_cell_size).floor() as i32;
        let gy = (pos.y * self.inv_cell_size).floor() as i32;
        (gx, gy)
    }
}

/// 三维均匀网格空间索引（零 `HashMap`，适用于带高度差的投射物、空中粒子或 3D 体积查询）。
#[derive(Debug)]
pub struct SpatialHashGrid3D {
    cell_size: f32,
    inv_cell_size: f32,
    buckets: BTreeMap<(i32, i32, i32), Vec<(u64, Vec3)>>,
}

impl SpatialHashGrid3D {
    /// 创建指定网格单元边长的三维空间索引。
    #[must_use]
    pub fn new(cell_size: f32) -> Self {
        let safe_size = if cell_size.is_finite() && cell_size > 0.0 {
            cell_size
        } else {
            2.0
        };
        Self {
            cell_size: safe_size,
            inv_cell_size: safe_size.recip(),
            buckets: BTreeMap::new(),
        }
    }

    /// 返回网格单元边长。
    #[must_use]
    pub const fn cell_size(&self) -> f32 {
        self.cell_size
    }

    /// 返回当前已分配的三维体素桶数量。
    #[must_use]
    pub fn bucket_count(&self) -> usize {
        self.buckets.len()
    }

    /// 清空当前帧全部桶数据并回收上一帧已空闲的空桶，避免长期运行内存膨胀。
    pub fn clear(&mut self) {
        self.buckets.retain(|_, bucket| {
            if bucket.is_empty() {
                false
            } else {
                bucket.clear();
                true
            }
        });
    }

    /// 立即裁剪当前全部空桶。
    pub fn prune_empty_buckets(&mut self) {
        self.buckets.retain(|_, bucket| !bucket.is_empty());
    }

    /// 插入一个三维实体到其中心所在体素单元。
    pub fn insert(&mut self, id: u64, position: Vec3) {
        let key = self.cell_key(position);
        self.buckets.entry(key).or_default().push((id, position));
    }

    /// 查询覆盖指定球形区域的候选实体 ID 列表（按体素坐标有序输出，保持确定性）。
    pub fn query_sphere(&self, center: Vec3, radius: f32, out: &mut Vec<u64>) {
        out.clear();
        let safe_radius = radius.max(0.0);
        let min_key = self.cell_key(Vec3::new(
            center.x - safe_radius,
            center.y - safe_radius,
            center.z - safe_radius,
        ));
        let max_key = self.cell_key(Vec3::new(
            center.x + safe_radius,
            center.y + safe_radius,
            center.z + safe_radius,
        ));

        for gx in min_key.0..=max_key.0 {
            for gy in min_key.1..=max_key.1 {
                for gz in min_key.2..=max_key.2 {
                    if let Some(bucket) = self.buckets.get(&(gx, gy, gz)) {
                        out.extend(bucket.iter().map(|&(id, _)| id));
                    }
                }
            }
        }
    }

    /// Queries all entity IDs within `radius` of `center`, writing sorted,
    /// deduplicated IDs into `out` with zero extra heap allocations in steady state.
    pub fn query_radius_into(&self, center: Vec3, radius: f32, out: &mut Vec<u64>) {
        out.clear();
        if self.buckets.is_empty() || !center.is_finite() || !radius.is_finite() || radius < 0.0 {
            return;
        }
        let radius_sq = radius * radius;
        let min_key = self.cell_key(Vec3::new(
            (center.x - radius).next_down(),
            (center.y - radius).next_down(),
            (center.z - radius).next_down(),
        ));
        let max_key = self.cell_key(Vec3::new(
            (center.x + radius).next_up(),
            (center.y + radius).next_up(),
            (center.z + radius).next_up(),
        ));

        let span_x = i64::from(max_key.0) - i64::from(min_key.0) + 1;
        let span_y = i64::from(max_key.1) - i64::from(min_key.1) + 1;
        let span_z = i64::from(max_key.2) - i64::from(min_key.2) + 1;
        if span_x.saturating_mul(span_y).saturating_mul(span_z) > self.buckets.len() as i64 {
            for bucket in self.buckets.values() {
                for &(id, pos) in bucket {
                    if pos.distance_squared(center) <= radius_sq {
                        out.push(id);
                    }
                }
            }
        } else {
            for gx in min_key.0..=max_key.0 {
                for gy in min_key.1..=max_key.1 {
                    for gz in min_key.2..=max_key.2 {
                        if let Some(bucket) = self.buckets.get(&(gx, gy, gz)) {
                            for &(id, pos) in bucket {
                                if pos.distance_squared(center) <= radius_sq {
                                    out.push(id);
                                }
                            }
                        }
                    }
                }
            }
        }

        out.sort_unstable();
        out.dedup();
    }

    /// Queries all entity IDs within the inclusive 3D AABB `[min, max]`, writing
    /// sorted, deduplicated IDs into `out` with zero extra heap allocations in steady state.
    pub fn query_aabb_into(&self, min: Vec3, max: Vec3, out: &mut Vec<u64>) {
        out.clear();
        if self.buckets.is_empty()
            || !min.is_finite()
            || !max.is_finite()
            || min.x > max.x
            || min.y > max.y
            || min.z > max.z
        {
            return;
        }
        let min_key = self.cell_key(min);
        let max_key = self.cell_key(max);

        let span_x = i64::from(max_key.0) - i64::from(min_key.0) + 1;
        let span_y = i64::from(max_key.1) - i64::from(min_key.1) + 1;
        let span_z = i64::from(max_key.2) - i64::from(min_key.2) + 1;
        if span_x.saturating_mul(span_y).saturating_mul(span_z) > self.buckets.len() as i64 {
            for bucket in self.buckets.values() {
                for &(id, pos) in bucket {
                    if aabb_contains_3d(pos, min, max) {
                        out.push(id);
                    }
                }
            }
        } else {
            for gx in min_key.0..=max_key.0 {
                for gy in min_key.1..=max_key.1 {
                    for gz in min_key.2..=max_key.2 {
                        if let Some(bucket) = self.buckets.get(&(gx, gy, gz)) {
                            for &(id, pos) in bucket {
                                if aabb_contains_3d(pos, min, max) {
                                    out.push(id);
                                }
                            }
                        }
                    }
                }
            }
        }

        out.sort_unstable();
        out.dedup();
    }

    fn cell_key(&self, pos: Vec3) -> (i32, i32, i32) {
        let gx = (pos.x * self.inv_cell_size).floor() as i32;
        let gy = (pos.y * self.inv_cell_size).floor() as i32;
        let gz = (pos.z * self.inv_cell_size).floor() as i32;
        (gx, gy, gz)
    }
}

/// 计算两个圆发生重叠时应当施加的对称分离位移向量（返回 `Some(push_a)` 表示 `a` 需移动量，`b` 取反）。
///
/// 若两圆未重叠，返回 `None`。当中心完全重合时沿 `+X` 方向推开避免零向量停滞。
#[must_use]
pub fn resolve_circle_overlap(a: CircleBody, b: CircleBody) -> Option<Vec2> {
    let min_dist = a.radius.max(0.0) + b.radius.max(0.0);
    let delta = a.position - b.position;
    let dist_sq = delta.length_squared();
    if dist_sq >= min_dist * min_dist {
        return None;
    }

    if dist_sq <= 1e-10 {
        return Some(Vec2::new(min_dist * 0.5, 0.0));
    }

    let dist = dist_sq.sqrt();
    let overlap = (min_dist - dist) * 0.5;
    Some(delta * (overlap / dist))
}

/// 轻量投射物扫掠线段与目标圆的命中检测（防高速投射物隧穿）。
///
/// 判断线段 `start -> end` 与中心 `target_center`、总碰撞半径 `combined_radius`
/// 的圆是否相交，命中时返回最近点在线段上的归一化参数 `t`（`0.0..=1.0`）。
#[must_use]
pub fn segment_circle_hit(
    start: Vec2,
    end: Vec2,
    target_center: Vec2,
    combined_radius: f32,
) -> Option<f32> {
    let safe_radius = combined_radius.max(0.0);
    let seg = end - start;
    let seg_len_sq = seg.length_squared();
    let t = if seg_len_sq <= 1e-10 {
        0.0
    } else {
        ((target_center - start).dot(seg) / seg_len_sq).clamp(0.0, 1.0)
    };
    let closest = start + seg * t;
    if closest.distance_squared(target_center) <= safe_radius * safe_radius {
        Some(t)
    } else {
        None
    }
}

/// 借助二维空间索引与调用方显式提供的可复用缓冲执行一轮确定性批量分离推挤求解。
///
/// `query_scratch` 与 `offsets_scratch` 均由调用方跨帧复用，稳态热路径零堆分配；
/// `max_radius` 为最大实体半径。
pub fn solve_circle_separations_with_scratch(
    bodies: &mut [CircleBody],
    grid: &mut SpatialHashGrid,
    query_scratch: &mut Vec<u64>,
    offsets_scratch: &mut Vec<Vec2>,
    max_radius: f32,
    relaxation: f32,
) {
    if bodies.len() < 2 {
        offsets_scratch.clear();
        return;
    }

    grid.clear();
    for (idx, body) in bodies.iter().enumerate() {
        grid.insert(idx as u64, body.position);
    }

    let factor = relaxation.clamp(0.05, 1.0);
    let query_pad = max_radius.max(0.1);
    offsets_scratch.clear();
    offsets_scratch.resize(bodies.len(), Vec2::ZERO);

    for i in 0..bodies.len() {
        let a = bodies[i];
        grid.query_radius(a.position, a.radius + query_pad, query_scratch);
        for &raw_j in query_scratch.iter() {
            let j = raw_j as usize;
            if j <= i || j >= bodies.len() {
                continue;
            }
            if let Some(push) = resolve_circle_overlap(a, bodies[j]) {
                let scaled = push * factor;
                offsets_scratch[i] += scaled;
                offsets_scratch[j] -= scaled;
            }
        }
    }

    for (body, &offset) in bodies.iter_mut().zip(offsets_scratch.iter()) {
        body.position += offset;
    }
}

/// 借助二维空间索引对一组圆刚体执行一轮确定性批量分离推挤求解。
///
/// 内部复用 `grid` 持有的偏移缓冲与调用方传入的 `scratch`，稳态热路径零堆分配；
/// `max_radius` 为最大实体半径。
pub fn solve_circle_separations(
    bodies: &mut [CircleBody],
    grid: &mut SpatialHashGrid,
    scratch: &mut Vec<u64>,
    max_radius: f32,
    relaxation: f32,
) {
    let mut offsets = std::mem::take(&mut grid.separation_offsets);
    solve_circle_separations_with_scratch(
        bodies,
        grid,
        scratch,
        &mut offsets,
        max_radius,
        relaxation,
    );
    grid.separation_offsets = offsets;
}

#[cfg(test)]
mod tests {
    use super::{
        CircleBody, SpatialHashGrid, SpatialHashGrid2D, SpatialHashGrid3D, resolve_circle_overlap,
        segment_circle_hit, solve_circle_separations, solve_circle_separations_with_scratch,
    };
    use crate::math::{Vec2, Vec3};

    #[test]
    fn spatial_hash_grid_finds_nearby_entities() {
        let mut grid = SpatialHashGrid::new(2.0);
        grid.insert(1, Vec2::new(0.2, 0.2));
        grid.insert(2, Vec2::new(1.5, 0.5));
        grid.insert(3, Vec2::new(20.0, 20.0));

        let mut hits = Vec::new();
        grid.query_radius(Vec2::new(0.5, 0.5), 1.5, &mut hits);
        assert!(hits.contains(&1));
        assert!(hits.contains(&2));
        assert!(!hits.contains(&3));
    }

    #[test]
    fn spatial_hash_grid_3d_finds_nearby_entities() {
        let mut grid = SpatialHashGrid3D::new(2.0);
        grid.insert(10, Vec3::new(0.5, 1.0, 0.5));
        grid.insert(20, Vec3::new(1.2, 1.5, 0.8));
        grid.insert(30, Vec3::new(12.0, 8.0, 12.0));

        let mut hits = Vec::new();
        grid.query_sphere(Vec3::new(0.8, 1.2, 0.6), 1.5, &mut hits);
        assert!(hits.contains(&10));
        assert!(hits.contains(&20));
        assert!(!hits.contains(&30));
    }

    #[test]
    fn spatial_hash_grids_query_into_sorts_and_deduplicates_exact_hits() {
        let mut grid2d = SpatialHashGrid2D::new(2.0);
        grid2d.insert(30, Vec2::new(0.0, 0.0));
        grid2d.insert(10, Vec2::new(1.0, 0.0));
        grid2d.insert(10, Vec2::new(0.5, 0.5));
        grid2d.insert(20, Vec2::new(1.9, 1.9));

        let mut out = Vec::new();
        grid2d.query_radius_into(Vec2::ZERO, 1.2, &mut out);
        assert_eq!(out, vec![10, 30]);

        grid2d.query_aabb_into(Vec2::new(0.0, 0.0), Vec2::new(1.0, 1.0), &mut out);
        assert_eq!(out, vec![10, 30]);

        let mut grid3d = SpatialHashGrid3D::new(2.0);
        grid3d.insert(9, Vec3::new(0.0, 0.0, 0.0));
        grid3d.insert(3, Vec3::new(0.5, 0.5, 0.5));
        grid3d.insert(3, Vec3::new(-0.5, 0.0, 0.0));
        grid3d.insert(7, Vec3::new(1.9, 1.9, 1.9));

        grid3d.query_radius_into(Vec3::ZERO, 1.0, &mut out);
        assert_eq!(out, vec![3, 9]);

        grid3d.query_aabb_into(
            Vec3::new(-1.0, -1.0, -1.0),
            Vec3::new(1.0, 1.0, 1.0),
            &mut out,
        );
        assert_eq!(out, vec![3, 9]);
    }

    #[test]
    fn spatial_grids_reclaim_empty_buckets_across_frames() {
        let mut grid2d = SpatialHashGrid::new(2.0);
        for step in 0..50_i32 {
            grid2d.clear();
            grid2d.insert(step as u64, Vec2::new(step as f32 * 10.0, 0.0));
            assert!(grid2d.bucket_count() <= 2);
        }
        grid2d.clear();
        grid2d.clear();
        assert_eq!(grid2d.bucket_count(), 0);

        let mut grid3d = SpatialHashGrid3D::new(2.0);
        for step in 0..50_i32 {
            grid3d.clear();
            grid3d.insert(step as u64, Vec3::new(step as f32 * 10.0, 0.0, 0.0));
            assert!(grid3d.bucket_count() <= 2);
        }
        grid3d.clear();
        grid3d.prune_empty_buckets();
        assert_eq!(grid3d.bucket_count(), 0);
    }

    #[test]
    fn circle_overlap_returns_symmetric_separation_or_none() {
        let a = CircleBody {
            id: 1,
            position: Vec2::new(0.0, 0.0),
            radius: 1.0,
        };
        let b = CircleBody {
            id: 2,
            position: Vec2::new(1.0, 0.0),
            radius: 1.0,
        };
        let push = resolve_circle_overlap(a, b);
        assert_eq!(push, Some(Vec2::new(-0.5, 0.0)));

        let far = CircleBody {
            id: 3,
            position: Vec2::new(5.0, 0.0),
            radius: 1.0,
        };
        assert_eq!(resolve_circle_overlap(a, far), None);
    }

    #[test]
    fn segment_circle_hit_detects_swept_projectile() {
        let hit = segment_circle_hit(
            Vec2::new(0.0, 0.0),
            Vec2::new(10.0, 0.0),
            Vec2::new(5.0, 0.4),
            0.5,
        );
        assert!(hit.is_some());

        let miss = segment_circle_hit(
            Vec2::new(0.0, 0.0),
            Vec2::new(10.0, 0.0),
            Vec2::new(5.0, 2.0),
            0.5,
        );
        assert!(miss.is_none());
    }

    #[test]
    fn solve_circle_separations_pushes_overlapping_crowd_apart() {
        let mut bodies: Vec<CircleBody> = (0..220)
            .map(|i| CircleBody {
                id: i as u64,
                position: Vec2::new((i % 15) as f32 * 0.4, (i / 15) as f32 * 0.4),
                radius: 0.45,
            })
            .collect();
        let mut bodies_b = bodies.clone();
        let mut grid = SpatialHashGrid::new(2.0);
        let mut scratch = Vec::new();
        let initial_min_dist = bodies[0].position.distance(bodies[1].position);
        solve_circle_separations(&mut bodies, &mut grid, &mut scratch, 0.5, 0.8);
        let after_dist = bodies[0].position.distance(bodies[1].position);
        assert!(after_dist > initial_min_dist);

        let mut grid_b = SpatialHashGrid::new(2.0);
        let mut scratch_b = Vec::new();
        let mut offsets_b = Vec::new();
        solve_circle_separations_with_scratch(
            &mut bodies_b,
            &mut grid_b,
            &mut scratch_b,
            &mut offsets_b,
            0.5,
            0.8,
        );
        assert_eq!(bodies, bodies_b);
    }
}
