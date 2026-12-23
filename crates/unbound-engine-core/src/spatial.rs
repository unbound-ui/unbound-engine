//! 二维空间哈希网格与圆碰撞分离计算（适用于水平面 XZ 群集实体）。

use std::collections::HashMap;

use crate::math::Vec2;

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

/// 均匀网格空间哈希索引。
#[derive(Debug)]
pub struct SpatialHashGrid {
    cell_size: f32,
    inv_cell_size: f32,
    buckets: HashMap<(i32, i32), Vec<u64>>,
}

impl SpatialHashGrid {
    /// 创建指定网格单元边长的空间哈希索引。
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
            buckets: HashMap::new(),
        }
    }

    /// 返回网格单元边长。
    #[must_use]
    pub const fn cell_size(&self) -> f32 {
        self.cell_size
    }

    /// 清空全部桶数据但保留哈希表容量。
    pub fn clear(&mut self) {
        for bucket in self.buckets.values_mut() {
            bucket.clear();
        }
    }

    /// 插入一个实体到其中心所在网格单元。
    pub fn insert(&mut self, id: u64, position: Vec2) {
        let key = self.cell_key(position);
        self.buckets.entry(key).or_default().push(id);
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
                    out.extend_from_slice(bucket);
                }
            }
        }
    }

    fn cell_key(&self, pos: Vec2) -> (i32, i32) {
        let gx = (pos.x * self.inv_cell_size).floor() as i32;
        let gy = (pos.y * self.inv_cell_size).floor() as i32;
        (gx, gy)
    }
}

/// 计算两个圆发生重叠时应当施加的对称分离位移向量（返回 `Some(push_a)` 表示 `a` 需移动量，`b` 取反）。
///
/// 若两圆未重叠，返回 `None`。当中心完全重合时沿 `+X` 方向推开避免零向量停滞。
#[must_use]
pub fn resolve_circle_overlap(a: CircleBody, b: CircleBody) -> Option<Vec2> {
    let min_dist = a.radius.max(0.0) + b.radius.max(0.0);
    let delta = a.position.sub(b.position);
    let dist_sq = delta.length_sq();
    if dist_sq >= min_dist * min_dist {
        return None;
    }

    if dist_sq <= 1e-10 {
        return Some(Vec2::new(min_dist * 0.5, 0.0));
    }

    let dist = dist_sq.sqrt();
    let overlap = (min_dist - dist) * 0.5;
    Some(delta.scale(overlap / dist))
}

#[cfg(test)]
mod tests {
    use super::{CircleBody, SpatialHashGrid, resolve_circle_overlap};
    use crate::math::Vec2;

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
}
