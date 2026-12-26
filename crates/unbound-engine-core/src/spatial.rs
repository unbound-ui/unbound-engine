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

#[inline]
fn hash_cell_2d(gx: i32, gy: i32) -> usize {
    let x = u64::from(gx as u32).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    let y = u64::from(gy as u32).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    let mut h = x ^ y.rotate_left(32);
    h ^= h >> 30;
    h = h.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    h ^= h >> 27;
    h as usize
}

#[inline]
fn hash_cell_3d(gx: i32, gy: i32, gz: i32) -> usize {
    let x = u64::from(gx as u32).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    let y = u64::from(gy as u32).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    let z = u64::from(gz as u32).wrapping_mul(0x94D0_49BB_1331_11EB);
    let mut h = x ^ y.rotate_left(21) ^ z.rotate_left(42);
    h ^= h >> 30;
    h = h.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    h ^= h >> 27;
    h as usize
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CircleBody {
    pub id: u64,
    pub position: Vec2,
    pub radius: f32,
}

#[derive(Debug, Clone)]
struct BucketSlot2D {
    key: (i32, i32),
    stamp: u32,
    items: Vec<(u64, Vec2)>,
}

impl Default for BucketSlot2D {
    fn default() -> Self {
        Self {
            key: (0, 0),
            stamp: 0,
            items: Vec::new(),
        }
    }
}

#[derive(Debug)]
pub struct SpatialHashGrid {
    cell_size: f32,
    inv_cell_size: f32,
    slots: Vec<BucketSlot2D>,
    active_slots: Vec<usize>,
    generation: u32,
    separation_offsets: Vec<Vec2>,
}

pub type SpatialHashGrid2D = SpatialHashGrid;

impl SpatialHashGrid {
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
            slots: Vec::new(),
            active_slots: Vec::new(),
            generation: 1,
            separation_offsets: Vec::new(),
        }
    }

    #[must_use]
    pub const fn cell_size(&self) -> f32 {
        self.cell_size
    }

    #[must_use]
    pub fn bucket_count(&self) -> usize {
        self.active_slots.len()
    }

    pub fn clear(&mut self) {
        self.active_slots.clear();
        if self.generation == u32::MAX {
            for slot in &mut self.slots {
                slot.stamp = 0;
            }
            self.generation = 1;
        } else {
            self.generation = self.generation.wrapping_add(1);
        }
    }

    pub fn prune_empty_buckets(&mut self) {
        if self.active_slots.is_empty() {
            self.slots.clear();
            self.slots.shrink_to_fit();
            return;
        }
        let gen_id = self.generation;
        for slot in &mut self.slots {
            if slot.stamp != gen_id && slot.items.capacity() > 0 {
                slot.items = Vec::new();
            }
        }
    }

    fn grow(&mut self) {
        let new_cap = if self.slots.is_empty() {
            64
        } else {
            self.slots.len() * 2
        };
        let mut new_slots = vec![BucketSlot2D::default(); new_cap];
        let mask = new_cap - 1;
        let gen_id = self.generation;
        for slot_idx in &mut self.active_slots {
            let old_slot = &mut self.slots[*slot_idx];
            let key = old_slot.key;
            let items = std::mem::take(&mut old_slot.items);
            let mut pos = hash_cell_2d(key.0, key.1) & mask;
            while new_slots[pos].stamp == gen_id {
                pos = (pos + 1) & mask;
            }
            new_slots[pos].key = key;
            new_slots[pos].stamp = gen_id;
            new_slots[pos].items = items;
            *slot_idx = pos;
        }
        self.slots = new_slots;
    }

    #[inline]
    fn get_bucket(&self, key: (i32, i32)) -> Option<&[(u64, Vec2)]> {
        if self.active_slots.is_empty() || self.slots.is_empty() {
            return None;
        }
        let mask = self.slots.len() - 1;
        let gen_id = self.generation;
        let mut pos = hash_cell_2d(key.0, key.1) & mask;
        loop {
            let slot = &self.slots[pos];
            if slot.stamp != gen_id {
                return None;
            }
            if slot.key == key {
                return Some(slot.items.as_slice());
            }
            pos = (pos + 1) & mask;
        }
    }

    pub fn insert(&mut self, id: u64, position: Vec2) {
        let key = self.cell_key(position);
        if self.slots.is_empty() || (self.active_slots.len() + 1) * 2 > self.slots.len() {
            self.grow();
        }
        let mask = self.slots.len() - 1;
        let gen_id = self.generation;
        let mut pos = hash_cell_2d(key.0, key.1) & mask;
        loop {
            let slot = &mut self.slots[pos];
            if slot.stamp != gen_id {
                slot.key = key;
                slot.stamp = gen_id;
                slot.items.clear();
                slot.items.push((id, position));
                self.active_slots.push(pos);
                return;
            }
            if slot.key == key {
                slot.items.push((id, position));
                return;
            }
            pos = (pos + 1) & mask;
        }
    }

    pub fn query_radius(&self, center: Vec2, radius: f32, out: &mut Vec<u64>) {
        out.clear();
        if self.active_slots.is_empty() {
            return;
        }
        let safe_radius = radius.max(0.0);
        let min_key = self.cell_key(Vec2::new(center.x - safe_radius, center.y - safe_radius));
        let max_key = self.cell_key(Vec2::new(center.x + safe_radius, center.y + safe_radius));

        for gx in min_key.0..=max_key.0 {
            for gy in min_key.1..=max_key.1 {
                if let Some(bucket) = self.get_bucket((gx, gy)) {
                    out.extend(bucket.iter().map(|&(id, _)| id));
                }
            }
        }
    }

    pub fn query_radius_into(&self, center: Vec2, radius: f32, out: &mut Vec<u64>) {
        out.clear();
        if self.active_slots.is_empty()
            || !center.is_finite()
            || !radius.is_finite()
            || radius < 0.0
        {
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
        if span_x.saturating_mul(span_y) > self.active_slots.len() as i64 {
            for &slot_idx in &self.active_slots {
                for &(id, pos) in &self.slots[slot_idx].items {
                    if pos.distance_squared(center) <= radius_sq {
                        out.push(id);
                    }
                }
            }
        } else {
            for gx in min_key.0..=max_key.0 {
                for gy in min_key.1..=max_key.1 {
                    if let Some(bucket) = self.get_bucket((gx, gy)) {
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

    pub fn query_aabb_into(&self, min: Vec2, max: Vec2, out: &mut Vec<u64>) {
        out.clear();
        if self.active_slots.is_empty()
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
        if span_x.saturating_mul(span_y) > self.active_slots.len() as i64 {
            for &slot_idx in &self.active_slots {
                for &(id, pos) in &self.slots[slot_idx].items {
                    if aabb_contains_2d(pos, min, max) {
                        out.push(id);
                    }
                }
            }
        } else {
            for gx in min_key.0..=max_key.0 {
                for gy in min_key.1..=max_key.1 {
                    if let Some(bucket) = self.get_bucket((gx, gy)) {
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

#[derive(Debug, Clone)]
struct BucketSlot3D {
    key: (i32, i32, i32),
    stamp: u32,
    items: Vec<(u64, Vec3)>,
}

impl Default for BucketSlot3D {
    fn default() -> Self {
        Self {
            key: (0, 0, 0),
            stamp: 0,
            items: Vec::new(),
        }
    }
}

#[derive(Debug)]
pub struct SpatialHashGrid3D {
    cell_size: f32,
    inv_cell_size: f32,
    slots: Vec<BucketSlot3D>,
    active_slots: Vec<usize>,
    generation: u32,
}

impl SpatialHashGrid3D {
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
            slots: Vec::new(),
            active_slots: Vec::new(),
            generation: 1,
        }
    }

    #[must_use]
    pub const fn cell_size(&self) -> f32 {
        self.cell_size
    }

    #[must_use]
    pub fn bucket_count(&self) -> usize {
        self.active_slots.len()
    }

    pub fn clear(&mut self) {
        self.active_slots.clear();
        if self.generation == u32::MAX {
            for slot in &mut self.slots {
                slot.stamp = 0;
            }
            self.generation = 1;
        } else {
            self.generation = self.generation.wrapping_add(1);
        }
    }

    pub fn prune_empty_buckets(&mut self) {
        if self.active_slots.is_empty() {
            self.slots.clear();
            self.slots.shrink_to_fit();
            return;
        }
        let gen_id = self.generation;
        for slot in &mut self.slots {
            if slot.stamp != gen_id && slot.items.capacity() > 0 {
                slot.items = Vec::new();
            }
        }
    }

    fn grow(&mut self) {
        let new_cap = if self.slots.is_empty() {
            64
        } else {
            self.slots.len() * 2
        };
        let mut new_slots = vec![BucketSlot3D::default(); new_cap];
        let mask = new_cap - 1;
        let gen_id = self.generation;
        for slot_idx in &mut self.active_slots {
            let old_slot = &mut self.slots[*slot_idx];
            let key = old_slot.key;
            let items = std::mem::take(&mut old_slot.items);
            let mut pos = hash_cell_3d(key.0, key.1, key.2) & mask;
            while new_slots[pos].stamp == gen_id {
                pos = (pos + 1) & mask;
            }
            new_slots[pos].key = key;
            new_slots[pos].stamp = gen_id;
            new_slots[pos].items = items;
            *slot_idx = pos;
        }
        self.slots = new_slots;
    }

    #[inline]
    fn get_bucket(&self, key: (i32, i32, i32)) -> Option<&[(u64, Vec3)]> {
        if self.active_slots.is_empty() || self.slots.is_empty() {
            return None;
        }
        let mask = self.slots.len() - 1;
        let gen_id = self.generation;
        let mut pos = hash_cell_3d(key.0, key.1, key.2) & mask;
        loop {
            let slot = &self.slots[pos];
            if slot.stamp != gen_id {
                return None;
            }
            if slot.key == key {
                return Some(slot.items.as_slice());
            }
            pos = (pos + 1) & mask;
        }
    }

    pub fn insert(&mut self, id: u64, position: Vec3) {
        let key = self.cell_key(position);
        if self.slots.is_empty() || (self.active_slots.len() + 1) * 2 > self.slots.len() {
            self.grow();
        }
        let mask = self.slots.len() - 1;
        let gen_id = self.generation;
        let mut pos = hash_cell_3d(key.0, key.1, key.2) & mask;
        loop {
            let slot = &mut self.slots[pos];
            if slot.stamp != gen_id {
                slot.key = key;
                slot.stamp = gen_id;
                slot.items.clear();
                slot.items.push((id, position));
                self.active_slots.push(pos);
                return;
            }
            if slot.key == key {
                slot.items.push((id, position));
                return;
            }
            pos = (pos + 1) & mask;
        }
    }

    pub fn query_sphere(&self, center: Vec3, radius: f32, out: &mut Vec<u64>) {
        out.clear();
        if self.active_slots.is_empty() {
            return;
        }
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
                    if let Some(bucket) = self.get_bucket((gx, gy, gz)) {
                        out.extend(bucket.iter().map(|&(id, _)| id));
                    }
                }
            }
        }
    }

    pub fn query_radius_into(&self, center: Vec3, radius: f32, out: &mut Vec<u64>) {
        out.clear();
        if self.active_slots.is_empty()
            || !center.is_finite()
            || !radius.is_finite()
            || radius < 0.0
        {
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
        if span_x.saturating_mul(span_y).saturating_mul(span_z) > self.active_slots.len() as i64 {
            for &slot_idx in &self.active_slots {
                for &(id, pos) in &self.slots[slot_idx].items {
                    if pos.distance_squared(center) <= radius_sq {
                        out.push(id);
                    }
                }
            }
        } else {
            for gx in min_key.0..=max_key.0 {
                for gy in min_key.1..=max_key.1 {
                    for gz in min_key.2..=max_key.2 {
                        if let Some(bucket) = self.get_bucket((gx, gy, gz)) {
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

    pub fn query_aabb_into(&self, min: Vec3, max: Vec3, out: &mut Vec<u64>) {
        out.clear();
        if self.active_slots.is_empty()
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
        if span_x.saturating_mul(span_y).saturating_mul(span_z) > self.active_slots.len() as i64 {
            for &slot_idx in &self.active_slots {
                for &(id, pos) in &self.slots[slot_idx].items {
                    if aabb_contains_3d(pos, min, max) {
                        out.push(id);
                    }
                }
            }
        } else {
            for gx in min_key.0..=max_key.0 {
                for gy in min_key.1..=max_key.1 {
                    for gz in min_key.2..=max_key.2 {
                        if let Some(bucket) = self.get_bucket((gx, gy, gz)) {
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

    #[test]
    fn flat_spatial_grids_handle_rehash_negative_coords_and_exact_queries() {
        let mut grid2d = SpatialHashGrid::new(2.0);
        let mut points2d = Vec::new();
        for idx in 0..320_i32 {
            let x = ((idx % 20) - 10) as f32 * 1.3;
            let y = ((idx / 20) - 8) as f32 * 1.3;
            points2d.push((idx as u64, Vec2::new(x, y)));
        }

        let mut out = Vec::new();
        for _frame in 0..5 {
            grid2d.clear();
            assert_eq!(grid2d.bucket_count(), 0);
            for &(id, pos) in &points2d {
                grid2d.insert(id, pos);
            }
            let center = Vec2::new(-3.2, 2.4);
            let radius = 4.5;
            grid2d.query_radius_into(center, radius, &mut out);
            let mut expected: Vec<u64> = points2d
                .iter()
                .filter(|&&(_, pos)| pos.distance_squared(center) <= radius * radius)
                .map(|&(id, _)| id)
                .collect();
            expected.sort_unstable();
            assert_eq!(out, expected);
        }

        let mut grid3d = SpatialHashGrid3D::new(2.0);
        let mut points3d = Vec::new();
        for idx in 0..216_i32 {
            let x = ((idx % 6) - 3) as f32 * 1.4;
            let y = (((idx / 6) % 6) - 3) as f32 * 1.4;
            let z = ((idx / 36) - 3) as f32 * 1.4;
            points3d.push((idx as u64, Vec3::new(x, y, z)));
        }
        for _frame in 0..3 {
            grid3d.clear();
            assert_eq!(grid3d.bucket_count(), 0);
            for &(id, pos) in &points3d {
                grid3d.insert(id, pos);
            }
            let center = Vec3::new(-0.5, 0.7, -1.1);
            let radius = 3.2;
            grid3d.query_radius_into(center, radius, &mut out);
            let mut expected: Vec<u64> = points3d
                .iter()
                .filter(|&&(_, pos)| pos.distance_squared(center) <= radius * radius)
                .map(|&(id, _)| id)
                .collect();
            expected.sort_unstable();
            assert_eq!(out, expected);
        }
    }
}
