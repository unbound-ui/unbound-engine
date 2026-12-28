use std::fmt;
use std::ops::{BitAnd, BitAndAssign, BitOr, BitOrAssign, Not};

use unbound_engine_core::math::Vec2;
use unbound_engine_core::{PieParticipant, canonical_f32_bits};

use crate::flow_field::{DirtyRegion, FlowFieldGrid, GridCoord};

pub const MAX_NAV_AREAS: usize = 32;

pub const MAX_NAV_AREA_ID: u8 = 31;

pub const NAV_AREA_COST_IMPASSABLE: u16 = 0;

pub const NAV_AREA_COST_UNIT: u16 = 256;

pub const NAV_AREA_COST_MIN_WALKABLE: u16 = 1;

const MAX_AREA_GRID_CELLS: usize = 1_048_576;

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum NavAreaError {
    InvalidAreaId(u8),
    InvalidDimensions { width: u32, height: u32 },
    InvalidCellSize(f32),
    InvalidOrigin(Vec2),
    GridTooLarge { width: u32, height: u32 },
}

impl fmt::Display for NavAreaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::InvalidAreaId(id) => {
                write!(
                    f,
                    "invalid nav area id {id}; expected 0..={MAX_NAV_AREA_ID}"
                )
            }
            Self::InvalidDimensions { width, height } => {
                write!(f, "invalid nav area grid dimensions: {width}x{height}")
            }
            Self::InvalidCellSize(size) => {
                write!(f, "invalid nav area grid cell size: {size}")
            }
            Self::InvalidOrigin(origin) => {
                write!(
                    f,
                    "invalid nav area grid origin: ({}, {})",
                    origin.x, origin.y
                )
            }
            Self::GridTooLarge { width, height } => {
                write!(
                    f,
                    "nav area grid {width}x{height} exceeds maximum cell limit"
                )
            }
        }
    }
}

impl std::error::Error for NavAreaError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NavAreaId(u8);

impl NavAreaId {
    pub const DEFAULT: Self = Self(0);

    pub const fn try_new(id: u8) -> Option<Self> {
        if id <= MAX_NAV_AREA_ID {
            Some(Self(id))
        } else {
            None
        }
    }

    pub const fn new(id: u8) -> Result<Self, NavAreaError> {
        if id <= MAX_NAV_AREA_ID {
            Ok(Self(id))
        } else {
            Err(NavAreaError::InvalidAreaId(id))
        }
    }

    #[must_use]
    pub const fn raw(self) -> u8 {
        self.0
    }

    #[must_use]
    pub const fn index(self) -> usize {
        self.0 as usize
    }

    #[must_use]
    pub const fn mask(self) -> NavAreaMask {
        NavAreaMask(1_u32 << self.0)
    }
}

impl Default for NavAreaId {
    fn default() -> Self {
        Self::DEFAULT
    }
}

impl TryFrom<u8> for NavAreaId {
    type Error = NavAreaError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<NavAreaId> for u8 {
    fn from(value: NavAreaId) -> Self {
        value.0
    }
}

impl fmt::Display for NavAreaId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "NavAreaId({})", self.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct NavAreaMask(u32);

impl NavAreaMask {
    pub const NONE: Self = Self(0);
    pub const DEFAULT: Self = Self(1);
    pub const ALL: Self = Self(u32::MAX);

    #[must_use]
    pub const fn from_bits(bits: u32) -> Self {
        Self(bits)
    }

    #[must_use]
    pub const fn bits(self) -> u32 {
        self.0
    }

    #[must_use]
    pub const fn single(area: NavAreaId) -> Self {
        area.mask()
    }

    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    #[must_use]
    pub const fn contains(self, area: NavAreaId) -> bool {
        (self.0 & (1_u32 << area.0)) != 0
    }

    #[must_use]
    pub const fn with_area(self, area: NavAreaId) -> Self {
        Self(self.0 | (1_u32 << area.0))
    }

    #[must_use]
    pub const fn without_area(self, area: NavAreaId) -> Self {
        Self(self.0 & !(1_u32 << area.0))
    }

    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    #[must_use]
    pub const fn intersection(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    #[must_use]
    pub const fn difference(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }

    #[must_use]
    pub const fn intersects(self, other: Self) -> bool {
        (self.0 & other.0) != 0
    }

    #[must_use]
    pub const fn area_count(self) -> u32 {
        self.0.count_ones()
    }
}

impl Default for NavAreaMask {
    fn default() -> Self {
        Self::ALL
    }
}

impl BitOr for NavAreaMask {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self::Output {
        self.union(rhs)
    }
}

impl BitOrAssign for NavAreaMask {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

impl BitAnd for NavAreaMask {
    type Output = Self;

    fn bitand(self, rhs: Self) -> Self::Output {
        self.intersection(rhs)
    }
}

impl BitAndAssign for NavAreaMask {
    fn bitand_assign(&mut self, rhs: Self) {
        self.0 &= rhs.0;
    }
}

impl Not for NavAreaMask {
    type Output = Self;

    fn not(self) -> Self::Output {
        Self(!self.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NavAreaCostTable {
    weights: [u16; MAX_NAV_AREAS],
}

impl NavAreaCostTable {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            weights: [NAV_AREA_COST_UNIT; MAX_NAV_AREAS],
        }
    }

    #[must_use]
    pub const fn from_weights(weights: [u16; MAX_NAV_AREAS]) -> Self {
        Self { weights }
    }

    #[must_use]
    pub const fn weights(&self) -> &[u16; MAX_NAV_AREAS] {
        &self.weights
    }

    #[must_use]
    pub const fn weight(&self, area: NavAreaId) -> u16 {
        self.weights[area.index()]
    }

    #[must_use]
    pub const fn is_passable(&self, area: NavAreaId) -> bool {
        self.weights[area.index()] != NAV_AREA_COST_IMPASSABLE
    }

    pub fn set_weight(&mut self, area: NavAreaId, weight: u16) -> bool {
        let idx = area.index();
        if self.weights[idx] == weight {
            return false;
        }
        self.weights[idx] = weight;
        true
    }

    pub fn set_impassable(&mut self, area: NavAreaId) -> bool {
        self.set_weight(area, NAV_AREA_COST_IMPASSABLE)
    }

    pub fn add_weight_saturating(&mut self, area: NavAreaId, delta: u16) -> u16 {
        let idx = area.index();
        let next = self.weights[idx].saturating_add(delta);
        self.weights[idx] = next;
        next
    }

    pub fn sub_weight_saturating(&mut self, area: NavAreaId, delta: u16) -> u16 {
        let idx = area.index();
        let next = self.weights[idx].saturating_sub(delta);
        self.weights[idx] = next;
        next
    }

    pub fn scale_weight_saturating(&mut self, area: NavAreaId, factor_q8: u16) -> u16 {
        let idx = area.index();
        let current = self.weights[idx];
        if current == NAV_AREA_COST_IMPASSABLE || factor_q8 == 0 {
            self.weights[idx] = NAV_AREA_COST_IMPASSABLE;
            return NAV_AREA_COST_IMPASSABLE;
        }
        let product = u32::from(current).saturating_mul(u32::from(factor_q8));
        let rounded = product.saturating_add(u32::from(NAV_AREA_COST_UNIT / 2)) >> 8;
        let clamped =
            rounded.clamp(u32::from(NAV_AREA_COST_MIN_WALKABLE), u32::from(u16::MAX)) as u16;
        self.weights[idx] = clamped;
        clamped
    }

    pub fn reset_all(&mut self) -> bool {
        let default_weights = [NAV_AREA_COST_UNIT; MAX_NAV_AREAS];
        if self.weights == default_weights {
            return false;
        }
        self.weights = default_weights;
        true
    }

    #[must_use]
    pub const fn traversal_cost(&self, area: NavAreaId, agent_mask: NavAreaMask) -> Option<u32> {
        if !agent_mask.contains(area) {
            return None;
        }
        let weight = self.weights[area.index()];
        if weight == NAV_AREA_COST_IMPASSABLE {
            return None;
        }
        Some(weight as u32)
    }

    #[must_use]
    pub const fn scale_base_cost(
        &self,
        area: NavAreaId,
        agent_mask: NavAreaMask,
        base_cost: u32,
    ) -> Option<u32> {
        let Some(weight) = self.traversal_cost(area, agent_mask) else {
            return None;
        };
        if base_cost == 0 {
            return Some(0);
        }
        let product = (base_cost as u64).saturating_mul(weight as u64);
        let rounded = product.saturating_add((NAV_AREA_COST_UNIT / 2) as u64) >> 8;
        let clamped = if rounded == 0 {
            1
        } else if rounded > u32::MAX as u64 {
            u32::MAX
        } else {
            rounded as u32
        };
        Some(clamped)
    }

    #[must_use]
    pub fn deterministic_hash(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        for &weight in &self.weights {
            hasher.update(&weight.to_le_bytes());
        }
        *hasher.finalize().as_bytes()
    }
}

impl Default for NavAreaCostTable {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone)]
struct NavAreaGridPieSnapshot {
    areas: Vec<u8>,
    cost_table: NavAreaCostTable,
    dirty: bool,
    dirty_region: Option<DirtyRegion>,
    revision: u64,
}

#[derive(Debug, Clone)]
pub struct NavAreaGrid {
    width: u32,
    height: u32,
    origin: Vec2,
    cell_size: f32,
    areas: Vec<u8>,
    cost_table: NavAreaCostTable,
    dirty: bool,
    dirty_region: Option<DirtyRegion>,
    revision: u64,
    pie_snapshot: Option<NavAreaGridPieSnapshot>,
}

impl NavAreaGrid {
    pub fn new(
        width: u32,
        height: u32,
        origin: Vec2,
        cell_size: f32,
    ) -> Result<Self, NavAreaError> {
        if width == 0 || height == 0 {
            return Err(NavAreaError::InvalidDimensions { width, height });
        }
        if !cell_size.is_finite() || cell_size <= 0.0 {
            return Err(NavAreaError::InvalidCellSize(cell_size));
        }
        if !origin.is_finite() {
            return Err(NavAreaError::InvalidOrigin(origin));
        }
        let cell_count = (width as usize)
            .checked_mul(height as usize)
            .ok_or(NavAreaError::GridTooLarge { width, height })?;
        if cell_count > MAX_AREA_GRID_CELLS {
            return Err(NavAreaError::GridTooLarge { width, height });
        }
        Ok(Self {
            width,
            height,
            origin,
            cell_size,
            areas: vec![NavAreaId::DEFAULT.raw(); cell_count],
            cost_table: NavAreaCostTable::new(),
            dirty: false,
            dirty_region: None,
            revision: 0,
            pie_snapshot: None,
        })
    }

    pub fn from_flow_field(flow_field: &FlowFieldGrid) -> Result<Self, NavAreaError> {
        Self::new(
            flow_field.width(),
            flow_field.height(),
            flow_field.origin(),
            flow_field.cell_size(),
        )
    }

    #[must_use]
    pub fn is_aligned_with(&self, flow_field: &FlowFieldGrid) -> bool {
        self.width == flow_field.width()
            && self.height == flow_field.height()
            && canonical_f32_bits(self.origin.x) == canonical_f32_bits(flow_field.origin().x)
            && canonical_f32_bits(self.origin.y) == canonical_f32_bits(flow_field.origin().y)
            && canonical_f32_bits(self.cell_size) == canonical_f32_bits(flow_field.cell_size())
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
    pub fn cell_count(&self) -> usize {
        self.areas.len()
    }

    #[must_use]
    pub fn areas_slice(&self) -> &[u8] {
        &self.areas
    }

    #[must_use]
    pub const fn cost_table(&self) -> &NavAreaCostTable {
        &self.cost_table
    }

    #[must_use]
    pub const fn is_dirty(&self) -> bool {
        self.dirty
    }

    #[must_use]
    pub const fn dirty_region(&self) -> Option<DirtyRegion> {
        self.dirty_region
    }

    #[must_use]
    pub const fn revision(&self) -> u64 {
        self.revision
    }

    pub fn take_dirty_region(&mut self) -> Option<DirtyRegion> {
        self.dirty = false;
        self.dirty_region.take()
    }

    pub fn clear_dirty(&mut self) {
        self.dirty = false;
        self.dirty_region = None;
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
        let coord = GridCoord::new(rel.x.floor() as u32, rel.y.floor() as u32);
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

    #[must_use]
    pub fn area(&self, coord: GridCoord) -> Option<NavAreaId> {
        self.cell_index(coord)
            .and_then(|idx| NavAreaId::try_new(self.areas[idx]))
    }

    pub fn set_area(&mut self, coord: GridCoord, area: NavAreaId) -> bool {
        let Some(idx) = self.cell_index(coord) else {
            return false;
        };
        if self.areas[idx] == area.raw() {
            return false;
        }
        self.areas[idx] = area.raw();
        self.mark_dirty_coord(coord);
        self.revision = self.revision.saturating_add(1);
        true
    }

    pub fn fill_rect(
        &mut self,
        min: GridCoord,
        max_inclusive: GridCoord,
        area: NavAreaId,
    ) -> usize {
        let x0 = min.x.min(max_inclusive.x);
        let x1 = min.x.max(max_inclusive.x).min(self.width.saturating_sub(1));
        let y0 = min.y.min(max_inclusive.y);
        let y1 = min
            .y
            .max(max_inclusive.y)
            .min(self.height.saturating_sub(1));
        if x0 > x1 || y0 > y1 {
            return 0;
        }
        let raw = area.raw();
        let w = self.width as usize;
        let mut modified = 0_usize;
        let mut min_dx = u32::MAX;
        let mut min_dy = u32::MAX;
        let mut max_dx = 0_u32;
        let mut max_dy = 0_u32;

        for y in y0..=y1 {
            let row_offset = y as usize * w;
            for x in x0..=x1 {
                let idx = row_offset + x as usize;
                if self.areas[idx] != raw {
                    self.areas[idx] = raw;
                    modified += 1;
                    min_dx = min_dx.min(x);
                    min_dy = min_dy.min(y);
                    max_dx = max_dx.max(x);
                    max_dy = max_dy.max(y);
                }
            }
        }

        if modified > 0 {
            self.mark_dirty_region(DirtyRegion {
                min: GridCoord::new(min_dx, min_dy),
                max_inclusive: GridCoord::new(max_dx, max_dy),
            });
            self.revision = self.revision.saturating_add(1);
        }
        modified
    }

    pub fn fill_circle(&mut self, center: GridCoord, radius_cells: u32, area: NavAreaId) -> usize {
        let x0 = center.x.saturating_sub(radius_cells);
        let x1 = center
            .x
            .saturating_add(radius_cells)
            .min(self.width.saturating_sub(1));
        let y0 = center.y.saturating_sub(radius_cells);
        let y1 = center
            .y
            .saturating_add(radius_cells)
            .min(self.height.saturating_sub(1));
        if x0 > x1 || y0 > y1 {
            return 0;
        }

        let cx = i64::from(center.x);
        let cy = i64::from(center.y);
        let radius_sq = i64::from(radius_cells).saturating_mul(i64::from(radius_cells));
        let raw = area.raw();
        let w = self.width as usize;
        let mut modified = 0_usize;
        let mut min_dx = u32::MAX;
        let mut min_dy = u32::MAX;
        let mut max_dx = 0_u32;
        let mut max_dy = 0_u32;

        for y in y0..=y1 {
            let dy = i64::from(y) - cy;
            let dy_sq = dy.saturating_mul(dy);
            let row_offset = y as usize * w;
            for x in x0..=x1 {
                let dx = i64::from(x) - cx;
                let dist_sq = dx.saturating_mul(dx).saturating_add(dy_sq);
                if dist_sq <= radius_sq {
                    let idx = row_offset + x as usize;
                    if self.areas[idx] != raw {
                        self.areas[idx] = raw;
                        modified += 1;
                        min_dx = min_dx.min(x);
                        min_dy = min_dy.min(y);
                        max_dx = max_dx.max(x);
                        max_dy = max_dy.max(y);
                    }
                }
            }
        }

        if modified > 0 {
            self.mark_dirty_region(DirtyRegion {
                min: GridCoord::new(min_dx, min_dy),
                max_inclusive: GridCoord::new(max_dx, max_dy),
            });
            self.revision = self.revision.saturating_add(1);
        }
        modified
    }

    pub fn clear_areas(&mut self, area: NavAreaId) -> usize {
        self.fill_rect(
            GridCoord::new(0, 0),
            GridCoord::new(self.width.saturating_sub(1), self.height.saturating_sub(1)),
            area,
        )
    }

    pub fn set_area_weight(&mut self, area: NavAreaId, weight: u16) -> bool {
        if !self.cost_table.set_weight(area, weight) {
            return false;
        }
        self.mark_full_dirty();
        self.revision = self.revision.saturating_add(1);
        true
    }

    pub fn set_area_impassable(&mut self, area: NavAreaId) -> bool {
        self.set_area_weight(area, NAV_AREA_COST_IMPASSABLE)
    }

    pub fn set_cost_table(&mut self, cost_table: NavAreaCostTable) -> bool {
        if self.cost_table == cost_table {
            return false;
        }
        self.cost_table = cost_table;
        self.mark_full_dirty();
        self.revision = self.revision.saturating_add(1);
        true
    }

    pub fn reset_cost_table(&mut self) -> bool {
        if !self.cost_table.reset_all() {
            return false;
        }
        self.mark_full_dirty();
        self.revision = self.revision.saturating_add(1);
        true
    }

    #[must_use]
    pub fn is_passable(&self, coord: GridCoord, agent_mask: NavAreaMask) -> bool {
        self.traversal_cost(coord, agent_mask).is_some()
    }

    #[must_use]
    pub fn traversal_cost(&self, coord: GridCoord, agent_mask: NavAreaMask) -> Option<u32> {
        let area = self.area(coord)?;
        self.cost_table.traversal_cost(area, agent_mask)
    }

    #[must_use]
    pub fn scaled_traversal_cost(
        &self,
        coord: GridCoord,
        agent_mask: NavAreaMask,
        base_cost: u32,
    ) -> Option<u32> {
        let area = self.area(coord)?;
        self.cost_table.scale_base_cost(area, agent_mask, base_cost)
    }

    #[must_use]
    pub fn is_passable_with_table(
        &self,
        coord: GridCoord,
        agent_mask: NavAreaMask,
        cost_table: &NavAreaCostTable,
    ) -> bool {
        self.traversal_cost_with_table(coord, agent_mask, cost_table)
            .is_some()
    }

    #[must_use]
    pub fn traversal_cost_with_table(
        &self,
        coord: GridCoord,
        agent_mask: NavAreaMask,
        cost_table: &NavAreaCostTable,
    ) -> Option<u32> {
        let area = self.area(coord)?;
        cost_table.traversal_cost(area, agent_mask)
    }

    #[must_use]
    pub fn deterministic_hash(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(&self.width.to_le_bytes());
        hasher.update(&self.height.to_le_bytes());
        hasher.update(&canonical_f32_bits(self.origin.x).to_le_bytes());
        hasher.update(&canonical_f32_bits(self.origin.y).to_le_bytes());
        hasher.update(&canonical_f32_bits(self.cell_size).to_le_bytes());
        hasher.update(&self.areas);
        hasher.update(&self.cost_table.deterministic_hash());
        *hasher.finalize().as_bytes()
    }

    fn mark_dirty_coord(&mut self, coord: GridCoord) {
        self.dirty = true;
        self.dirty_region = Some(match self.dirty_region {
            Some(region) => region.union_coord(coord),
            None => DirtyRegion::single(coord),
        });
    }

    fn mark_dirty_region(&mut self, region: DirtyRegion) {
        self.dirty = true;
        self.dirty_region = Some(match self.dirty_region {
            Some(existing) => existing
                .union_coord(region.min)
                .union_coord(region.max_inclusive),
            None => region,
        });
    }

    fn mark_full_dirty(&mut self) {
        self.mark_dirty_region(DirtyRegion {
            min: GridCoord::new(0, 0),
            max_inclusive: GridCoord::new(
                self.width.saturating_sub(1),
                self.height.saturating_sub(1),
            ),
        });
    }
}

impl PieParticipant for NavAreaGrid {
    fn participant_name(&self) -> &'static str {
        "unbound_engine_nav::area_flags"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(NavAreaGridPieSnapshot {
            areas: self.areas.clone(),
            cost_table: self.cost_table,
            dirty: self.dirty,
            dirty_region: self.dirty_region,
            revision: self.revision,
        });
    }

    fn reset_pie_state(&mut self) {
        self.areas.fill(NavAreaId::DEFAULT.raw());
        self.cost_table = NavAreaCostTable::new();
        self.dirty = false;
        self.dirty_region = None;
        self.revision = 0;
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(saved) = self.pie_snapshot.take() {
            self.areas = saved.areas;
            self.cost_table = saved.cost_table;
            self.dirty = saved.dirty;
            self.dirty_region = saved.dirty_region;
            self.revision = saved.revision;
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(&self.deterministic_hash());
        hasher.update(&[u8::from(self.dirty)]);
        match self.dirty_region {
            Some(region) => {
                hasher.update(&[1]);
                hasher.update(&region.min.x.to_le_bytes());
                hasher.update(&region.min.y.to_le_bytes());
                hasher.update(&region.max_inclusive.x.to_le_bytes());
                hasher.update(&region.max_inclusive.y.to_le_bytes());
            }
            None => {
                hasher.update(&[0]);
            }
        }
        hasher.update(&self.revision.to_le_bytes());
        *hasher.finalize().as_bytes()
    }
}

#[cfg(test)]
mod tests {
    use unbound_engine_core::PieParticipant;
    use unbound_engine_core::math::Vec2;

    use crate::area_flags::{
        MAX_NAV_AREA_ID, MAX_NAV_AREAS, NAV_AREA_COST_IMPASSABLE, NAV_AREA_COST_UNIT,
        NavAreaCostTable, NavAreaError, NavAreaGrid, NavAreaId, NavAreaMask,
    };
    use crate::flow_field::{DirtyRegion, GridCoord};

    #[test]
    fn area_id_and_mask_enforce_32_slot_bounds_and_bit_ops() {
        assert_eq!(MAX_NAV_AREAS, 32);
        assert_eq!(MAX_NAV_AREA_ID, 31);
        assert!(NavAreaId::new(0).is_ok());
        assert!(NavAreaId::new(31).is_ok());
        assert_eq!(NavAreaId::new(32), Err(NavAreaError::InvalidAreaId(32)));
        assert_eq!(NavAreaId::try_new(255), None);

        let road = NavAreaId::new(1).unwrap_or_default();
        let water = NavAreaId::new(4).unwrap_or_default();
        let lava = NavAreaId::new(31).unwrap_or_default();

        let mask = NavAreaMask::NONE.with_area(road).with_area(lava);
        assert!(mask.contains(road));
        assert!(!mask.contains(water));
        assert!(mask.contains(lava));
        assert_eq!(mask.area_count(), 2);

        let removed = mask.without_area(road);
        assert!(!removed.contains(road));
        assert!(removed.contains(lava));
        assert_eq!(removed.area_count(), 1);
    }

    #[test]
    fn cost_table_saturating_fixed_point_math_avoids_overflow_and_drift() {
        let mut table = NavAreaCostTable::new();
        let swamp = NavAreaId::new(3).unwrap_or_default();
        assert_eq!(table.weight(swamp), NAV_AREA_COST_UNIT);

        assert_eq!(table.add_weight_saturating(swamp, u16::MAX), u16::MAX);
        assert_eq!(table.sub_weight_saturating(swamp, u16::MAX), 0);
        assert!(!table.is_passable(swamp));
        assert_eq!(table.traversal_cost(swamp, NavAreaMask::ALL), None);

        assert!(table.set_weight(swamp, 512));
        assert_eq!(table.traversal_cost(swamp, NavAreaMask::ALL), Some(512));
        assert_eq!(table.scale_base_cost(swamp, NavAreaMask::ALL, 10), Some(20));

        assert_eq!(table.scale_weight_saturating(swamp, u16::MAX), u16::MAX);
        assert_eq!(
            table.scale_base_cost(swamp, NavAreaMask::ALL, u32::MAX),
            Some(u32::MAX)
        );
    }

    #[test]
    fn area_grid_fill_rect_and_circle_track_dirty_region_and_pie_snapshot() {
        let mut grid = NavAreaGrid::new(16, 16, Vec2::ZERO, 1.0)
            .unwrap_or_else(|err| panic!("failed to create area grid: {err}"));
        let mud = NavAreaId::new(2).unwrap_or_default();
        let water = NavAreaId::new(5).unwrap_or_default();

        assert_eq!(
            grid.fill_rect(GridCoord::new(2, 3), GridCoord::new(4, 5), mud),
            9
        );
        assert_eq!(
            grid.dirty_region(),
            Some(DirtyRegion {
                min: GridCoord::new(2, 3),
                max_inclusive: GridCoord::new(4, 5),
            })
        );
        assert_eq!(
            grid.fill_rect(GridCoord::new(2, 3), GridCoord::new(4, 5), mud),
            0
        );
        assert!(grid.take_dirty_region().is_some());
        assert!(!grid.is_dirty());

        let circle_count = grid.fill_circle(GridCoord::new(10, 10), 2, water);
        assert_eq!(circle_count, 13);
        assert_eq!(
            grid.dirty_region(),
            Some(DirtyRegion {
                min: GridCoord::new(8, 8),
                max_inclusive: GridCoord::new(12, 12),
            })
        );

        let before_hash = grid.state_hash();
        grid.capture_pie_snapshot();
        assert!(grid.set_area_weight(water, NAV_AREA_COST_IMPASSABLE));
        assert!(!grid.is_passable(GridCoord::new(10, 10), NavAreaMask::ALL));
        grid.reset_pie_state();
        assert_eq!(grid.area(GridCoord::new(10, 10)), Some(NavAreaId::DEFAULT));
        grid.restore_pie_snapshot();
        assert_eq!(grid.state_hash(), before_hash);
        assert_eq!(grid.area(GridCoord::new(10, 10)), Some(water));
    }
}
