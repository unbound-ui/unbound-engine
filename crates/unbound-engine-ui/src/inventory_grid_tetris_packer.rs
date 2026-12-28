use std::collections::BTreeMap;
use std::fmt;

use unbound_engine_core::{Blake3Hasher, PieParticipant, hash_to_hex};

pub const INVENTORY_GRID_TETRIS_PACKER_STATE_HASH_DOMAIN: &[u8] =
    b"unbound.ui.inventory_grid_tetris_packer.v1";

pub const INVENTORY_GRID_TETRIS_PACKER_PIE_PARTICIPANT_NAME: &str =
    "ui_inventory_grid_tetris_packer";

pub const MAX_INVENTORY_GRID_CELLS: usize = 262_144;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GridItemId(pub u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GridItemSpec {
    pub id: GridItemId,
    pub width: u16,
    pub height: u16,
    pub rotatable: bool,
}

impl GridItemSpec {
    #[must_use]
    pub const fn new(id: GridItemId, width: u16, height: u16, rotatable: bool) -> Self {
        Self {
            id,
            width,
            height,
            rotatable,
        }
    }

    #[must_use]
    pub const fn area(self) -> u32 {
        (self.width as u32) * (self.height as u32)
    }

    #[must_use]
    pub const fn long_side(self) -> u16 {
        if self.width >= self.height {
            self.width
        } else {
            self.height
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GridPlacement {
    pub id: GridItemId,
    pub x: u16,
    pub y: u16,
    pub width: u16,
    pub height: u16,
    pub rotated: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum InventoryGridError {
    InvalidDimensions,
    InvalidItemSize(GridItemId),
    RotationNotAllowed(GridItemId),
    DuplicateItem(GridItemId),
    OutOfBounds,
    Overlap(GridItemId),
    NoSpace,
    UnknownItem(GridItemId),
}

impl fmt::Display for InventoryGridError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidDimensions => write!(f, "invalid inventory grid dimensions"),
            Self::InvalidItemSize(id) => write!(f, "invalid item size for item {}", id.0),
            Self::RotationNotAllowed(id) => write!(f, "rotation not allowed for item {}", id.0),
            Self::DuplicateItem(id) => write!(f, "duplicate item {}", id.0),
            Self::OutOfBounds => write!(f, "placement out of inventory grid bounds"),
            Self::Overlap(id) => write!(f, "placement overlaps existing item {}", id.0),
            Self::NoSpace => write!(f, "no available space in inventory grid"),
            Self::UnknownItem(id) => write!(f, "unknown item {}", id.0),
        }
    }
}

impl std::error::Error for InventoryGridError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct StoredGridItem {
    spec: GridItemSpec,
    placement: GridPlacement,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct InventoryGridPieSnapshot {
    cols: u16,
    rows: u16,
    items: BTreeMap<GridItemId, StoredGridItem>,
    cells: Vec<Option<GridItemId>>,
    occupied_cells: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InventoryGridTetrisPacker {
    cols: u16,
    rows: u16,
    items: BTreeMap<GridItemId, StoredGridItem>,
    cells: Vec<Option<GridItemId>>,
    occupied_cells: usize,
    pie_snapshot: Option<InventoryGridPieSnapshot>,
}

impl InventoryGridTetrisPacker {
    pub fn new(cols: u16, rows: u16) -> Result<Self, InventoryGridError> {
        if cols == 0 || rows == 0 {
            return Err(InventoryGridError::InvalidDimensions);
        }
        let Some(total_cells) = usize::from(cols).checked_mul(usize::from(rows)) else {
            return Err(InventoryGridError::InvalidDimensions);
        };
        if total_cells > MAX_INVENTORY_GRID_CELLS {
            return Err(InventoryGridError::InvalidDimensions);
        }
        Ok(Self {
            cols,
            rows,
            items: BTreeMap::new(),
            cells: vec![None; total_cells],
            occupied_cells: 0,
            pie_snapshot: None,
        })
    }

    #[must_use]
    pub const fn cols(&self) -> u16 {
        self.cols
    }

    #[must_use]
    pub const fn rows(&self) -> u16 {
        self.rows
    }

    #[must_use]
    pub fn total_cells(&self) -> usize {
        self.cells.len()
    }

    #[must_use]
    pub const fn occupied_cells(&self) -> usize {
        self.occupied_cells
    }

    #[must_use]
    pub fn free_cells(&self) -> usize {
        self.cells.len().saturating_sub(self.occupied_cells)
    }

    #[must_use]
    pub fn item_count(&self) -> usize {
        self.items.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    #[must_use]
    pub fn get_placement(&self, id: GridItemId) -> Option<GridPlacement> {
        self.items.get(&id).map(|entry| entry.placement)
    }

    #[must_use]
    pub fn get_spec(&self, id: GridItemId) -> Option<GridItemSpec> {
        self.items.get(&id).map(|entry| entry.spec)
    }

    #[must_use]
    pub fn item_at(&self, x: u16, y: u16) -> Option<GridItemId> {
        if x >= self.cols || y >= self.rows {
            return None;
        }
        self.cells[self.cell_index(x, y)]
    }

    #[must_use]
    pub fn placements(&self) -> Vec<GridPlacement> {
        self.items.values().map(|entry| entry.placement).collect()
    }

    #[must_use]
    pub fn can_place(&self, spec: GridItemSpec, x: u16, y: u16, rotated: bool) -> bool {
        if spec.width == 0 || spec.height == 0 {
            return false;
        }
        if self.items.contains_key(&spec.id) {
            return false;
        }
        let Ok((eff_w, eff_h)) = effective_dimensions(spec, rotated) else {
            return false;
        };
        self.validate_region(x, y, eff_w, eff_h, None, None).is_ok()
    }

    pub fn place_at(
        &mut self,
        spec: GridItemSpec,
        x: u16,
        y: u16,
        rotated: bool,
    ) -> Result<GridPlacement, InventoryGridError> {
        if spec.width == 0 || spec.height == 0 {
            return Err(InventoryGridError::InvalidItemSize(spec.id));
        }
        if self.items.contains_key(&spec.id) {
            return Err(InventoryGridError::DuplicateItem(spec.id));
        }
        let (eff_w, eff_h) = effective_dimensions(spec, rotated)?;
        self.validate_region(x, y, eff_w, eff_h, None, None)?;

        let placement = GridPlacement {
            id: spec.id,
            x,
            y,
            width: eff_w,
            height: eff_h,
            rotated,
        };
        self.fill_region(placement, Some(spec.id));
        self.items
            .insert(spec.id, StoredGridItem { spec, placement });
        self.occupied_cells += usize::from(eff_w) * usize::from(eff_h);
        Ok(placement)
    }

    pub fn auto_insert(&mut self, spec: GridItemSpec) -> Result<GridPlacement, InventoryGridError> {
        if spec.width == 0 || spec.height == 0 {
            return Err(InventoryGridError::InvalidItemSize(spec.id));
        }
        if self.items.contains_key(&spec.id) {
            return Err(InventoryGridError::DuplicateItem(spec.id));
        }

        let try_rotated = spec.rotatable && spec.width != spec.height;
        for y in 0..self.rows {
            for x in 0..self.cols {
                if self
                    .validate_region(x, y, spec.width, spec.height, None, None)
                    .is_ok()
                {
                    let placement = GridPlacement {
                        id: spec.id,
                        x,
                        y,
                        width: spec.width,
                        height: spec.height,
                        rotated: false,
                    };
                    self.fill_region(placement, Some(spec.id));
                    self.items
                        .insert(spec.id, StoredGridItem { spec, placement });
                    self.occupied_cells += usize::from(spec.width) * usize::from(spec.height);
                    return Ok(placement);
                }

                if try_rotated
                    && self
                        .validate_region(x, y, spec.height, spec.width, None, None)
                        .is_ok()
                {
                    let placement = GridPlacement {
                        id: spec.id,
                        x,
                        y,
                        width: spec.height,
                        height: spec.width,
                        rotated: true,
                    };
                    self.fill_region(placement, Some(spec.id));
                    self.items
                        .insert(spec.id, StoredGridItem { spec, placement });
                    self.occupied_cells += usize::from(spec.height) * usize::from(spec.width);
                    return Ok(placement);
                }
            }
        }

        Err(InventoryGridError::NoSpace)
    }

    pub fn remove_item(&mut self, id: GridItemId) -> Option<GridPlacement> {
        let removed = self.items.remove(&id)?;
        self.fill_region(removed.placement, None);
        let area = usize::from(removed.placement.width) * usize::from(removed.placement.height);
        self.occupied_cells = self.occupied_cells.saturating_sub(area);
        Some(removed.placement)
    }

    pub fn move_item(
        &mut self,
        id: GridItemId,
        new_x: u16,
        new_y: u16,
        new_rotated: bool,
    ) -> Result<GridPlacement, InventoryGridError> {
        let entry = self
            .items
            .get(&id)
            .copied()
            .ok_or(InventoryGridError::UnknownItem(id))?;
        let (eff_w, eff_h) = effective_dimensions(entry.spec, new_rotated)?;
        self.validate_region(new_x, new_y, eff_w, eff_h, Some(id), None)?;

        let new_placement = GridPlacement {
            id,
            x: new_x,
            y: new_y,
            width: eff_w,
            height: eff_h,
            rotated: new_rotated,
        };
        self.fill_region(entry.placement, None);
        self.fill_region(new_placement, Some(id));
        self.items.insert(
            id,
            StoredGridItem {
                spec: entry.spec,
                placement: new_placement,
            },
        );
        Ok(new_placement)
    }

    pub fn swap_items(
        &mut self,
        first: GridItemId,
        second: GridItemId,
    ) -> Result<(GridPlacement, GridPlacement), InventoryGridError> {
        let first_entry = self
            .items
            .get(&first)
            .copied()
            .ok_or(InventoryGridError::UnknownItem(first))?;
        let second_entry = self
            .items
            .get(&second)
            .copied()
            .ok_or(InventoryGridError::UnknownItem(second))?;

        if first == second {
            return Ok((first_entry.placement, second_entry.placement));
        }

        let new_first = GridPlacement {
            id: first,
            x: second_entry.placement.x,
            y: second_entry.placement.y,
            width: first_entry.placement.width,
            height: first_entry.placement.height,
            rotated: first_entry.placement.rotated,
        };
        let new_second = GridPlacement {
            id: second,
            x: first_entry.placement.x,
            y: first_entry.placement.y,
            width: second_entry.placement.width,
            height: second_entry.placement.height,
            rotated: second_entry.placement.rotated,
        };

        self.validate_region(
            new_first.x,
            new_first.y,
            new_first.width,
            new_first.height,
            Some(first),
            Some(second),
        )?;
        self.validate_region(
            new_second.x,
            new_second.y,
            new_second.width,
            new_second.height,
            Some(first),
            Some(second),
        )?;
        if rectangles_overlap(new_first, new_second) {
            return Err(InventoryGridError::Overlap(second));
        }

        self.fill_region(first_entry.placement, None);
        self.fill_region(second_entry.placement, None);
        self.fill_region(new_first, Some(first));
        self.fill_region(new_second, Some(second));
        self.items.insert(
            first,
            StoredGridItem {
                spec: first_entry.spec,
                placement: new_first,
            },
        );
        self.items.insert(
            second,
            StoredGridItem {
                spec: second_entry.spec,
                placement: new_second,
            },
        );
        Ok((new_first, new_second))
    }

    pub fn auto_sort(&mut self) -> Vec<GridPlacement> {
        let mut specs: Vec<GridItemSpec> = self.items.values().map(|entry| entry.spec).collect();
        specs.sort_by(|a, b| {
            b.area()
                .cmp(&a.area())
                .then_with(|| b.long_side().cmp(&a.long_side()))
                .then_with(|| a.id.cmp(&b.id))
        });

        let Ok(mut repacked) = Self::new(self.cols, self.rows) else {
            return self.placements();
        };

        for spec in specs {
            if repacked.auto_insert(spec).is_err() {
                return self.placements();
            }
        }

        self.items = repacked.items;
        self.cells = repacked.cells;
        self.occupied_cells = repacked.occupied_cells;
        self.placements()
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(INVENTORY_GRID_TETRIS_PACKER_STATE_HASH_DOMAIN);
        hasher.write_u32(u32::from(self.cols));
        hasher.write_u32(u32::from(self.rows));
        hasher.write_u64(self.items.len() as u64);

        for (&id, entry) in &self.items {
            hasher.write_u64(id.0);
            hasher.write_u32(u32::from(entry.spec.width));
            hasher.write_u32(u32::from(entry.spec.height));
            hasher.write_u32(u32::from(entry.spec.rotatable));
            hasher.write_u32(u32::from(entry.placement.x));
            hasher.write_u32(u32::from(entry.placement.y));
            hasher.write_u32(u32::from(entry.placement.width));
            hasher.write_u32(u32::from(entry.placement.height));
            hasher.write_u32(u32::from(entry.placement.rotated));
        }

        hasher.finalize()
    }

    #[must_use]
    pub fn state_hash_hex(&self) -> String {
        hash_to_hex(&self.state_hash())
    }

    pub fn reset_for_pie(&mut self) {
        self.items.clear();
        self.cells.fill(None);
        self.occupied_cells = 0;
    }

    #[inline]
    fn cell_index(&self, x: u16, y: u16) -> usize {
        usize::from(y) * usize::from(self.cols) + usize::from(x)
    }

    fn validate_region(
        &self,
        x: u16,
        y: u16,
        width: u16,
        height: u16,
        ignore_a: Option<GridItemId>,
        ignore_b: Option<GridItemId>,
    ) -> Result<(), InventoryGridError> {
        let end_x = u32::from(x) + u32::from(width);
        let end_y = u32::from(y) + u32::from(height);
        if end_x > u32::from(self.cols) || end_y > u32::from(self.rows) {
            return Err(InventoryGridError::OutOfBounds);
        }

        let cols = usize::from(self.cols);
        for cy in usize::from(y)..usize::from(y) + usize::from(height) {
            let row_offset = cy * cols;
            for cx in usize::from(x)..usize::from(x) + usize::from(width) {
                if let Some(existing) = self.cells[row_offset + cx]
                    && Some(existing) != ignore_a
                    && Some(existing) != ignore_b
                {
                    return Err(InventoryGridError::Overlap(existing));
                }
            }
        }

        Ok(())
    }

    fn fill_region(&mut self, placement: GridPlacement, value: Option<GridItemId>) {
        let cols = usize::from(self.cols);
        let start_y = usize::from(placement.y);
        let end_y = start_y + usize::from(placement.height);
        let start_x = usize::from(placement.x);
        let end_x = start_x + usize::from(placement.width);
        for cy in start_y..end_y {
            let row_offset = cy * cols;
            for cx in start_x..end_x {
                self.cells[row_offset + cx] = value;
            }
        }
    }
}

impl PieParticipant for InventoryGridTetrisPacker {
    fn participant_name(&self) -> &'static str {
        INVENTORY_GRID_TETRIS_PACKER_PIE_PARTICIPANT_NAME
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(InventoryGridPieSnapshot {
            cols: self.cols,
            rows: self.rows,
            items: self.items.clone(),
            cells: self.cells.clone(),
            occupied_cells: self.occupied_cells,
        });
    }

    fn reset_pie_state(&mut self) {
        self.reset_for_pie();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.cols = snapshot.cols;
            self.rows = snapshot.rows;
            self.items = snapshot.items;
            self.cells = snapshot.cells;
            self.occupied_cells = snapshot.occupied_cells;
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

#[inline]
const fn effective_dimensions(
    spec: GridItemSpec,
    rotated: bool,
) -> Result<(u16, u16), InventoryGridError> {
    if rotated {
        if !spec.rotatable {
            return Err(InventoryGridError::RotationNotAllowed(spec.id));
        }
        Ok((spec.height, spec.width))
    } else {
        Ok((spec.width, spec.height))
    }
}

#[inline]
const fn rectangles_overlap(a: GridPlacement, b: GridPlacement) -> bool {
    let a_x2 = (a.x as u32) + (a.width as u32);
    let a_y2 = (a.y as u32) + (a.height as u32);
    let b_x2 = (b.x as u32) + (b.width as u32);
    let b_y2 = (b.y as u32) + (b.height as u32);
    (a.x as u32) < b_x2 && (b.x as u32) < a_x2 && (a.y as u32) < b_y2 && (b.y as u32) < a_y2
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_zero_dimensions_and_invalid_item_sizes() {
        assert_eq!(
            InventoryGridTetrisPacker::new(0, 4),
            Err(InventoryGridError::InvalidDimensions)
        );
        assert_eq!(
            InventoryGridTetrisPacker::new(4, 0),
            Err(InventoryGridError::InvalidDimensions)
        );
        assert_eq!(
            InventoryGridTetrisPacker::new(u16::MAX, u16::MAX),
            Err(InventoryGridError::InvalidDimensions)
        );

        let mut packer = InventoryGridTetrisPacker::new(4, 4).expect("valid grid");
        assert_eq!(
            packer.place_at(GridItemSpec::new(GridItemId(1), 0, 2, true), 0, 0, false),
            Err(InventoryGridError::InvalidItemSize(GridItemId(1)))
        );
        assert_eq!(
            packer.auto_insert(GridItemSpec::new(GridItemId(2), 2, 0, true)),
            Err(InventoryGridError::InvalidItemSize(GridItemId(2)))
        );
    }

    #[test]
    fn enforces_rotation_permission_bounds_and_overlap() {
        let mut packer = InventoryGridTetrisPacker::new(4, 4).expect("valid grid");
        let fixed = GridItemSpec::new(GridItemId(10), 2, 3, false);
        assert_eq!(
            packer.place_at(fixed, 0, 0, true),
            Err(InventoryGridError::RotationNotAllowed(GridItemId(10)))
        );

        let placed = packer
            .place_at(fixed, 0, 0, false)
            .expect("unrotated placement succeeds");
        assert_eq!(placed.width, 2);
        assert_eq!(placed.height, 3);
        assert_eq!(packer.occupied_cells(), 6);

        assert_eq!(
            packer.place_at(GridItemSpec::new(GridItemId(10), 1, 1, false), 3, 3, false),
            Err(InventoryGridError::DuplicateItem(GridItemId(10)))
        );
        assert_eq!(
            packer.place_at(GridItemSpec::new(GridItemId(11), 2, 2, true), 3, 0, false),
            Err(InventoryGridError::OutOfBounds)
        );
        assert_eq!(
            packer.place_at(GridItemSpec::new(GridItemId(12), 2, 2, true), 1, 1, false),
            Err(InventoryGridError::Overlap(GridItemId(10)))
        );
    }

    #[test]
    fn auto_insert_uses_row_major_and_prefers_unrotated_before_rotated() {
        let mut packer = InventoryGridTetrisPacker::new(4, 3).expect("valid grid");
        let blocker = packer
            .place_at(GridItemSpec::new(GridItemId(1), 2, 3, false), 0, 0, false)
            .expect("blocker");
        assert_eq!((blocker.x, blocker.y), (0, 0));

        let item = GridItemSpec::new(GridItemId(2), 3, 2, true);
        let placed = packer
            .auto_insert(item)
            .expect("rotates to fit 2x3 remaining column");
        assert_eq!(placed.x, 2);
        assert_eq!(placed.y, 0);
        assert_eq!(placed.width, 2);
        assert_eq!(placed.height, 3);
        assert!(placed.rotated);
    }

    #[test]
    fn auto_sort_packs_deterministically_and_rolls_back_on_failure() {
        let mut packer = InventoryGridTetrisPacker::new(4, 4).expect("valid grid");
        packer
            .place_at(GridItemSpec::new(GridItemId(3), 1, 1, false), 3, 3, false)
            .expect("small");
        packer
            .place_at(GridItemSpec::new(GridItemId(2), 2, 2, false), 2, 0, false)
            .expect("medium");
        packer
            .place_at(GridItemSpec::new(GridItemId(1), 2, 3, false), 0, 1, false)
            .expect("large");

        let sorted = packer.auto_sort();
        assert_eq!(sorted.len(), 3);
        assert_eq!(
            packer.get_placement(GridItemId(1)).map(|p| (p.x, p.y)),
            Some((0, 0))
        );
        assert_eq!(
            packer.get_placement(GridItemId(2)).map(|p| (p.x, p.y)),
            Some((2, 0))
        );
        assert_eq!(
            packer.get_placement(GridItemId(3)).map(|p| (p.x, p.y)),
            Some((2, 2))
        );

        let mut tight = InventoryGridTetrisPacker::new(5, 5).expect("valid 5x5");
        tight
            .place_at(GridItemSpec::new(GridItemId(10), 3, 2, false), 0, 0, false)
            .expect("a");
        tight
            .place_at(GridItemSpec::new(GridItemId(11), 2, 3, false), 3, 0, false)
            .expect("b");
        tight
            .place_at(GridItemSpec::new(GridItemId(12), 2, 3, false), 0, 2, false)
            .expect("c");
        tight
            .place_at(GridItemSpec::new(GridItemId(13), 3, 2, false), 2, 3, false)
            .expect("d");
        tight
            .place_at(GridItemSpec::new(GridItemId(14), 1, 1, false), 2, 2, false)
            .expect("center");

        let hash_before = tight.state_hash();
        let placements_before = tight.placements();
        let after = tight.auto_sort();
        assert_eq!(after, placements_before);
        assert_eq!(tight.state_hash(), hash_before);
        assert_eq!(tight.occupied_cells(), 25);
    }

    #[test]
    fn pie_participant_roundtrip_restores_exact_state_hash() {
        let mut packer = InventoryGridTetrisPacker::new(6, 4).expect("valid grid");
        packer
            .auto_insert(GridItemSpec::new(GridItemId(1), 2, 2, true))
            .expect("insert 1");
        packer
            .auto_insert(GridItemSpec::new(GridItemId(2), 3, 1, true))
            .expect("insert 2");

        let before = packer.state_hash();
        packer.capture_pie_snapshot();
        assert_eq!(packer.state_hash(), before);

        packer
            .auto_insert(GridItemSpec::new(GridItemId(3), 1, 3, false))
            .expect("insert 3");
        assert_ne!(packer.state_hash(), before);

        packer.reset_pie_state();
        assert!(packer.is_empty());
        assert_eq!(packer.occupied_cells(), 0);

        packer.restore_pie_snapshot();
        assert_eq!(packer.state_hash(), before);
        assert_eq!(packer.occupied_cells(), 7);
        assert_eq!(
            packer.participant_name(),
            INVENTORY_GRID_TETRIS_PACKER_PIE_PARTICIPANT_NAME
        );
    }
}
