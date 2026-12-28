use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};
use std::fmt;

use unbound_engine_core::math::Vec2;
use unbound_engine_core::{PieParticipant, canonical_f32_bits};

use crate::flow_field::{CARDINAL_COST, DIAGONAL_COST, FlowFieldGrid, GridCoord, IMPASSABLE_CELL};

const MAX_STATIC_GRID_CELLS: usize = 1_048_576;
const REGISTRY_HASH_DOMAIN: &[u8] = b"unbound_engine_nav::dynamic_obstacle::registry::v1";
const STATIC_GRID_HASH_DOMAIN: &[u8] = b"unbound_engine_nav::dynamic_obstacle::static_grid::v1";
const PLANNER_HASH_DOMAIN: &[u8] = b"unbound_engine_nav::dynamic_obstacle::planner::v1";
const OUTCOME_HASH_DOMAIN: &[u8] = b"unbound_engine_nav::dynamic_obstacle::outcome::v1";

const CARDINAL_NEIGHBORS: [(i32, i32, u32); 4] = [
    (0, -1, CARDINAL_COST),
    (1, 0, CARDINAL_COST),
    (0, 1, CARDINAL_COST),
    (-1, 0, CARDINAL_COST),
];

const DIAGONAL_NEIGHBORS: [(i32, i32, u32); 4] = [
    (1, -1, DIAGONAL_COST),
    (1, 1, DIAGONAL_COST),
    (-1, 1, DIAGONAL_COST),
    (-1, -1, DIAGONAL_COST),
];

#[inline]
fn sanitize_f32(value: f32) -> f32 {
    if !value.is_finite() || value == 0.0 {
        0.0
    } else {
        value
    }
}

#[inline]
fn sanitize_non_negative_f32(value: f32) -> f32 {
    if value.is_finite() && value > 0.0 {
        value
    } else {
        0.0
    }
}

#[inline]
fn sanitize_vec2(v: Vec2) -> Vec2 {
    Vec2::new(sanitize_f32(v.x), sanitize_f32(v.y))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct DynamicObstacleId(u64);

impl DynamicObstacleId {
    #[must_use]
    pub const fn new(raw: u64) -> Self {
        Self(raw)
    }

    #[must_use]
    pub const fn raw(self) -> u64 {
        self.0
    }
}

impl From<u64> for DynamicObstacleId {
    fn from(value: u64) -> Self {
        Self(value)
    }
}

impl From<DynamicObstacleId> for u64 {
    fn from(value: DynamicObstacleId) -> Self {
        value.0
    }
}

impl fmt::Display for DynamicObstacleId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DynamicObstacleId({})", self.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum DynamicObstacleError {
    InvalidDimensions { width: u32, height: u32 },
    InvalidCellSize(f32),
    InvalidOrigin(Vec2),
    GridTooLarge { width: u32, height: u32 },
    DuplicateObstacle(DynamicObstacleId),
    ObstacleNotFound(DynamicObstacleId),
    InvalidWaypoint { index: usize, point: Vec2 },
    PathTooShort { len: usize },
    OutOfBounds { point: Vec2 },
    StartBlocked { coord: GridCoord },
    GoalBlocked { coord: GridCoord },
    NoPathFound { start: GridCoord, goal: GridCoord },
}

impl fmt::Display for DynamicObstacleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::InvalidDimensions { width, height } => {
                write!(f, "invalid static nav grid dimensions: {width}x{height}")
            }
            Self::InvalidCellSize(size) => {
                write!(f, "invalid static nav grid cell size: {size}")
            }
            Self::InvalidOrigin(origin) => {
                write!(
                    f,
                    "invalid static nav grid origin: ({}, {})",
                    origin.x, origin.y
                )
            }
            Self::GridTooLarge { width, height } => {
                write!(
                    f,
                    "static nav grid {width}x{height} exceeds maximum cell limit"
                )
            }
            Self::DuplicateObstacle(id) => write!(f, "duplicate dynamic obstacle {id}"),
            Self::ObstacleNotFound(id) => write!(f, "dynamic obstacle not found: {id}"),
            Self::InvalidWaypoint { index, point } => {
                write!(
                    f,
                    "invalid non-finite waypoint at index {index}: ({}, {})",
                    point.x, point.y
                )
            }
            Self::PathTooShort { len } => {
                write!(f, "path requires at least 2 waypoints, got {len}")
            }
            Self::OutOfBounds { point } => {
                write!(
                    f,
                    "waypoint ({}, {}) is outside static nav grid bounds",
                    point.x, point.y
                )
            }
            Self::StartBlocked { coord } => {
                write!(
                    f,
                    "start cell ({}, {}) is blocked by static or dynamic obstacle",
                    coord.x, coord.y
                )
            }
            Self::GoalBlocked { coord } => {
                write!(
                    f,
                    "goal cell ({}, {}) is blocked by static or dynamic obstacle",
                    coord.x, coord.y
                )
            }
            Self::NoPathFound { start, goal } => {
                write!(
                    f,
                    "no navigable path from ({}, {}) to ({}, {})",
                    start.x, start.y, goal.x, goal.y
                )
            }
        }
    }
}

impl std::error::Error for DynamicObstacleError {}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum DynamicObstacleShape {
    Circle { center: Vec2, radius: f32 },
    Aabb { min: Vec2, max: Vec2 },
}

impl DynamicObstacleShape {
    #[must_use]
    pub fn circle(center: Vec2, radius: f32) -> Self {
        Self::Circle {
            center: sanitize_vec2(center),
            radius: sanitize_non_negative_f32(radius),
        }
    }

    #[must_use]
    pub fn aabb(min: Vec2, max: Vec2) -> Self {
        let a = sanitize_vec2(min);
        let b = sanitize_vec2(max);
        Self::Aabb {
            min: Vec2::new(a.x.min(b.x), a.y.min(b.y)),
            max: Vec2::new(a.x.max(b.x), a.y.max(b.y)),
        }
    }

    #[must_use]
    pub fn sanitized(self) -> Self {
        match self {
            Self::Circle { center, radius } => Self::circle(center, radius),
            Self::Aabb { min, max } => Self::aabb(min, max),
        }
    }

    #[must_use]
    pub fn expanded_bounds(self, clearance: f32) -> (Vec2, Vec2) {
        let pad = sanitize_non_negative_f32(clearance);
        match self.sanitized() {
            Self::Circle { center, radius } => {
                let r = radius + pad;
                (
                    Vec2::new(center.x - r, center.y - r),
                    Vec2::new(center.x + r, center.y + r),
                )
            }
            Self::Aabb { min, max } => (
                Vec2::new(min.x - pad, min.y - pad),
                Vec2::new(max.x + pad, max.y + pad),
            ),
        }
    }

    #[must_use]
    pub fn contains_point(self, point: Vec2, clearance: f32) -> bool {
        if !point.is_finite() {
            return false;
        }
        let pad = f64::from(sanitize_non_negative_f32(clearance));
        match self.sanitized() {
            Self::Circle { center, radius } => {
                let dx = f64::from(point.x) - f64::from(center.x);
                let dy = f64::from(point.y) - f64::from(center.y);
                let r = f64::from(radius) + pad;
                dx * dx + dy * dy <= r * r
            }
            Self::Aabb { min, max } => {
                let px = f64::from(point.x);
                let py = f64::from(point.y);
                px >= f64::from(min.x) - pad
                    && px <= f64::from(max.x) + pad
                    && py >= f64::from(min.y) - pad
                    && py <= f64::from(max.y) + pad
            }
        }
    }

    #[must_use]
    pub fn intersects_segment(self, start: Vec2, end: Vec2, clearance: f32) -> bool {
        if !start.is_finite() || !end.is_finite() {
            return false;
        }
        let pad = f64::from(sanitize_non_negative_f32(clearance));
        match self.sanitized() {
            Self::Circle { center, radius } => {
                segment_intersects_circle(start, end, center, f64::from(radius) + pad)
            }
            Self::Aabb { min, max } => segment_intersects_aabb(
                start,
                end,
                f64::from(min.x) - pad,
                f64::from(min.y) - pad,
                f64::from(max.x) + pad,
                f64::from(max.y) + pad,
            ),
        }
    }

    #[must_use]
    pub fn intersects_aabb(self, rect_min: Vec2, rect_max: Vec2, clearance: f32) -> bool {
        if !rect_min.is_finite() || !rect_max.is_finite() {
            return false;
        }
        let rx0 = f64::from(rect_min.x.min(rect_max.x));
        let ry0 = f64::from(rect_min.y.min(rect_max.y));
        let rx1 = f64::from(rect_min.x.max(rect_max.x));
        let ry1 = f64::from(rect_min.y.max(rect_max.y));
        let pad = f64::from(sanitize_non_negative_f32(clearance));

        match self.sanitized() {
            Self::Circle { center, radius } => {
                let cx = f64::from(center.x);
                let cy = f64::from(center.y);
                let closest_x = cx.clamp(rx0, rx1);
                let closest_y = cy.clamp(ry0, ry1);
                let dx = cx - closest_x;
                let dy = cy - closest_y;
                let r = f64::from(radius) + pad;
                dx * dx + dy * dy <= r * r
            }
            Self::Aabb { min, max } => {
                let ox0 = f64::from(min.x) - pad;
                let oy0 = f64::from(min.y) - pad;
                let ox1 = f64::from(max.x) + pad;
                let oy1 = f64::from(max.y) + pad;
                ox0 <= rx1 && ox1 >= rx0 && oy0 <= ry1 && oy1 >= ry0
            }
        }
    }

    fn canonical_eq(self, other: Self) -> bool {
        match (self, other) {
            (
                Self::Circle {
                    center: c1,
                    radius: r1,
                },
                Self::Circle {
                    center: c2,
                    radius: r2,
                },
            ) => {
                canonical_f32_bits(c1.x) == canonical_f32_bits(c2.x)
                    && canonical_f32_bits(c1.y) == canonical_f32_bits(c2.y)
                    && canonical_f32_bits(r1) == canonical_f32_bits(r2)
            }
            (Self::Aabb { min: a1, max: b1 }, Self::Aabb { min: a2, max: b2 }) => {
                canonical_f32_bits(a1.x) == canonical_f32_bits(a2.x)
                    && canonical_f32_bits(a1.y) == canonical_f32_bits(a2.y)
                    && canonical_f32_bits(b1.x) == canonical_f32_bits(b2.x)
                    && canonical_f32_bits(b1.y) == canonical_f32_bits(b2.y)
            }
            _ => false,
        }
    }

    fn update_hash(self, hasher: &mut blake3::Hasher) {
        match self.sanitized() {
            Self::Circle { center, radius } => {
                hasher.update(&[1]);
                hasher.update(&canonical_f32_bits(center.x).to_le_bytes());
                hasher.update(&canonical_f32_bits(center.y).to_le_bytes());
                hasher.update(&canonical_f32_bits(radius).to_le_bytes());
            }
            Self::Aabb { min, max } => {
                hasher.update(&[2]);
                hasher.update(&canonical_f32_bits(min.x).to_le_bytes());
                hasher.update(&canonical_f32_bits(min.y).to_le_bytes());
                hasher.update(&canonical_f32_bits(max.x).to_le_bytes());
                hasher.update(&canonical_f32_bits(max.y).to_le_bytes());
            }
        }
    }
}

fn segment_intersects_circle(start: Vec2, end: Vec2, center: Vec2, radius: f64) -> bool {
    let sx = f64::from(start.x);
    let sy = f64::from(start.y);
    let ex = f64::from(end.x);
    let ey = f64::from(end.y);
    let cx = f64::from(center.x);
    let cy = f64::from(center.y);

    let abx = ex - sx;
    let aby = ey - sy;
    let ab_len_sq = abx * abx + aby * aby;
    let t = if ab_len_sq <= 1.0e-18 {
        0.0
    } else {
        (((cx - sx) * abx + (cy - sy) * aby) / ab_len_sq).clamp(0.0, 1.0)
    };
    let closest_x = sx + abx * t;
    let closest_y = sy + aby * t;
    let dx = cx - closest_x;
    let dy = cy - closest_y;
    dx * dx + dy * dy <= radius * radius
}

fn segment_intersects_aabb(
    start: Vec2,
    end: Vec2,
    min_x: f64,
    min_y: f64,
    max_x: f64,
    max_y: f64,
) -> bool {
    let sx = f64::from(start.x);
    let sy = f64::from(start.y);
    let dx = f64::from(end.x) - sx;
    let dy = f64::from(end.y) - sy;

    let mut t_min = 0.0_f64;
    let mut t_max = 1.0_f64;

    if dx.abs() <= 1.0e-18 {
        if sx < min_x || sx > max_x {
            return false;
        }
    } else {
        let inv_d = 1.0 / dx;
        let mut t1 = (min_x - sx) * inv_d;
        let mut t2 = (max_x - sx) * inv_d;
        if t1 > t2 {
            std::mem::swap(&mut t1, &mut t2);
        }
        t_min = t_min.max(t1);
        t_max = t_max.min(t2);
        if t_min > t_max {
            return false;
        }
    }

    if dy.abs() <= 1.0e-18 {
        if sy < min_y || sy > max_y {
            return false;
        }
    } else {
        let inv_d = 1.0 / dy;
        let mut t1 = (min_y - sy) * inv_d;
        let mut t2 = (max_y - sy) * inv_d;
        if t1 > t2 {
            std::mem::swap(&mut t1, &mut t2);
        }
        t_min = t_min.max(t1);
        t_max = t_max.min(t2);
        if t_min > t_max {
            return false;
        }
    }

    true
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DynamicObstacle {
    pub id: DynamicObstacleId,
    pub shape: DynamicObstacleShape,
    pub enabled: bool,
    pub revision: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DynamicObstacleChangeKind {
    Added,
    Updated,
    Enabled,
    Disabled,
    Removed,
}

impl DynamicObstacleChangeKind {
    const fn tag(self) -> u8 {
        match self {
            Self::Added => 1,
            Self::Updated => 2,
            Self::Enabled => 3,
            Self::Disabled => 4,
            Self::Removed => 5,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DynamicObstacleChange {
    pub id: DynamicObstacleId,
    pub kind: DynamicObstacleChangeKind,
    pub previous_shape: Option<DynamicObstacleShape>,
    pub current_shape: Option<DynamicObstacleShape>,
    pub revision: u64,
}

impl DynamicObstacleChange {
    fn update_hash(&self, hasher: &mut blake3::Hasher) {
        hasher.update(&self.id.raw().to_le_bytes());
        hasher.update(&[self.kind.tag()]);
        match self.previous_shape {
            Some(shape) => {
                hasher.update(&[1]);
                shape.update_hash(hasher);
            }
            None => {
                hasher.update(&[0]);
            }
        }
        match self.current_shape {
            Some(shape) => {
                hasher.update(&[1]);
                shape.update_hash(hasher);
            }
            None => {
                hasher.update(&[0]);
            }
        }
        hasher.update(&self.revision.to_le_bytes());
    }
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct DynamicObstacleBatch {
    changes: Vec<DynamicObstacleChange>,
    from_revision: u64,
    to_revision: u64,
}

impl DynamicObstacleBatch {
    #[must_use]
    pub fn from_changes(changes: Vec<DynamicObstacleChange>) -> Self {
        let from_revision = changes
            .iter()
            .map(|c| c.revision.saturating_sub(1))
            .min()
            .unwrap_or(0);
        let to_revision = changes.iter().map(|c| c.revision).max().unwrap_or(0);
        Self {
            changes,
            from_revision,
            to_revision,
        }
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.changes.is_empty()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.changes.len()
    }

    #[must_use]
    pub fn changes(&self) -> &[DynamicObstacleChange] {
        &self.changes
    }

    #[must_use]
    pub const fn from_revision(&self) -> u64 {
        self.from_revision
    }

    #[must_use]
    pub const fn to_revision(&self) -> u64 {
        self.to_revision
    }
}

#[derive(Debug, Clone)]
struct DynamicObstacleRegistrySnapshot {
    obstacles: BTreeMap<DynamicObstacleId, DynamicObstacle>,
    revision: u64,
    pending_changes: Vec<DynamicObstacleChange>,
    pending_from_revision: u64,
}

#[derive(Debug, Clone, Default)]
pub struct DynamicObstacleRegistry {
    obstacles: BTreeMap<DynamicObstacleId, DynamicObstacle>,
    revision: u64,
    pending_changes: Vec<DynamicObstacleChange>,
    pending_from_revision: u64,
    pie_snapshot: Option<DynamicObstacleRegistrySnapshot>,
}

impl DynamicObstacleRegistry {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.obstacles.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.obstacles.is_empty()
    }

    #[must_use]
    pub fn enabled_count(&self) -> usize {
        self.obstacles.values().filter(|obs| obs.enabled).count()
    }

    #[must_use]
    pub const fn revision(&self) -> u64 {
        self.revision
    }

    #[must_use]
    pub fn get(&self, id: DynamicObstacleId) -> Option<&DynamicObstacle> {
        self.obstacles.get(&id)
    }

    #[must_use]
    pub fn contains(&self, id: DynamicObstacleId) -> bool {
        self.obstacles.contains_key(&id)
    }

    pub fn iter(&self) -> impl Iterator<Item = &DynamicObstacle> {
        self.obstacles.values()
    }

    #[must_use]
    pub fn pending_changes(&self) -> &[DynamicObstacleChange] {
        &self.pending_changes
    }

    pub fn add(
        &mut self,
        id: DynamicObstacleId,
        shape: DynamicObstacleShape,
    ) -> Result<DynamicObstacleChange, DynamicObstacleError> {
        if self.obstacles.contains_key(&id) {
            return Err(DynamicObstacleError::DuplicateObstacle(id));
        }
        Ok(self.upsert(id, shape))
    }

    pub fn update(
        &mut self,
        id: DynamicObstacleId,
        shape: DynamicObstacleShape,
    ) -> Result<DynamicObstacleChange, DynamicObstacleError> {
        if !self.obstacles.contains_key(&id) {
            return Err(DynamicObstacleError::ObstacleNotFound(id));
        }
        Ok(self.upsert(id, shape))
    }

    pub fn upsert(
        &mut self,
        id: DynamicObstacleId,
        shape: DynamicObstacleShape,
    ) -> DynamicObstacleChange {
        let sanitized = shape.sanitized();
        if let Some(existing) = self.obstacles.get_mut(&id) {
            let previous_shape = existing.shape;
            if previous_shape.canonical_eq(sanitized) {
                return DynamicObstacleChange {
                    id,
                    kind: DynamicObstacleChangeKind::Updated,
                    previous_shape: Some(previous_shape),
                    current_shape: Some(sanitized),
                    revision: existing.revision,
                };
            }
            self.revision = self.revision.saturating_add(1);
            existing.shape = sanitized;
            existing.revision = self.revision;
            let change = DynamicObstacleChange {
                id,
                kind: DynamicObstacleChangeKind::Updated,
                previous_shape: Some(previous_shape),
                current_shape: Some(sanitized),
                revision: self.revision,
            };
            self.record_change(change);
            return change;
        }

        self.revision = self.revision.saturating_add(1);
        let obstacle = DynamicObstacle {
            id,
            shape: sanitized,
            enabled: true,
            revision: self.revision,
        };
        self.obstacles.insert(id, obstacle);
        let change = DynamicObstacleChange {
            id,
            kind: DynamicObstacleChangeKind::Added,
            previous_shape: None,
            current_shape: Some(sanitized),
            revision: self.revision,
        };
        self.record_change(change);
        change
    }

    pub fn set_enabled(
        &mut self,
        id: DynamicObstacleId,
        enabled: bool,
    ) -> Result<Option<DynamicObstacleChange>, DynamicObstacleError> {
        let Some(existing) = self.obstacles.get_mut(&id) else {
            return Err(DynamicObstacleError::ObstacleNotFound(id));
        };
        if existing.enabled == enabled {
            return Ok(None);
        }
        self.revision = self.revision.saturating_add(1);
        existing.enabled = enabled;
        existing.revision = self.revision;
        let shape = existing.shape;
        let change = if enabled {
            DynamicObstacleChange {
                id,
                kind: DynamicObstacleChangeKind::Enabled,
                previous_shape: None,
                current_shape: Some(shape),
                revision: self.revision,
            }
        } else {
            DynamicObstacleChange {
                id,
                kind: DynamicObstacleChangeKind::Disabled,
                previous_shape: Some(shape),
                current_shape: None,
                revision: self.revision,
            }
        };
        self.record_change(change);
        Ok(Some(change))
    }

    pub fn remove(&mut self, id: DynamicObstacleId) -> Option<DynamicObstacleChange> {
        let removed = self.obstacles.remove(&id)?;
        self.revision = self.revision.saturating_add(1);
        let change = DynamicObstacleChange {
            id,
            kind: DynamicObstacleChangeKind::Removed,
            previous_shape: Some(removed.shape),
            current_shape: None,
            revision: self.revision,
        };
        self.record_change(change);
        Some(change)
    }

    pub fn take_pending_changes(&mut self) -> DynamicObstacleBatch {
        let from_revision = self.pending_from_revision;
        let to_revision = self.revision;
        let changes = std::mem::take(&mut self.pending_changes);
        self.pending_from_revision = self.revision;
        DynamicObstacleBatch {
            changes,
            from_revision,
            to_revision,
        }
    }

    pub fn clear_pending_changes(&mut self) {
        self.pending_changes.clear();
        self.pending_from_revision = self.revision;
    }

    pub fn reset(&mut self) {
        self.obstacles.clear();
        self.revision = 0;
        self.pending_changes.clear();
        self.pending_from_revision = 0;
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(REGISTRY_HASH_DOMAIN);
        hasher.update(&self.revision.to_le_bytes());
        hasher.update(&(self.obstacles.len() as u64).to_le_bytes());
        for obs in self.obstacles.values() {
            hasher.update(&obs.id.raw().to_le_bytes());
            obs.shape.update_hash(&mut hasher);
            hasher.update(&[u8::from(obs.enabled)]);
            hasher.update(&obs.revision.to_le_bytes());
        }
        hasher.update(&self.pending_from_revision.to_le_bytes());
        hasher.update(&(self.pending_changes.len() as u64).to_le_bytes());
        for change in &self.pending_changes {
            change.update_hash(&mut hasher);
        }
        *hasher.finalize().as_bytes()
    }

    fn record_change(&mut self, change: DynamicObstacleChange) {
        if self.pending_changes.is_empty() {
            self.pending_from_revision = change.revision.saturating_sub(1);
        }
        self.pending_changes.push(change);
    }
}

impl PieParticipant for DynamicObstacleRegistry {
    fn participant_name(&self) -> &'static str {
        "unbound_engine_nav::dynamic_obstacle::registry"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(DynamicObstacleRegistrySnapshot {
            obstacles: self.obstacles.clone(),
            revision: self.revision,
            pending_changes: self.pending_changes.clone(),
            pending_from_revision: self.pending_from_revision,
        });
    }

    fn reset_pie_state(&mut self) {
        self.reset();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(saved) = self.pie_snapshot.take() {
            self.obstacles = saved.obstacles;
            self.revision = saved.revision;
            self.pending_changes = saved.pending_changes;
            self.pending_from_revision = saved.pending_from_revision;
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        DynamicObstacleRegistry::state_hash(self)
    }
}

#[derive(Debug, Clone)]
pub struct StaticNavGrid {
    width: u32,
    height: u32,
    origin: Vec2,
    cell_size: f32,
    blocked: Vec<bool>,
}

impl StaticNavGrid {
    pub fn new(
        width: u32,
        height: u32,
        origin: Vec2,
        cell_size: f32,
    ) -> Result<Self, DynamicObstacleError> {
        if width == 0 || height == 0 {
            return Err(DynamicObstacleError::InvalidDimensions { width, height });
        }
        if !cell_size.is_finite() || cell_size <= 0.0 {
            return Err(DynamicObstacleError::InvalidCellSize(cell_size));
        }
        if !origin.is_finite() {
            return Err(DynamicObstacleError::InvalidOrigin(origin));
        }
        let cell_count = (width as usize)
            .checked_mul(height as usize)
            .ok_or(DynamicObstacleError::GridTooLarge { width, height })?;
        if cell_count > MAX_STATIC_GRID_CELLS {
            return Err(DynamicObstacleError::GridTooLarge { width, height });
        }
        Ok(Self {
            width,
            height,
            origin: sanitize_vec2(origin),
            cell_size,
            blocked: vec![false; cell_count],
        })
    }

    pub fn from_flow_field(flow_field: &FlowFieldGrid) -> Result<Self, DynamicObstacleError> {
        let mut grid = Self::new(
            flow_field.width(),
            flow_field.height(),
            flow_field.origin(),
            flow_field.cell_size(),
        )?;
        for y in 0..grid.height {
            for x in 0..grid.width {
                let coord = GridCoord::new(x, y);
                if flow_field.cost(coord) == Some(IMPASSABLE_CELL) {
                    let _ = grid.set_blocked(coord, true);
                }
            }
        }
        Ok(grid)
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
    pub fn is_blocked(&self, coord: GridCoord) -> bool {
        self.cell_index(coord).is_none_or(|idx| self.blocked[idx])
    }

    pub fn set_blocked(&mut self, coord: GridCoord, blocked: bool) -> bool {
        let Some(idx) = self.cell_index(coord) else {
            return false;
        };
        if self.blocked[idx] == blocked {
            return false;
        }
        self.blocked[idx] = blocked;
        true
    }

    pub fn fill_blocked_rect(
        &mut self,
        min: GridCoord,
        max_inclusive: GridCoord,
        blocked: bool,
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
        let mut modified = 0_usize;
        let w = self.width as usize;
        for y in y0..=y1 {
            let row = y as usize * w;
            for x in x0..=x1 {
                let idx = row + x as usize;
                if self.blocked[idx] != blocked {
                    self.blocked[idx] = blocked;
                    modified += 1;
                }
            }
        }
        modified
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
    pub fn cell_world_bounds(&self, coord: GridCoord) -> Option<(Vec2, Vec2)> {
        if !self.in_bounds(coord) {
            return None;
        }
        let min = self.origin
            + Vec2::new(
                coord.x as f32 * self.cell_size,
                coord.y as f32 * self.cell_size,
            );
        let max = min + Vec2::new(self.cell_size, self.cell_size);
        Some((min, max))
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(STATIC_GRID_HASH_DOMAIN);
        hasher.update(&self.width.to_le_bytes());
        hasher.update(&self.height.to_le_bytes());
        hasher.update(&canonical_f32_bits(self.origin.x).to_le_bytes());
        hasher.update(&canonical_f32_bits(self.origin.y).to_le_bytes());
        hasher.update(&canonical_f32_bits(self.cell_size).to_le_bytes());
        for &cell in &self.blocked {
            hasher.update(&[u8::from(cell)]);
        }
        *hasher.finalize().as_bytes()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum InvalidationReason {
    BlockedByObstacle,
    ObstacleMovedIntoPath,
    ObstacleRemovedNearPath,
    PathEmptyOrDegenerate,
}

impl InvalidationReason {
    const fn tag(self) -> u8 {
        match self {
            Self::BlockedByObstacle => 1,
            Self::ObstacleMovedIntoPath => 2,
            Self::ObstacleRemovedNearPath => 3,
            Self::PathEmptyOrDegenerate => 4,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SegmentInvalidation {
    pub segment_index: usize,
    pub hit_obstacles: Vec<DynamicObstacleId>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathInvalidationReport {
    pub invalidated: bool,
    pub requires_replan: bool,
    pub affected_segment_range: Option<(usize, usize)>,
    pub affected_segments: Vec<SegmentInvalidation>,
    pub hit_obstacle_ids: Vec<DynamicObstacleId>,
    pub reasons: Vec<InvalidationReason>,
    pub registry_revision: u64,
}

impl PathInvalidationReport {
    fn update_hash(&self, hasher: &mut blake3::Hasher) {
        hasher.update(&[u8::from(self.invalidated), u8::from(self.requires_replan)]);
        match self.affected_segment_range {
            Some((start, end)) => {
                hasher.update(&[1]);
                hasher.update(&(start as u64).to_le_bytes());
                hasher.update(&(end as u64).to_le_bytes());
            }
            None => {
                hasher.update(&[0]);
            }
        }
        hasher.update(&(self.affected_segments.len() as u64).to_le_bytes());
        for seg in &self.affected_segments {
            hasher.update(&(seg.segment_index as u64).to_le_bytes());
            hasher.update(&(seg.hit_obstacles.len() as u64).to_le_bytes());
            for id in &seg.hit_obstacles {
                hasher.update(&id.raw().to_le_bytes());
            }
        }
        hasher.update(&(self.hit_obstacle_ids.len() as u64).to_le_bytes());
        for id in &self.hit_obstacle_ids {
            hasher.update(&id.raw().to_le_bytes());
        }
        hasher.update(&(self.reasons.len() as u64).to_le_bytes());
        for reason in &self.reasons {
            hasher.update(&[reason.tag()]);
        }
        hasher.update(&self.registry_revision.to_le_bytes());
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ReplanMode {
    Unchanged,
    LocalSplice,
    GlobalReplan,
}

impl ReplanMode {
    const fn tag(self) -> u8 {
        match self {
            Self::Unchanged => 0,
            Self::LocalSplice => 1,
            Self::GlobalReplan => 2,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ReplanOutcome {
    pub mode: ReplanMode,
    pub report: PathInvalidationReport,
    pub path: Vec<Vec2>,
    pub grid_path: Vec<GridCoord>,
    pub total_cost: u32,
    pub expanded_nodes: u32,
    pub state_hash: [u8; 32],
}

#[derive(Debug, Clone)]
struct PlannerPieSnapshot {
    static_grid: StaticNavGrid,
    agent_clearance: f32,
    local_splice_padding_segments: usize,
    allow_diagonal: bool,
    replan_count: u64,
    last_replan_revision: u64,
}

#[derive(Debug, Clone)]
pub struct PathInvalidationPlanner {
    static_grid: StaticNavGrid,
    agent_clearance: f32,
    local_splice_padding_segments: usize,
    allow_diagonal: bool,
    replan_count: u64,
    last_replan_revision: u64,
    pie_snapshot: Option<PlannerPieSnapshot>,
}

impl PathInvalidationPlanner {
    #[must_use]
    pub fn new(static_grid: StaticNavGrid, agent_clearance: f32) -> Self {
        Self {
            static_grid,
            agent_clearance: sanitize_non_negative_f32(agent_clearance),
            local_splice_padding_segments: 1,
            allow_diagonal: true,
            replan_count: 0,
            last_replan_revision: 0,
            pie_snapshot: None,
        }
    }

    #[must_use]
    pub const fn with_local_splice_padding(mut self, segments: usize) -> Self {
        self.local_splice_padding_segments = segments;
        self
    }

    #[must_use]
    pub const fn with_diagonal_movement(mut self, allow_diagonal: bool) -> Self {
        self.allow_diagonal = allow_diagonal;
        self
    }

    #[must_use]
    pub const fn static_grid(&self) -> &StaticNavGrid {
        &self.static_grid
    }

    pub fn static_grid_mut(&mut self) -> &mut StaticNavGrid {
        &mut self.static_grid
    }

    #[must_use]
    pub const fn agent_clearance(&self) -> f32 {
        self.agent_clearance
    }

    pub fn set_agent_clearance(&mut self, clearance: f32) {
        self.agent_clearance = sanitize_non_negative_f32(clearance);
    }

    #[must_use]
    pub const fn replan_count(&self) -> u64 {
        self.replan_count
    }

    #[must_use]
    pub const fn last_replan_revision(&self) -> u64 {
        self.last_replan_revision
    }

    pub fn reset(&mut self) {
        self.replan_count = 0;
        self.last_replan_revision = 0;
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(PLANNER_HASH_DOMAIN);
        hasher.update(&self.static_grid.state_hash());
        hasher.update(&canonical_f32_bits(self.agent_clearance).to_le_bytes());
        hasher.update(&(self.local_splice_padding_segments as u64).to_le_bytes());
        hasher.update(&[u8::from(self.allow_diagonal)]);
        hasher.update(&self.replan_count.to_le_bytes());
        hasher.update(&self.last_replan_revision.to_le_bytes());
        *hasher.finalize().as_bytes()
    }

    #[must_use]
    pub fn detect_invalidation(
        &self,
        polyline: &[Vec2],
        registry: &DynamicObstacleRegistry,
        batch: Option<&DynamicObstacleBatch>,
    ) -> PathInvalidationReport {
        if polyline.len() < 2 {
            return PathInvalidationReport {
                invalidated: false,
                requires_replan: false,
                affected_segment_range: None,
                affected_segments: Vec::new(),
                hit_obstacle_ids: Vec::new(),
                reasons: vec![InvalidationReason::PathEmptyOrDegenerate],
                registry_revision: registry.revision(),
            };
        }

        let updated_ids: BTreeSet<DynamicObstacleId> = batch
            .into_iter()
            .flat_map(|b| b.changes().iter())
            .filter(|c| c.kind == DynamicObstacleChangeKind::Updated)
            .map(|c| c.id)
            .collect();

        let mut affected_segments = Vec::new();
        let mut all_hit_ids = BTreeSet::new();
        let mut reasons = BTreeSet::new();

        for seg_idx in 0..(polyline.len() - 1) {
            let start = polyline[seg_idx];
            let end = polyline[seg_idx + 1];
            if !start.is_finite() || !end.is_finite() {
                continue;
            }

            let mut seg_hits = BTreeSet::new();

            for obs in registry.iter() {
                if !obs.enabled {
                    continue;
                }
                if obs
                    .shape
                    .intersects_segment(start, end, self.agent_clearance)
                {
                    seg_hits.insert(obs.id);
                    all_hit_ids.insert(obs.id);
                    reasons.insert(InvalidationReason::BlockedByObstacle);
                    if updated_ids.contains(&obs.id) {
                        reasons.insert(InvalidationReason::ObstacleMovedIntoPath);
                    }
                }
            }

            if let Some(change_batch) = batch {
                let removal_margin = self.agent_clearance + self.static_grid.cell_size();
                for change in change_batch.changes() {
                    let check_removed = matches!(
                        change.kind,
                        DynamicObstacleChangeKind::Removed
                            | DynamicObstacleChangeKind::Disabled
                            | DynamicObstacleChangeKind::Updated
                    );
                    if check_removed
                        && let Some(prev_shape) = change.previous_shape
                        && prev_shape.intersects_segment(start, end, removal_margin)
                    {
                        seg_hits.insert(change.id);
                        all_hit_ids.insert(change.id);
                        reasons.insert(InvalidationReason::ObstacleRemovedNearPath);
                    }
                }
            }

            if !seg_hits.is_empty() {
                affected_segments.push(SegmentInvalidation {
                    segment_index: seg_idx,
                    hit_obstacles: seg_hits.into_iter().collect(),
                });
            }
        }

        let affected_segment_range = match (affected_segments.first(), affected_segments.last()) {
            (Some(first), Some(last)) => Some((first.segment_index, last.segment_index)),
            _ => None,
        };
        let invalidated = !affected_segments.is_empty();

        PathInvalidationReport {
            invalidated,
            requires_replan: invalidated,
            affected_segment_range,
            affected_segments,
            hit_obstacle_ids: all_hit_ids.into_iter().collect(),
            reasons: reasons.into_iter().collect(),
            registry_revision: registry.revision(),
        }
    }

    pub fn plan_path(
        &mut self,
        start: Vec2,
        goal: Vec2,
        registry: &DynamicObstacleRegistry,
    ) -> Result<ReplanOutcome, DynamicObstacleError> {
        if !start.is_finite() {
            return Err(DynamicObstacleError::InvalidWaypoint {
                index: 0,
                point: start,
            });
        }
        if !goal.is_finite() {
            return Err(DynamicObstacleError::InvalidWaypoint {
                index: 1,
                point: goal,
            });
        }

        let start_coord = self
            .static_grid
            .world_to_grid(start)
            .ok_or(DynamicObstacleError::OutOfBounds { point: start })?;
        let goal_coord = self
            .static_grid
            .world_to_grid(goal)
            .ok_or(DynamicObstacleError::OutOfBounds { point: goal })?;

        let blocked = self.build_combined_occupancy(registry);
        if self.is_cell_blocked(&blocked, start_coord) {
            return Err(DynamicObstacleError::StartBlocked { coord: start_coord });
        }
        if self.is_cell_blocked(&blocked, goal_coord) {
            return Err(DynamicObstacleError::GoalBlocked { coord: goal_coord });
        }

        let search = self.astar_search(&blocked, start_coord, goal_coord)?;
        let path = self.grid_path_to_world(&search.coords);
        self.replan_count = self.replan_count.saturating_add(1);
        self.last_replan_revision = registry.revision();

        let report = PathInvalidationReport {
            invalidated: false,
            requires_replan: false,
            affected_segment_range: None,
            affected_segments: Vec::new(),
            hit_obstacle_ids: Vec::new(),
            reasons: Vec::new(),
            registry_revision: registry.revision(),
        };

        Ok(self.finalize_outcome(
            ReplanMode::GlobalReplan,
            report,
            path,
            search.coords,
            search.total_cost,
            search.expanded_nodes,
        ))
    }

    pub fn replan_if_invalidated(
        &mut self,
        current_path: &[Vec2],
        registry: &DynamicObstacleRegistry,
        batch: Option<&DynamicObstacleBatch>,
    ) -> Result<ReplanOutcome, DynamicObstacleError> {
        if current_path.len() < 2 {
            return Err(DynamicObstacleError::PathTooShort {
                len: current_path.len(),
            });
        }
        let mut grid_coords = Vec::with_capacity(current_path.len());
        for (idx, &point) in current_path.iter().enumerate() {
            if !point.is_finite() {
                return Err(DynamicObstacleError::InvalidWaypoint { index: idx, point });
            }
            let coord = self
                .static_grid
                .world_to_grid(point)
                .ok_or(DynamicObstacleError::OutOfBounds { point })?;
            grid_coords.push(coord);
        }

        let report = self.detect_invalidation(current_path, registry, batch);
        let blocked = self.build_combined_occupancy(registry);
        let any_waypoint_blocked = grid_coords
            .iter()
            .any(|&coord| self.is_cell_blocked(&blocked, coord));

        if !report.requires_replan && !any_waypoint_blocked {
            let total_cost = estimate_grid_path_cost(&grid_coords);
            return Ok(self.finalize_outcome(
                ReplanMode::Unchanged,
                report,
                current_path.to_vec(),
                grid_coords,
                total_cost,
                0,
            ));
        }

        let start_coord = grid_coords[0];
        let goal_coord = grid_coords[grid_coords.len() - 1];
        if self.is_cell_blocked(&blocked, start_coord) {
            return Err(DynamicObstacleError::StartBlocked { coord: start_coord });
        }
        if self.is_cell_blocked(&blocked, goal_coord) {
            return Err(DynamicObstacleError::GoalBlocked { coord: goal_coord });
        }

        // Try local splice when a strict interior sub-range is invalidated.
        if let Some((first_seg, last_seg)) = report.affected_segment_range {
            let mut anchor_start = first_seg.saturating_sub(self.local_splice_padding_segments);
            let mut anchor_end = (last_seg + 1 + self.local_splice_padding_segments)
                .min(grid_coords.len().saturating_sub(1));

            while anchor_start > 0 && self.is_cell_blocked(&blocked, grid_coords[anchor_start]) {
                anchor_start -= 1;
            }
            while anchor_end + 1 < grid_coords.len()
                && self.is_cell_blocked(&blocked, grid_coords[anchor_end])
            {
                anchor_end += 1;
            }

            let is_strict_local = anchor_start > 0 || anchor_end + 1 < grid_coords.len();
            if is_strict_local
                && !self.is_cell_blocked(&blocked, grid_coords[anchor_start])
                && !self.is_cell_blocked(&blocked, grid_coords[anchor_end])
                && let Ok(local_search) =
                    self.astar_search(&blocked, grid_coords[anchor_start], grid_coords[anchor_end])
            {
                let mut spliced_grid = Vec::with_capacity(
                    anchor_start + local_search.coords.len() + (grid_coords.len() - anchor_end - 1),
                );
                spliced_grid.extend_from_slice(&grid_coords[..anchor_start]);
                spliced_grid.extend_from_slice(&local_search.coords);
                spliced_grid.extend_from_slice(&grid_coords[anchor_end + 1..]);
                spliced_grid.dedup();

                let spliced_world = self.grid_path_to_world(&spliced_grid);
                let total_cost = estimate_grid_path_cost(&spliced_grid);
                self.replan_count = self.replan_count.saturating_add(1);
                self.last_replan_revision = registry.revision();

                return Ok(self.finalize_outcome(
                    ReplanMode::LocalSplice,
                    report,
                    spliced_world,
                    spliced_grid,
                    total_cost,
                    local_search.expanded_nodes,
                ));
            }
        }

        let global_search = self.astar_search(&blocked, start_coord, goal_coord)?;
        let global_world = self.grid_path_to_world(&global_search.coords);
        self.replan_count = self.replan_count.saturating_add(1);
        self.last_replan_revision = registry.revision();

        Ok(self.finalize_outcome(
            ReplanMode::GlobalReplan,
            report,
            global_world,
            global_search.coords,
            global_search.total_cost,
            global_search.expanded_nodes,
        ))
    }

    fn build_combined_occupancy(&self, registry: &DynamicObstacleRegistry) -> Vec<bool> {
        let mut blocked = self.static_grid.blocked.clone();
        let width = self.static_grid.width;
        let height = self.static_grid.height;
        let origin = self.static_grid.origin;
        let cell_size = self.static_grid.cell_size;

        for obs in registry.iter() {
            if !obs.enabled {
                continue;
            }
            let (min_w, max_w) = obs.shape.expanded_bounds(self.agent_clearance);
            let min_gx = ((min_w.x - origin.x) / cell_size).floor();
            let max_gx = ((max_w.x - origin.x) / cell_size).floor();
            let min_gy = ((min_w.y - origin.y) / cell_size).floor();
            let max_gy = ((max_w.y - origin.y) / cell_size).floor();

            if !min_gx.is_finite()
                || !max_gx.is_finite()
                || !min_gy.is_finite()
                || !max_gy.is_finite()
                || max_gx < 0.0
                || max_gy < 0.0
                || min_gx >= width as f32
                || min_gy >= height as f32
            {
                continue;
            }

            let x0 = min_gx.max(0.0) as u32;
            let x1 = (max_gx.max(0.0) as u32).min(width.saturating_sub(1));
            let y0 = min_gy.max(0.0) as u32;
            let y1 = (max_gy.max(0.0) as u32).min(height.saturating_sub(1));

            for y in y0..=y1 {
                let row = y as usize * width as usize;
                for x in x0..=x1 {
                    let idx = row + x as usize;
                    if blocked[idx] {
                        continue;
                    }
                    let coord = GridCoord::new(x, y);
                    if let Some((cell_min, cell_max)) = self.static_grid.cell_world_bounds(coord)
                        && obs
                            .shape
                            .intersects_aabb(cell_min, cell_max, self.agent_clearance)
                    {
                        blocked[idx] = true;
                    }
                }
            }
        }

        blocked
    }

    #[inline]
    fn is_cell_blocked(&self, blocked: &[bool], coord: GridCoord) -> bool {
        self.static_grid
            .cell_index(coord)
            .is_none_or(|idx| blocked[idx])
    }

    fn astar_search(
        &self,
        blocked: &[bool],
        start: GridCoord,
        goal: GridCoord,
    ) -> Result<AStarResult, DynamicObstacleError> {
        if start == goal {
            return Ok(AStarResult {
                coords: vec![start],
                total_cost: 0,
                expanded_nodes: 1,
            });
        }

        let w = self.static_grid.width as usize;
        let h = self.static_grid.height as usize;
        let total_cells = w * h;
        let start_idx = start.y as usize * w + start.x as usize;
        let goal_idx = goal.y as usize * w + goal.x as usize;

        let mut g_score = vec![u32::MAX; total_cells];
        let mut came_from = vec![u32::MAX; total_cells];
        let mut closed = vec![false; total_cells];
        let mut open: BinaryHeap<Reverse<(u32, u32, u32, u32)>> = BinaryHeap::new();

        g_score[start_idx] = 0;
        let start_h = octile_heuristic(start, goal, self.allow_diagonal);
        open.push(Reverse((start_h, start_h, start.y, start.x)));

        let mut expanded_nodes = 0_u32;

        while let Some(Reverse((_, _, cy, cx))) = open.pop() {
            let current_idx = cy as usize * w + cx as usize;
            if closed[current_idx] {
                continue;
            }
            closed[current_idx] = true;
            expanded_nodes = expanded_nodes.saturating_add(1);

            if current_idx == goal_idx {
                let mut coords = Vec::new();
                let mut cursor = goal_idx;
                coords.push(goal);
                while cursor != start_idx {
                    let prev = came_from[cursor] as usize;
                    if prev >= total_cells {
                        return Err(DynamicObstacleError::NoPathFound { start, goal });
                    }
                    let px = (prev % w) as u32;
                    let py = (prev / w) as u32;
                    coords.push(GridCoord::new(px, py));
                    cursor = prev;
                }
                coords.reverse();
                return Ok(AStarResult {
                    coords,
                    total_cost: g_score[goal_idx],
                    expanded_nodes,
                });
            }

            let current_g = g_score[current_idx];

            for &(dx, dy, step_cost) in &CARDINAL_NEIGHBORS {
                let nx_i = cx as i32 + dx;
                let ny_i = cy as i32 + dy;
                if nx_i < 0
                    || ny_i < 0
                    || nx_i >= self.static_grid.width as i32
                    || ny_i >= self.static_grid.height as i32
                {
                    continue;
                }
                let nx = nx_i as u32;
                let ny = ny_i as u32;
                let n_idx = ny as usize * w + nx as usize;
                if closed[n_idx] || blocked[n_idx] {
                    continue;
                }
                let tentative_g = current_g.saturating_add(step_cost);
                if tentative_g < g_score[n_idx] {
                    g_score[n_idx] = tentative_g;
                    came_from[n_idx] = current_idx as u32;
                    let nh = octile_heuristic(GridCoord::new(nx, ny), goal, self.allow_diagonal);
                    open.push(Reverse((tentative_g.saturating_add(nh), nh, ny, nx)));
                }
            }

            if self.allow_diagonal {
                for &(dx, dy, step_cost) in &DIAGONAL_NEIGHBORS {
                    let nx_i = cx as i32 + dx;
                    let ny_i = cy as i32 + dy;
                    if nx_i < 0
                        || ny_i < 0
                        || nx_i >= self.static_grid.width as i32
                        || ny_i >= self.static_grid.height as i32
                    {
                        continue;
                    }
                    let nx = nx_i as u32;
                    let ny = ny_i as u32;
                    let n_idx = ny as usize * w + nx as usize;
                    if closed[n_idx] || blocked[n_idx] {
                        continue;
                    }
                    // Prevent diagonal corner-cutting across blocked orthogonal neighbors.
                    let ortho_a = cy as usize * w + nx as usize;
                    let ortho_b = ny as usize * w + cx as usize;
                    if blocked[ortho_a] || blocked[ortho_b] {
                        continue;
                    }
                    let tentative_g = current_g.saturating_add(step_cost);
                    if tentative_g < g_score[n_idx] {
                        g_score[n_idx] = tentative_g;
                        came_from[n_idx] = current_idx as u32;
                        let nh =
                            octile_heuristic(GridCoord::new(nx, ny), goal, self.allow_diagonal);
                        open.push(Reverse((tentative_g.saturating_add(nh), nh, ny, nx)));
                    }
                }
            }
        }

        Err(DynamicObstacleError::NoPathFound { start, goal })
    }

    fn grid_path_to_world(&self, coords: &[GridCoord]) -> Vec<Vec2> {
        coords
            .iter()
            .filter_map(|&c| self.static_grid.grid_to_world_center(c))
            .collect()
    }

    fn finalize_outcome(
        &self,
        mode: ReplanMode,
        report: PathInvalidationReport,
        path: Vec<Vec2>,
        grid_path: Vec<GridCoord>,
        total_cost: u32,
        expanded_nodes: u32,
    ) -> ReplanOutcome {
        let mut hasher = blake3::Hasher::new();
        hasher.update(OUTCOME_HASH_DOMAIN);
        hasher.update(&[mode.tag()]);
        report.update_hash(&mut hasher);
        hasher.update(&(path.len() as u64).to_le_bytes());
        for pt in &path {
            hasher.update(&canonical_f32_bits(pt.x).to_le_bytes());
            hasher.update(&canonical_f32_bits(pt.y).to_le_bytes());
        }
        hasher.update(&(grid_path.len() as u64).to_le_bytes());
        for coord in &grid_path {
            hasher.update(&coord.x.to_le_bytes());
            hasher.update(&coord.y.to_le_bytes());
        }
        hasher.update(&total_cost.to_le_bytes());
        hasher.update(&expanded_nodes.to_le_bytes());
        let state_hash = *hasher.finalize().as_bytes();

        ReplanOutcome {
            mode,
            report,
            path,
            grid_path,
            total_cost,
            expanded_nodes,
            state_hash,
        }
    }
}

impl PieParticipant for PathInvalidationPlanner {
    fn participant_name(&self) -> &'static str {
        "unbound_engine_nav::dynamic_obstacle::planner"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(PlannerPieSnapshot {
            static_grid: self.static_grid.clone(),
            agent_clearance: self.agent_clearance,
            local_splice_padding_segments: self.local_splice_padding_segments,
            allow_diagonal: self.allow_diagonal,
            replan_count: self.replan_count,
            last_replan_revision: self.last_replan_revision,
        });
    }

    fn reset_pie_state(&mut self) {
        self.reset();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(saved) = self.pie_snapshot.take() {
            self.static_grid = saved.static_grid;
            self.agent_clearance = saved.agent_clearance;
            self.local_splice_padding_segments = saved.local_splice_padding_segments;
            self.allow_diagonal = saved.allow_diagonal;
            self.replan_count = saved.replan_count;
            self.last_replan_revision = saved.last_replan_revision;
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        PathInvalidationPlanner::state_hash(self)
    }
}

struct AStarResult {
    coords: Vec<GridCoord>,
    total_cost: u32,
    expanded_nodes: u32,
}

#[inline]
fn octile_heuristic(a: GridCoord, b: GridCoord, allow_diagonal: bool) -> u32 {
    let dx = a.x.abs_diff(b.x);
    let dy = a.y.abs_diff(b.y);
    if allow_diagonal {
        let diag = dx.min(dy);
        let straight = dx.max(dy) - diag;
        diag.saturating_mul(DIAGONAL_COST)
            .saturating_add(straight.saturating_mul(CARDINAL_COST))
    } else {
        dx.saturating_add(dy).saturating_mul(CARDINAL_COST)
    }
}

fn estimate_grid_path_cost(coords: &[GridCoord]) -> u32 {
    let mut total = 0_u32;
    for pair in coords.windows(2) {
        let dx = pair[0].x.abs_diff(pair[1].x);
        let dy = pair[0].y.abs_diff(pair[1].y);
        let step = if dx > 0 && dy > 0 {
            dx.min(dy)
                .saturating_mul(DIAGONAL_COST)
                .saturating_add(dx.abs_diff(dy).saturating_mul(CARDINAL_COST))
        } else {
            dx.saturating_add(dy).saturating_mul(CARDINAL_COST)
        };
        total = total.saturating_add(step);
    }
    total
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shape_sanitization_cleans_non_finite_values() {
        let circle =
            DynamicObstacleShape::circle(Vec2::new(f32::NAN, f32::INFINITY), f32::NEG_INFINITY);
        assert_eq!(
            circle,
            DynamicObstacleShape::Circle {
                center: Vec2::ZERO,
                radius: 0.0,
            }
        );

        let aabb = DynamicObstacleShape::aabb(
            Vec2::new(5.0, f32::NAN),
            Vec2::new(-2.0, f32::NEG_INFINITY),
        );
        assert_eq!(
            aabb,
            DynamicObstacleShape::Aabb {
                min: Vec2::new(-2.0, 0.0),
                max: Vec2::new(5.0, 0.0),
            }
        );
    }

    #[test]
    fn segment_intersection_handles_circle_and_aabb_accurately() {
        let circle = DynamicObstacleShape::circle(Vec2::new(5.0, 0.0), 1.0);
        assert!(circle.intersects_segment(Vec2::new(0.0, 0.0), Vec2::new(10.0, 0.0), 0.0));
        assert!(!circle.intersects_segment(Vec2::new(0.0, 2.5), Vec2::new(10.0, 2.5), 0.0));
        assert!(circle.intersects_segment(Vec2::new(0.0, 1.4), Vec2::new(10.0, 1.4), 0.5));

        let aabb = DynamicObstacleShape::aabb(Vec2::new(4.0, -1.0), Vec2::new(6.0, 1.0));
        assert!(aabb.intersects_segment(Vec2::new(0.0, 0.0), Vec2::new(10.0, 0.0), 0.0));
        assert!(!aabb.intersects_segment(Vec2::new(0.0, 2.0), Vec2::new(10.0, 2.0), 0.0));
        assert!(aabb.intersects_segment(Vec2::new(0.0, 1.4), Vec2::new(10.0, 1.4), 0.5));
    }

    #[test]
    fn registry_crud_enable_disable_and_reset_are_deterministic() {
        let mut reg = DynamicObstacleRegistry::new();
        let id_a = DynamicObstacleId::new(10);
        let id_b = DynamicObstacleId::new(2);

        let add_a = reg
            .add(id_a, DynamicObstacleShape::circle(Vec2::new(3.0, 3.0), 1.0))
            .unwrap_or_else(|err| panic!("add_a failed: {err}"));
        assert_eq!(add_a.kind, DynamicObstacleChangeKind::Added);
        assert_eq!(
            reg.add(id_a, DynamicObstacleShape::circle(Vec2::ZERO, 1.0)),
            Err(DynamicObstacleError::DuplicateObstacle(id_a))
        );

        let _ = reg.upsert(
            id_b,
            DynamicObstacleShape::aabb(Vec2::new(1.0, 1.0), Vec2::new(2.0, 2.0)),
        );
        let ids: Vec<u64> = reg.iter().map(|o| o.id.raw()).collect();
        assert_eq!(ids, vec![2, 10]);

        let disabled = reg
            .set_enabled(id_a, false)
            .unwrap_or_else(|err| panic!("disable failed: {err}"));
        assert_eq!(
            disabled.map(|c| c.kind),
            Some(DynamicObstacleChangeKind::Disabled)
        );
        assert_eq!(reg.enabled_count(), 1);

        let batch = reg.take_pending_changes();
        assert_eq!(batch.len(), 3);
        assert!(reg.pending_changes().is_empty());

        reg.reset();
        assert!(reg.is_empty());
        assert_eq!(reg.revision(), 0);
        assert_eq!(
            reg.state_hash(),
            DynamicObstacleRegistry::new().state_hash()
        );
    }
}
