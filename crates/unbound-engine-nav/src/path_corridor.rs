use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};
use std::fmt;

use unbound_engine_core::math::{Vec2, Vec3};
use unbound_engine_core::{PieParticipant, canonical_f32_bits};

use crate::dynamic_obstacle::{DynamicObstacleId, DynamicObstacleRegistry};
use crate::off_mesh_link::{OffMeshLinkId, OffMeshLinkKind};

const CORRIDOR_HASH_DOMAIN: &[u8] = b"unbound_engine_nav::path_corridor::corridor::v1";
const MANAGER_HASH_DOMAIN: &[u8] = b"unbound_engine_nav::path_corridor::manager::v1";
const TOPOLOGY_HASH_DOMAIN: &[u8] = b"unbound_engine_nav::path_corridor::topology::v1";

const COORD_QUANTIZATION_SCALE: f64 = 10_000.0;
const MAX_QUANTIZED_ABS: f64 = 1.0e14;
const TRIAREA_EPSILON: f64 = 1.0e-9;
const POINT_EQUAL_EPSILON_SQ: f64 = 1.0e-8;
const DEFAULT_DEVIATION_THRESHOLD: f32 = 1.5;
const DEFAULT_STALL_PROGRESS_EPSILON: f32 = 0.05;
const DEFAULT_STALL_TICK_THRESHOLD: u32 = 30;
const DEFAULT_AGENT_CLEARANCE: f32 = 0.4;
const DEFAULT_MAX_LOCAL_REPAIR_EXPANSIONS: usize = 64;
const DEFAULT_MAX_LOOKAHEAD_CORNERS: usize = 4;
const DEFAULT_GOAL_REACHED_EPSILON: f32 = 0.15;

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
fn sanitize_vec3(v: Vec3) -> Vec3 {
    Vec3::new(sanitize_f32(v.x), sanitize_f32(v.y), sanitize_f32(v.z))
}

#[inline]
fn quantize_coord(value: f32) -> i64 {
    let clean = f64::from(sanitize_f32(value));
    let scaled = (clean * COORD_QUANTIZATION_SCALE).round();
    if !scaled.is_finite() {
        0
    } else if scaled >= MAX_QUANTIZED_ABS {
        MAX_QUANTIZED_ABS as i64
    } else if scaled <= -MAX_QUANTIZED_ABS {
        -(MAX_QUANTIZED_ABS as i64)
    } else {
        scaled as i64
    }
}

#[inline]
fn quantize_distance(distance: f64) -> u64 {
    if !distance.is_finite() || distance <= 0.0 {
        return 0;
    }
    let scaled = (distance * COORD_QUANTIZATION_SCALE).round();
    if !scaled.is_finite() || scaled <= 0.0 {
        0
    } else if scaled >= (u64::MAX / 2) as f64 {
        u64::MAX / 2
    } else {
        scaled as u64
    }
}

#[inline]
fn hash_str(hasher: &mut blake3::Hasher, value: &str) {
    hasher.update(&(value.len() as u64).to_le_bytes());
    hasher.update(value.as_bytes());
}

#[inline]
fn hash_quantized_vec3(hasher: &mut blake3::Hasher, v: Vec3) {
    let q = QuantizedPoint3::from_vec3(v);
    q.update_hash(hasher);
}

#[inline]
fn tri_area_2d_xz(a: Vec3, b: Vec3, c: Vec3) -> f64 {
    let abx = f64::from(b.x) - f64::from(a.x);
    let abz = f64::from(b.z) - f64::from(a.z);
    let acx = f64::from(c.x) - f64::from(a.x);
    let acz = f64::from(c.z) - f64::from(a.z);
    acx * abz - abx * acz
}

#[inline]
fn dist_sq_xz(a: Vec3, b: Vec3) -> f64 {
    let dx = f64::from(b.x) - f64::from(a.x);
    let dz = f64::from(b.z) - f64::from(a.z);
    dx * dx + dz * dz
}

#[inline]
fn points_equal_xz(a: Vec3, b: Vec3) -> bool {
    dist_sq_xz(a, b) <= POINT_EQUAL_EPSILON_SQ
}

#[inline]
fn point_to_segment_dist_sq_xz(point: Vec3, seg_a: Vec3, seg_b: Vec3) -> f64 {
    let px = f64::from(point.x);
    let pz = f64::from(point.z);
    let ax = f64::from(seg_a.x);
    let az = f64::from(seg_a.z);
    let bx = f64::from(seg_b.x);
    let bz = f64::from(seg_b.z);
    let abx = bx - ax;
    let abz = bz - az;
    let len_sq = abx * abx + abz * abz;
    let t = if len_sq <= 1.0e-18 {
        0.0
    } else {
        (((px - ax) * abx + (pz - az) * abz) / len_sq).clamp(0.0, 1.0)
    };
    let cx = ax + abx * t;
    let cz = az + abz * t;
    let dx = px - cx;
    let dz = pz - cz;
    dx * dx + dz * dz
}

#[inline]
fn vec3_to_xz(v: Vec3) -> Vec2 {
    Vec2::new(sanitize_f32(v.x), sanitize_f32(v.z))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct QuantizedPoint3 {
    pub x: i64,
    pub y: i64,
    pub z: i64,
}

impl QuantizedPoint3 {
    #[must_use]
    pub fn from_vec3(v: Vec3) -> Self {
        Self {
            x: quantize_coord(v.x),
            y: quantize_coord(v.y),
            z: quantize_coord(v.z),
        }
    }

    #[must_use]
    pub fn to_vec3(self) -> Vec3 {
        Vec3::new(
            (self.x as f64 / COORD_QUANTIZATION_SCALE) as f32,
            (self.y as f64 / COORD_QUANTIZATION_SCALE) as f32,
            (self.z as f64 / COORD_QUANTIZATION_SCALE) as f32,
        )
    }

    fn update_hash(self, hasher: &mut blake3::Hasher) {
        hasher.update(&self.x.to_le_bytes());
        hasher.update(&self.y.to_le_bytes());
        hasher.update(&self.z.to_le_bytes());
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct CorridorPolyId(u64);

impl CorridorPolyId {
    #[must_use]
    pub const fn new(raw: u64) -> Self {
        Self(raw)
    }

    #[must_use]
    pub const fn raw(self) -> u64 {
        self.0
    }
}

impl From<u64> for CorridorPolyId {
    fn from(value: u64) -> Self {
        Self(value)
    }
}

impl From<CorridorPolyId> for u64 {
    fn from(value: CorridorPolyId) -> Self {
        value.0
    }
}

impl fmt::Display for CorridorPolyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CorridorPolyId({})", self.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct CorridorAgentId(u64);

impl CorridorAgentId {
    #[must_use]
    pub const fn new(raw: u64) -> Self {
        Self(raw)
    }

    #[must_use]
    pub const fn raw(self) -> u64 {
        self.0
    }
}

impl From<u64> for CorridorAgentId {
    fn from(value: u64) -> Self {
        Self(value)
    }
}

impl From<CorridorAgentId> for u64 {
    fn from(value: CorridorAgentId) -> Self {
        value.0
    }
}

impl fmt::Display for CorridorAgentId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CorridorAgentId({})", self.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum PathCorridorError {
    DuplicateAgent(CorridorAgentId),
    AgentNotFound(CorridorAgentId),
    EmptyCorridor,
    InvalidPosition(Vec3),
    InvalidThreshold(f32),
    CorridorLengthMismatch {
        poly_count: usize,
        portal_count: usize,
    },
    PolygonNotFound(CorridorPolyId),
    OffMeshLinkMismatch {
        expected: Option<OffMeshLinkId>,
        found: Option<OffMeshLinkId>,
    },
}

impl fmt::Display for PathCorridorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::DuplicateAgent(id) => write!(f, "duplicate corridor agent: {id}"),
            Self::AgentNotFound(id) => write!(f, "corridor agent not found: {id}"),
            Self::EmptyCorridor => write!(f, "path corridor is empty"),
            Self::InvalidPosition(pos) => {
                write!(
                    f,
                    "invalid non-finite position: ({}, {}, {})",
                    pos.x, pos.y, pos.z
                )
            }
            Self::InvalidThreshold(val) => write!(f, "invalid threshold value: {val}"),
            Self::CorridorLengthMismatch {
                poly_count,
                portal_count,
            } => write!(
                f,
                "corridor portal count mismatch: {poly_count} polygons require {} portals, got {portal_count}",
                poly_count.saturating_sub(1)
            ),
            Self::PolygonNotFound(id) => write!(f, "corridor polygon not found: {id}"),
            Self::OffMeshLinkMismatch { expected, found } => {
                write!(
                    f,
                    "off-mesh link mismatch: expected {expected:?}, found {found:?}"
                )
            }
        }
    }
}

impl std::error::Error for PathCorridorError {}

#[derive(Debug, Clone, PartialEq)]
pub struct CorridorOffMeshTransition {
    pub link_id: OffMeshLinkId,
    pub kind: OffMeshLinkKind,
    pub entry_pos: Vec3,
    pub exit_pos: Vec3,
    pub target_poly: CorridorPolyId,
    pub handoff_tag: String,
}

impl CorridorOffMeshTransition {
    #[must_use]
    pub fn new(
        link_id: OffMeshLinkId,
        kind: OffMeshLinkKind,
        entry_pos: Vec3,
        exit_pos: Vec3,
        target_poly: CorridorPolyId,
    ) -> Self {
        Self {
            link_id,
            kind,
            entry_pos: sanitize_vec3(entry_pos),
            exit_pos: sanitize_vec3(exit_pos),
            target_poly,
            handoff_tag: kind.default_handoff_tag().to_owned(),
        }
    }

    #[must_use]
    pub fn with_handoff_tag(mut self, tag: impl Into<String>) -> Self {
        let tag_str = tag.into();
        if tag_str.is_empty() {
            self.handoff_tag = self.kind.default_handoff_tag().to_owned();
        } else {
            self.handoff_tag = tag_str;
        }
        self
    }

    #[must_use]
    pub fn sanitized(mut self) -> Self {
        self.entry_pos = sanitize_vec3(self.entry_pos);
        self.exit_pos = sanitize_vec3(self.exit_pos);
        if self.handoff_tag.is_empty() {
            self.handoff_tag = self.kind.default_handoff_tag().to_owned();
        }
        self
    }

    fn update_hash(&self, hasher: &mut blake3::Hasher) {
        hasher.update(&self.link_id.raw().to_le_bytes());
        hasher.update(&[self.kind.tag()]);
        hash_quantized_vec3(hasher, self.entry_pos);
        hash_quantized_vec3(hasher, self.exit_pos);
        hasher.update(&self.target_poly.raw().to_le_bytes());
        hash_str(hasher, &self.handoff_tag);
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct CorridorPortal {
    pub from_poly: CorridorPolyId,
    pub to_poly: CorridorPolyId,
    pub left: Vec3,
    pub right: Vec3,
    pub off_mesh_link: Option<CorridorOffMeshTransition>,
}

impl CorridorPortal {
    #[must_use]
    pub fn new(
        from_poly: CorridorPolyId,
        to_poly: CorridorPolyId,
        left: Vec3,
        right: Vec3,
    ) -> Self {
        Self {
            from_poly,
            to_poly,
            left: sanitize_vec3(left),
            right: sanitize_vec3(right),
            off_mesh_link: None,
        }
    }

    #[must_use]
    pub fn from_edge_oriented(
        from_poly: CorridorPolyId,
        to_poly: CorridorPolyId,
        edge_a: Vec3,
        edge_b: Vec3,
        reference_from_pos: Vec3,
    ) -> Self {
        let a = sanitize_vec3(edge_a);
        let b = sanitize_vec3(edge_b);
        let r = sanitize_vec3(reference_from_pos);
        if tri_area_2d_xz(r, a, b) >= 0.0 {
            Self::new(from_poly, to_poly, a, b)
        } else {
            Self::new(from_poly, to_poly, b, a)
        }
    }

    #[must_use]
    pub fn off_mesh(
        from_poly: CorridorPolyId,
        to_poly: CorridorPolyId,
        transition: CorridorOffMeshTransition,
    ) -> Self {
        let clean = transition.sanitized();
        let entry = clean.entry_pos;
        Self {
            from_poly,
            to_poly,
            left: entry,
            right: entry,
            off_mesh_link: Some(clean),
        }
    }

    #[must_use]
    pub fn sanitized(mut self) -> Self {
        self.left = sanitize_vec3(self.left);
        self.right = sanitize_vec3(self.right);
        self.off_mesh_link = self.off_mesh_link.map(CorridorOffMeshTransition::sanitized);
        self
    }

    #[must_use]
    pub fn midpoint(&self) -> Vec3 {
        sanitize_vec3((self.left + self.right) * 0.5)
    }

    #[must_use]
    pub fn is_degenerate(&self) -> bool {
        points_equal_xz(self.left, self.right)
    }

    fn update_hash(&self, hasher: &mut blake3::Hasher) {
        hasher.update(&self.from_poly.raw().to_le_bytes());
        hasher.update(&self.to_poly.raw().to_le_bytes());
        hash_quantized_vec3(hasher, self.left);
        hash_quantized_vec3(hasher, self.right);
        match &self.off_mesh_link {
            Some(link) => {
                hasher.update(&[1]);
                link.update_hash(hasher);
            }
            None => {
                hasher.update(&[0]);
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct CorridorPolygon {
    pub id: CorridorPolyId,
    pub center: Vec3,
    pub radius: f32,
    pub vertices: Vec<Vec3>,
}

impl CorridorPolygon {
    #[must_use]
    pub fn from_center_radius(id: CorridorPolyId, center: Vec3, radius: f32) -> Self {
        Self {
            id,
            center: sanitize_vec3(center),
            radius: sanitize_non_negative_f32(radius),
            vertices: Vec::new(),
        }
    }

    #[must_use]
    pub fn from_vertices(id: CorridorPolyId, vertices: Vec<Vec3>) -> Self {
        let clean_verts: Vec<Vec3> = vertices.into_iter().map(sanitize_vec3).collect();
        if clean_verts.is_empty() {
            return Self::from_center_radius(id, Vec3::ZERO, 0.0);
        }
        let mut sx = 0.0_f64;
        let mut sy = 0.0_f64;
        let mut sz = 0.0_f64;
        for v in &clean_verts {
            sx += f64::from(v.x);
            sy += f64::from(v.y);
            sz += f64::from(v.z);
        }
        let inv = 1.0 / clean_verts.len() as f64;
        let center = sanitize_vec3(Vec3::new(
            (sx * inv) as f32,
            (sy * inv) as f32,
            (sz * inv) as f32,
        ));
        let mut max_dist_sq = 0.0_f64;
        for v in &clean_verts {
            max_dist_sq = max_dist_sq.max(dist_sq_xz(center, *v));
        }
        Self {
            id,
            center,
            radius: sanitize_non_negative_f32(max_dist_sq.sqrt() as f32),
            vertices: clean_verts,
        }
    }

    #[must_use]
    pub fn contains_point_xz(&self, point: Vec3) -> bool {
        if !point.is_finite() {
            return false;
        }
        if self.vertices.len() >= 3 {
            let mut has_pos = false;
            let mut has_neg = false;
            let n = self.vertices.len();
            for i in 0..n {
                let a = self.vertices[i];
                let b = self.vertices[(i + 1) % n];
                let area = tri_area_2d_xz(a, b, point);
                if area > TRIAREA_EPSILON {
                    has_pos = true;
                } else if area < -TRIAREA_EPSILON {
                    has_neg = true;
                }
                if has_pos && has_neg {
                    return false;
                }
            }
            return true;
        }
        let r = f64::from(sanitize_non_negative_f32(self.radius));
        dist_sq_xz(self.center, point) <= r * r + TRIAREA_EPSILON
    }

    #[must_use]
    pub fn distance_to_point_xz(&self, point: Vec3) -> f32 {
        if !point.is_finite() {
            return 0.0;
        }
        if self.contains_point_xz(point) {
            return 0.0;
        }
        if self.vertices.len() >= 3 {
            let n = self.vertices.len();
            let mut min_sq = f64::INFINITY;
            for i in 0..n {
                let a = self.vertices[i];
                let b = self.vertices[(i + 1) % n];
                min_sq = min_sq.min(point_to_segment_dist_sq_xz(point, a, b));
            }
            return sanitize_non_negative_f32(min_sq.sqrt() as f32);
        }
        let dist = dist_sq_xz(self.center, point).sqrt()
            - f64::from(sanitize_non_negative_f32(self.radius));
        sanitize_non_negative_f32(dist.max(0.0) as f32)
    }

    fn update_hash(&self, hasher: &mut blake3::Hasher) {
        hasher.update(&self.id.raw().to_le_bytes());
        hash_quantized_vec3(hasher, self.center);
        hasher.update(&canonical_f32_bits(sanitize_non_negative_f32(self.radius)).to_le_bytes());
        hasher.update(&(self.vertices.len() as u64).to_le_bytes());
        for &v in &self.vertices {
            hash_quantized_vec3(hasher, v);
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct CorridorNavTopology {
    polygons: BTreeMap<CorridorPolyId, CorridorPolygon>,
    portals: BTreeMap<(CorridorPolyId, CorridorPolyId), CorridorPortal>,
    adjacency: BTreeMap<CorridorPolyId, BTreeSet<CorridorPolyId>>,
}

impl CorridorNavTopology {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn polygon_count(&self) -> usize {
        self.polygons.len()
    }

    #[must_use]
    pub fn portal_count(&self) -> usize {
        self.portals.len()
    }

    #[must_use]
    pub fn polygon(&self, id: CorridorPolyId) -> Option<&CorridorPolygon> {
        self.polygons.get(&id)
    }

    #[must_use]
    pub fn portal_between(
        &self,
        from: CorridorPolyId,
        to: CorridorPolyId,
    ) -> Option<&CorridorPortal> {
        self.portals.get(&(from, to))
    }

    pub fn add_polygon(&mut self, polygon: CorridorPolygon) {
        self.polygons.insert(polygon.id, polygon);
    }

    pub fn add_portal(&mut self, portal: CorridorPortal) {
        let clean = portal.sanitized();
        let from = clean.from_poly;
        let to = clean.to_poly;
        self.portals.insert((from, to), clean);
        self.adjacency.entry(from).or_default().insert(to);
    }

    pub fn add_bidirectional_portal(
        &mut self,
        poly_a: CorridorPolyId,
        poly_b: CorridorPolyId,
        left_a_to_b: Vec3,
        right_a_to_b: Vec3,
    ) {
        self.add_portal(CorridorPortal::new(
            poly_a,
            poly_b,
            left_a_to_b,
            right_a_to_b,
        ));
        self.add_portal(CorridorPortal::new(
            poly_b,
            poly_a,
            right_a_to_b,
            left_a_to_b,
        ));
    }

    pub fn add_off_mesh_portal(
        &mut self,
        from_poly: CorridorPolyId,
        to_poly: CorridorPolyId,
        transition: CorridorOffMeshTransition,
    ) {
        self.add_portal(CorridorPortal::off_mesh(from_poly, to_poly, transition));
    }

    #[must_use]
    pub fn find_nearest_polygon(&self, pos: Vec3) -> Option<(CorridorPolyId, f32)> {
        if !pos.is_finite() || self.polygons.is_empty() {
            return None;
        }
        let clean = sanitize_vec3(pos);
        let mut best: Option<(u64, u64, CorridorPolyId, f32)> = None;
        for poly in self.polygons.values() {
            let edge_dist = f64::from(poly.distance_to_point_xz(clean));
            let center_dist = dist_sq_xz(poly.center, clean).sqrt();
            let edge_q = quantize_distance(edge_dist);
            let center_q = quantize_distance(center_dist);
            let candidate = (edge_q, center_q, poly.id, edge_dist as f32);
            let replace = match best {
                None => true,
                Some(cur) => (candidate.0, candidate.1, candidate.2) < (cur.0, cur.1, cur.2),
            };
            if replace {
                best = Some(candidate);
            }
        }
        best.map(|(_, _, id, dist)| (id, sanitize_non_negative_f32(dist)))
    }

    #[must_use]
    pub fn distance_to_polygon_xz(&self, poly_id: CorridorPolyId, pos: Vec3) -> Option<f32> {
        if !pos.is_finite() {
            return None;
        }
        self.polygons
            .get(&poly_id)
            .map(|poly| poly.distance_to_point_xz(sanitize_vec3(pos)))
    }

    #[must_use]
    pub fn find_local_poly_path(
        &self,
        start: CorridorPolyId,
        targets: &BTreeSet<CorridorPolyId>,
        max_expansions: usize,
    ) -> Option<Vec<CorridorPolyId>> {
        if targets.is_empty() || !self.polygons.contains_key(&start) {
            return None;
        }
        if targets.contains(&start) {
            return Some(vec![start]);
        }

        let budget = max_expansions.max(1);
        let mut best_cost: BTreeMap<CorridorPolyId, (u64, u32)> = BTreeMap::new();
        let mut came_from: BTreeMap<CorridorPolyId, CorridorPolyId> = BTreeMap::new();
        let mut closed: BTreeSet<CorridorPolyId> = BTreeSet::new();
        let mut open: BinaryHeap<Reverse<(u64, u32, CorridorPolyId)>> = BinaryHeap::new();

        best_cost.insert(start, (0, 0));
        open.push(Reverse((0, 0, start)));

        let mut expansions = 0_usize;

        while let Some(Reverse((cur_dist, cur_hops, current))) = open.pop() {
            if !closed.insert(current) {
                continue;
            }
            if targets.contains(&current) {
                let mut path = vec![current];
                let mut cursor = current;
                while cursor != start {
                    let prev = *came_from.get(&cursor)?;
                    path.push(prev);
                    cursor = prev;
                }
                path.reverse();
                return Some(path);
            }
            expansions += 1;
            if expansions >= budget {
                break;
            }

            let Some(neighbors) = self.adjacency.get(&current) else {
                continue;
            };
            let current_center = self
                .polygons
                .get(&current)
                .map_or(Vec3::ZERO, |poly| poly.center);

            for &next in neighbors {
                if closed.contains(&next) {
                    continue;
                }
                let Some(next_poly) = self.polygons.get(&next) else {
                    continue;
                };
                let step_cost =
                    quantize_distance(dist_sq_xz(current_center, next_poly.center).sqrt()).max(1);
                let next_score = (
                    cur_dist.saturating_add(step_cost),
                    cur_hops.saturating_add(1),
                );
                let should_update = match best_cost.get(&next) {
                    None => true,
                    Some(&existing) => {
                        next_score < existing
                            || (next_score == existing
                                && came_from.get(&next).is_none_or(|&prev| current < prev))
                    }
                };
                if should_update {
                    best_cost.insert(next, next_score);
                    came_from.insert(next, current);
                    open.push(Reverse((next_score.0, next_score.1, next)));
                }
            }
        }

        None
    }

    pub fn clear(&mut self) {
        self.polygons.clear();
        self.portals.clear();
        self.adjacency.clear();
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(TOPOLOGY_HASH_DOMAIN);
        hasher.update(&(self.polygons.len() as u64).to_le_bytes());
        for poly in self.polygons.values() {
            poly.update_hash(&mut hasher);
        }
        hasher.update(&(self.portals.len() as u64).to_le_bytes());
        for portal in self.portals.values() {
            portal.update_hash(&mut hasher);
        }
        *hasher.finalize().as_bytes()
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PathCorridorConfig {
    pub deviation_threshold: f32,
    pub stall_progress_epsilon: f32,
    pub stall_tick_threshold: u32,
    pub agent_clearance: f32,
    pub max_local_repair_expansions: usize,
    pub max_lookahead_corners: usize,
    pub goal_reached_epsilon: f32,
}

impl Default for PathCorridorConfig {
    fn default() -> Self {
        Self {
            deviation_threshold: DEFAULT_DEVIATION_THRESHOLD,
            stall_progress_epsilon: DEFAULT_STALL_PROGRESS_EPSILON,
            stall_tick_threshold: DEFAULT_STALL_TICK_THRESHOLD,
            agent_clearance: DEFAULT_AGENT_CLEARANCE,
            max_local_repair_expansions: DEFAULT_MAX_LOCAL_REPAIR_EXPANSIONS,
            max_lookahead_corners: DEFAULT_MAX_LOOKAHEAD_CORNERS,
            goal_reached_epsilon: DEFAULT_GOAL_REACHED_EPSILON,
        }
    }
}

impl PathCorridorConfig {
    #[must_use]
    pub fn sanitized(self) -> Self {
        Self {
            deviation_threshold: sanitize_non_negative_f32(self.deviation_threshold),
            stall_progress_epsilon: sanitize_non_negative_f32(self.stall_progress_epsilon),
            stall_tick_threshold: self.stall_tick_threshold.max(1),
            agent_clearance: sanitize_non_negative_f32(self.agent_clearance),
            max_local_repair_expansions: self.max_local_repair_expansions.max(1),
            max_lookahead_corners: self.max_lookahead_corners.max(1),
            goal_reached_epsilon: sanitize_non_negative_f32(self.goal_reached_epsilon),
        }
    }

    fn update_hash(self, hasher: &mut blake3::Hasher) {
        let clean = self.sanitized();
        hasher.update(&canonical_f32_bits(clean.deviation_threshold).to_le_bytes());
        hasher.update(&canonical_f32_bits(clean.stall_progress_epsilon).to_le_bytes());
        hasher.update(&clean.stall_tick_threshold.to_le_bytes());
        hasher.update(&canonical_f32_bits(clean.agent_clearance).to_le_bytes());
        hasher.update(&(clean.max_local_repair_expansions as u64).to_le_bytes());
        hasher.update(&(clean.max_lookahead_corners as u64).to_le_bytes());
        hasher.update(&canonical_f32_bits(clean.goal_reached_epsilon).to_le_bytes());
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum CorridorCornerKind {
    Straight,
    OffMeshLink {
        link_id: OffMeshLinkId,
        kind: OffMeshLinkKind,
        exit_pos: Vec3,
        target_poly: CorridorPolyId,
    },
    Goal,
}

impl CorridorCornerKind {
    fn update_hash(self, hasher: &mut blake3::Hasher) {
        match self {
            Self::Straight => {
                hasher.update(&[1]);
            }
            Self::OffMeshLink {
                link_id,
                kind,
                exit_pos,
                target_poly,
            } => {
                hasher.update(&[2]);
                hasher.update(&link_id.raw().to_le_bytes());
                hasher.update(&[kind.tag()]);
                hash_quantized_vec3(hasher, exit_pos);
                hasher.update(&target_poly.raw().to_le_bytes());
            }
            Self::Goal => {
                hasher.update(&[3]);
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CorridorCorner {
    pub position: Vec3,
    pub kind: CorridorCornerKind,
    pub poly_id: CorridorPolyId,
    pub corridor_index: usize,
}

impl CorridorCorner {
    #[must_use]
    pub const fn is_goal(&self) -> bool {
        matches!(self.kind, CorridorCornerKind::Goal)
    }

    #[must_use]
    pub const fn is_off_mesh_link(&self) -> bool {
        matches!(self.kind, CorridorCornerKind::OffMeshLink { .. })
    }

    #[must_use]
    pub const fn off_mesh_link_id(&self) -> Option<OffMeshLinkId> {
        match self.kind {
            CorridorCornerKind::OffMeshLink { link_id, .. } => Some(link_id),
            CorridorCornerKind::Straight | CorridorCornerKind::Goal => None,
        }
    }

    fn update_hash(&self, hasher: &mut blake3::Hasher) {
        hash_quantized_vec3(hasher, self.position);
        self.kind.update_hash(hasher);
        hasher.update(&self.poly_id.raw().to_le_bytes());
        hasher.update(&(self.corridor_index as u64).to_le_bytes());
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CorridorMoveStatus {
    EmptyCorridor,
    InvalidInput,
    Active,
    ApproachingOffMeshLink(OffMeshLinkId),
    Deviated,
    Stalled,
    ReachedGoal,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CorridorMoveOutcome {
    pub status: CorridorMoveStatus,
    pub current_poly: Option<CorridorPolyId>,
    pub current_poly_index: usize,
    pub advanced_polys: usize,
    pub deviation_distance: f32,
    pub is_deviated: bool,
    pub is_stalled: bool,
    pub stall_ticks: u32,
    pub reached_goal: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CorridorInvalidationReport {
    pub invalidated: bool,
    pub first_invalidated_index: Option<usize>,
    pub invalidated_poly_ids: Vec<CorridorPolyId>,
    pub blocking_obstacle_ids: Vec<DynamicObstacleId>,
    pub registry_revision: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CorridorOptimizationOutcome {
    pub repaired: bool,
    pub trimmed_polys: usize,
    pub inserted_prefix_polys: usize,
    pub shortcuts_applied: usize,
    pub current_poly: Option<CorridorPolyId>,
    pub remaining_len: usize,
}

#[derive(Debug, Clone)]
struct PathCorridorSnapshot {
    config: PathCorridorConfig,
    position: Vec3,
    target: Vec3,
    polys: Vec<CorridorPolyId>,
    portals: Vec<CorridorPortal>,
    current_poly_index: usize,
    cached_corners: Vec<CorridorCorner>,
    active_off_mesh_link: Option<CorridorOffMeshTransition>,
    last_progress_tick: u64,
    stall_ticks: u32,
    last_distance_to_next_corner: f32,
    deviation_distance: f32,
    is_deviated: bool,
    is_stalled: bool,
    last_tick: u64,
}

#[derive(Debug, Clone)]
pub struct PathCorridor {
    config: PathCorridorConfig,
    position: Vec3,
    target: Vec3,
    polys: Vec<CorridorPolyId>,
    portals: Vec<CorridorPortal>,
    current_poly_index: usize,
    cached_corners: Vec<CorridorCorner>,
    active_off_mesh_link: Option<CorridorOffMeshTransition>,
    last_progress_tick: u64,
    stall_ticks: u32,
    last_distance_to_next_corner: f32,
    deviation_distance: f32,
    is_deviated: bool,
    is_stalled: bool,
    last_tick: u64,
    pie_snapshot: Option<PathCorridorSnapshot>,
}

impl Default for PathCorridor {
    fn default() -> Self {
        Self::new(PathCorridorConfig::default())
    }
}

impl PathCorridor {
    #[must_use]
    pub fn new(config: PathCorridorConfig) -> Self {
        Self {
            config: config.sanitized(),
            position: Vec3::ZERO,
            target: Vec3::ZERO,
            polys: Vec::new(),
            portals: Vec::new(),
            current_poly_index: 0,
            cached_corners: Vec::new(),
            active_off_mesh_link: None,
            last_progress_tick: 0,
            stall_ticks: 0,
            last_distance_to_next_corner: 0.0,
            deviation_distance: 0.0,
            is_deviated: false,
            is_stalled: false,
            last_tick: 0,
            pie_snapshot: None,
        }
    }

    pub fn set_corridor(
        &mut self,
        start_pos: Vec3,
        target_pos: Vec3,
        polys: Vec<CorridorPolyId>,
        portals: Vec<CorridorPortal>,
        tick: u64,
    ) -> Result<(), PathCorridorError> {
        if polys.is_empty() {
            if !portals.is_empty() {
                return Err(PathCorridorError::CorridorLengthMismatch {
                    poly_count: 0,
                    portal_count: portals.len(),
                });
            }
            self.reset();
            self.position = sanitize_vec3(start_pos);
            self.target = sanitize_vec3(target_pos);
            self.last_tick = tick;
            self.last_progress_tick = tick;
            return Ok(());
        }
        let expected_portals = polys.len().saturating_sub(1);
        if portals.len() != expected_portals {
            return Err(PathCorridorError::CorridorLengthMismatch {
                poly_count: polys.len(),
                portal_count: portals.len(),
            });
        }
        self.position = sanitize_vec3(start_pos);
        self.target = sanitize_vec3(target_pos);
        self.polys = polys;
        self.portals = portals.into_iter().map(CorridorPortal::sanitized).collect();
        self.current_poly_index = 0;
        self.active_off_mesh_link = None;
        self.last_progress_tick = tick;
        self.stall_ticks = 0;
        self.deviation_distance = 0.0;
        self.is_deviated = false;
        self.is_stalled = false;
        self.last_tick = tick;
        self.cached_corners = self.find_corners(self.config.max_lookahead_corners);
        self.last_distance_to_next_corner = self.distance_to_steer_anchor(self.position);
        Ok(())
    }

    pub fn set_corridor_from_topology(
        &mut self,
        start_pos: Vec3,
        target_pos: Vec3,
        polys: Vec<CorridorPolyId>,
        topology: &CorridorNavTopology,
        tick: u64,
    ) -> Result<(), PathCorridorError> {
        if polys.is_empty() {
            return self.set_corridor(start_pos, target_pos, Vec::new(), Vec::new(), tick);
        }
        for &poly_id in &polys {
            if topology.polygon(poly_id).is_none() {
                return Err(PathCorridorError::PolygonNotFound(poly_id));
            }
        }
        let mut portals = Vec::with_capacity(polys.len().saturating_sub(1));
        for pair in polys.windows(2) {
            let from = pair[0];
            let to = pair[1];
            let portal = if let Some(found) = topology.portal_between(from, to) {
                found.clone()
            } else {
                let from_center = topology.polygon(from).map_or(Vec3::ZERO, |p| p.center);
                let to_center = topology.polygon(to).map_or(Vec3::ZERO, |p| p.center);
                let mid = sanitize_vec3((from_center + to_center) * 0.5);
                CorridorPortal::new(from, to, mid, mid)
            };
            portals.push(portal);
        }
        self.set_corridor(start_pos, target_pos, polys, portals, tick)
    }

    #[must_use]
    pub const fn config(&self) -> PathCorridorConfig {
        self.config
    }

    pub fn set_config(&mut self, config: PathCorridorConfig) {
        self.config = config.sanitized();
    }

    #[must_use]
    pub const fn position(&self) -> Vec3 {
        self.position
    }

    #[must_use]
    pub const fn target(&self) -> Vec3 {
        self.target
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.polys.is_empty() || self.current_poly_index >= self.polys.len()
    }

    #[must_use]
    pub fn remaining_len(&self) -> usize {
        self.polys.len().saturating_sub(self.current_poly_index)
    }

    #[must_use]
    pub const fn current_poly_index(&self) -> usize {
        self.current_poly_index
    }

    #[must_use]
    pub fn current_poly(&self) -> Option<CorridorPolyId> {
        self.polys.get(self.current_poly_index).copied()
    }

    #[must_use]
    pub fn remaining_polys(&self) -> &[CorridorPolyId] {
        if self.current_poly_index >= self.polys.len() {
            &[]
        } else {
            &self.polys[self.current_poly_index..]
        }
    }

    #[must_use]
    pub fn remaining_portals(&self) -> &[CorridorPortal] {
        if self.current_poly_index >= self.portals.len() {
            &[]
        } else {
            &self.portals[self.current_poly_index..]
        }
    }

    #[must_use]
    pub fn cached_corners(&self) -> &[CorridorCorner] {
        &self.cached_corners
    }

    #[must_use]
    pub fn active_off_mesh_link(&self) -> Option<&CorridorOffMeshTransition> {
        self.active_off_mesh_link.as_ref()
    }

    #[must_use]
    pub const fn is_deviated(&self) -> bool {
        self.is_deviated
    }

    #[must_use]
    pub const fn is_stalled(&self) -> bool {
        self.is_stalled
    }

    #[must_use]
    pub const fn stall_ticks(&self) -> u32 {
        self.stall_ticks
    }

    #[must_use]
    pub const fn deviation_distance(&self) -> f32 {
        self.deviation_distance
    }

    #[must_use]
    pub const fn last_tick(&self) -> u64 {
        self.last_tick
    }

    #[must_use]
    pub fn next_off_mesh_link(&self) -> Option<&CorridorOffMeshTransition> {
        self.portals
            .get(self.current_poly_index)
            .and_then(|portal| portal.off_mesh_link.as_ref())
    }

    pub fn refresh_corners(&mut self, max_corners: usize) -> &[CorridorCorner] {
        self.cached_corners = self.find_corners(max_corners);
        &self.cached_corners
    }

    #[must_use]
    pub fn find_corners(&self, max_corners: usize) -> Vec<CorridorCorner> {
        if max_corners == 0 || self.is_empty() {
            return Vec::new();
        }

        let start = sanitize_vec3(self.position);
        let goal = sanitize_vec3(self.target);
        let rem_polys = self.remaining_polys();
        let rem_portals = self.remaining_portals();

        if rem_polys.len() == 1 {
            return vec![CorridorCorner {
                position: goal,
                kind: CorridorCornerKind::Goal,
                poly_id: rem_polys[0],
                corridor_index: self.current_poly_index,
            }];
        }

        let mut portal_lefts = Vec::with_capacity(rem_portals.len() + 2);
        let mut portal_rights = Vec::with_capacity(rem_portals.len() + 2);
        let mut portal_poly_ids = Vec::with_capacity(rem_portals.len() + 2);
        let mut portal_indices = Vec::with_capacity(rem_portals.len() + 2);

        portal_lefts.push(start);
        portal_rights.push(start);
        portal_poly_ids.push(rem_polys[0]);
        portal_indices.push(self.current_poly_index);

        let mut end_link: Option<(CorridorOffMeshTransition, CorridorPolyId, usize)> = None;

        for (offset, portal) in rem_portals.iter().enumerate() {
            let abs_index = self.current_poly_index + offset;
            if let Some(link) = &portal.off_mesh_link {
                let entry = sanitize_vec3(link.entry_pos);
                portal_lefts.push(entry);
                portal_rights.push(entry);
                portal_poly_ids.push(rem_polys[offset]);
                portal_indices.push(abs_index);
                end_link = Some((link.clone(), rem_polys[offset], abs_index));
                break;
            }
            portal_lefts.push(sanitize_vec3(portal.left));
            portal_rights.push(sanitize_vec3(portal.right));
            portal_poly_ids.push(rem_polys[offset + 1]);
            portal_indices.push(abs_index + 1);
        }

        if end_link.is_none() {
            let last_idx = self.current_poly_index + rem_polys.len() - 1;
            let last_poly = rem_polys[rem_polys.len() - 1];
            portal_lefts.push(goal);
            portal_rights.push(goal);
            portal_poly_ids.push(last_poly);
            portal_indices.push(last_idx);
        }

        let portal_count = portal_lefts.len();
        let mut corners = Vec::with_capacity(max_corners.min(portal_count));

        let mut portal_apex = start;
        let mut portal_left = start;
        let mut portal_right = start;
        let mut left_index = 0_usize;
        let mut right_index = 0_usize;

        let max_iterations = portal_count.saturating_mul(portal_count).saturating_add(16);
        let mut iterations = 0_usize;
        let mut i = 1_usize;

        while i < portal_count && corners.len() < max_corners && iterations < max_iterations {
            iterations += 1;
            let left = portal_lefts[i];
            let right = portal_rights[i];

            if tri_area_2d_xz(portal_apex, portal_right, right) <= TRIAREA_EPSILON {
                if points_equal_xz(portal_apex, portal_right)
                    || tri_area_2d_xz(portal_apex, portal_left, right) > -TRIAREA_EPSILON
                {
                    portal_right = right;
                    right_index = i;
                } else {
                    if !points_equal_xz(portal_left, start)
                        && corners.last().is_none_or(|prev: &CorridorCorner| {
                            !points_equal_xz(prev.position, portal_left)
                        })
                    {
                        corners.push(CorridorCorner {
                            position: portal_left,
                            kind: CorridorCornerKind::Straight,
                            poly_id: portal_poly_ids[left_index],
                            corridor_index: portal_indices[left_index],
                        });
                    }
                    portal_apex = portal_left;
                    let apex_index = left_index;
                    portal_left = portal_apex;
                    portal_right = portal_apex;
                    left_index = apex_index;
                    right_index = apex_index;
                    i = apex_index + 1;
                    continue;
                }
            }

            if tri_area_2d_xz(portal_apex, portal_left, left) >= -TRIAREA_EPSILON {
                if points_equal_xz(portal_apex, portal_left)
                    || tri_area_2d_xz(portal_apex, portal_right, left) < TRIAREA_EPSILON
                {
                    portal_left = left;
                    left_index = i;
                } else {
                    if !points_equal_xz(portal_right, start)
                        && corners.last().is_none_or(|prev: &CorridorCorner| {
                            !points_equal_xz(prev.position, portal_right)
                        })
                    {
                        corners.push(CorridorCorner {
                            position: portal_right,
                            kind: CorridorCornerKind::Straight,
                            poly_id: portal_poly_ids[right_index],
                            corridor_index: portal_indices[right_index],
                        });
                    }
                    portal_apex = portal_right;
                    let apex_index = right_index;
                    portal_left = portal_apex;
                    portal_right = portal_apex;
                    left_index = apex_index;
                    right_index = apex_index;
                    i = apex_index + 1;
                    continue;
                }
            }

            i += 1;
        }

        if corners.len() < max_corners {
            match end_link {
                Some((link, poly_id, corridor_index)) => {
                    let link_corner = CorridorCorner {
                        position: link.entry_pos,
                        kind: CorridorCornerKind::OffMeshLink {
                            link_id: link.link_id,
                            kind: link.kind,
                            exit_pos: link.exit_pos,
                            target_poly: link.target_poly,
                        },
                        poly_id,
                        corridor_index,
                    };
                    if let Some(last) = corners.last_mut() {
                        if points_equal_xz(last.position, link.entry_pos) {
                            *last = link_corner;
                        } else {
                            corners.push(link_corner);
                        }
                    } else {
                        corners.push(link_corner);
                    }
                }
                None => {
                    let last_idx = self.current_poly_index + rem_polys.len() - 1;
                    let last_poly = rem_polys[rem_polys.len() - 1];
                    let goal_corner = CorridorCorner {
                        position: goal,
                        kind: CorridorCornerKind::Goal,
                        poly_id: last_poly,
                        corridor_index: last_idx,
                    };
                    if let Some(last) = corners.last_mut() {
                        if points_equal_xz(last.position, goal) {
                            *last = goal_corner;
                        } else {
                            corners.push(goal_corner);
                        }
                    } else {
                        corners.push(goal_corner);
                    }
                }
            }
        }

        corners
    }

    pub fn move_position(
        &mut self,
        new_pos: Vec3,
        tick: u64,
        topology: Option<&CorridorNavTopology>,
    ) -> CorridorMoveOutcome {
        self.last_tick = tick;
        if self.is_empty() {
            self.is_deviated = false;
            self.is_stalled = false;
            self.deviation_distance = 0.0;
            return CorridorMoveOutcome {
                status: CorridorMoveStatus::EmptyCorridor,
                current_poly: None,
                current_poly_index: self.current_poly_index,
                advanced_polys: 0,
                deviation_distance: 0.0,
                is_deviated: false,
                is_stalled: false,
                stall_ticks: self.stall_ticks,
                reached_goal: false,
            };
        }
        if !new_pos.is_finite() {
            return CorridorMoveOutcome {
                status: CorridorMoveStatus::InvalidInput,
                current_poly: self.current_poly(),
                current_poly_index: self.current_poly_index,
                advanced_polys: 0,
                deviation_distance: self.deviation_distance,
                is_deviated: self.is_deviated,
                is_stalled: self.is_stalled,
                stall_ticks: self.stall_ticks,
                reached_goal: false,
            };
        }

        let clean_pos = sanitize_vec3(new_pos);
        let prev_index = self.current_poly_index;
        self.position = clean_pos;

        let mut advanced_index = self.current_poly_index;
        if let Some(topo) = topology {
            for idx in (self.current_poly_index + 1)..self.polys.len() {
                if self.portals[idx - 1].off_mesh_link.is_some() {
                    break;
                }
                let poly_id = self.polys[idx];
                if topo
                    .polygon(poly_id)
                    .is_some_and(|poly| poly.contains_point_xz(clean_pos))
                {
                    advanced_index = idx;
                }
            }
        } else {
            while advanced_index + 1 < self.polys.len() {
                let portal = &self.portals[advanced_index];
                if portal.off_mesh_link.is_some() {
                    break;
                }
                if !portal.is_degenerate()
                    && tri_area_2d_xz(portal.left, portal.right, clean_pos) < -TRIAREA_EPSILON
                {
                    advanced_index += 1;
                } else {
                    break;
                }
            }
        }

        self.current_poly_index = advanced_index;
        let advanced_polys = self.current_poly_index.saturating_sub(prev_index);

        self.deviation_distance = self.compute_deviation_distance(clean_pos, topology);
        self.is_deviated = self.deviation_distance > self.config.deviation_threshold;

        self.cached_corners = self.find_corners(self.config.max_lookahead_corners);

        let dist_to_goal = dist_sq_xz(clean_pos, self.target).sqrt() as f32;
        let at_last_poly = self.current_poly_index + 1 >= self.polys.len();
        let reached_goal = at_last_poly && dist_to_goal <= self.config.goal_reached_epsilon;

        let entered_new_poly = self.polys[self.current_poly_index] != self.polys[prev_index];
        let cur_anchor_dist = self.distance_to_steer_anchor(clean_pos);
        if reached_goal
            || entered_new_poly
            || self.last_distance_to_next_corner - cur_anchor_dist
                >= self.config.stall_progress_epsilon
        {
            self.stall_ticks = 0;
            self.last_progress_tick = tick;
            self.last_distance_to_next_corner = cur_anchor_dist;
        } else {
            self.stall_ticks = self.stall_ticks.saturating_add(1);
            if cur_anchor_dist < self.last_distance_to_next_corner {
                self.last_distance_to_next_corner = cur_anchor_dist;
            }
        }
        self.is_stalled = !reached_goal && self.stall_ticks >= self.config.stall_tick_threshold;

        let approaching_link = self.next_off_mesh_link().and_then(|link| {
            let d = dist_sq_xz(clean_pos, link.entry_pos).sqrt() as f32;
            (d <= self
                .config
                .goal_reached_epsilon
                .max(self.config.agent_clearance))
            .then_some(link.link_id)
        });

        let status = if reached_goal {
            CorridorMoveStatus::ReachedGoal
        } else if let Some(link_id) = approaching_link {
            CorridorMoveStatus::ApproachingOffMeshLink(link_id)
        } else if self.is_deviated {
            CorridorMoveStatus::Deviated
        } else if self.is_stalled {
            CorridorMoveStatus::Stalled
        } else {
            CorridorMoveStatus::Active
        };

        CorridorMoveOutcome {
            status,
            current_poly: self.current_poly(),
            current_poly_index: self.current_poly_index,
            advanced_polys,
            deviation_distance: self.deviation_distance,
            is_deviated: self.is_deviated,
            is_stalled: self.is_stalled,
            stall_ticks: self.stall_ticks,
            reached_goal,
        }
    }

    pub fn begin_off_mesh_link(
        &mut self,
        tick: u64,
    ) -> Result<CorridorOffMeshTransition, PathCorridorError> {
        self.last_tick = tick;
        if self.is_empty() {
            return Err(PathCorridorError::EmptyCorridor);
        }
        let Some(link) = self.next_off_mesh_link().cloned() else {
            return Err(PathCorridorError::OffMeshLinkMismatch {
                expected: None,
                found: None,
            });
        };
        self.active_off_mesh_link = Some(link.clone());
        Ok(link)
    }

    pub fn complete_off_mesh_link(
        &mut self,
        link_id: OffMeshLinkId,
        tick: u64,
    ) -> Result<CorridorPolyId, PathCorridorError> {
        self.last_tick = tick;
        if self.is_empty() {
            return Err(PathCorridorError::EmptyCorridor);
        }
        let next_link = self.next_off_mesh_link().cloned();
        let expected_id = next_link.as_ref().map(|l| l.link_id);
        let Some(link) = next_link else {
            return Err(PathCorridorError::OffMeshLinkMismatch {
                expected: None,
                found: Some(link_id),
            });
        };
        if link.link_id != link_id {
            return Err(PathCorridorError::OffMeshLinkMismatch {
                expected: expected_id,
                found: Some(link_id),
            });
        }
        if self.current_poly_index + 1 < self.polys.len() {
            self.current_poly_index += 1;
        }
        self.position = sanitize_vec3(link.exit_pos);
        self.active_off_mesh_link = None;
        self.stall_ticks = 0;
        self.is_stalled = false;
        self.is_deviated = false;
        self.deviation_distance = 0.0;
        self.last_progress_tick = tick;
        self.cached_corners = self.find_corners(self.config.max_lookahead_corners);
        self.last_distance_to_next_corner = self.distance_to_steer_anchor(self.position);
        Ok(self.current_poly().unwrap_or(link.target_poly))
    }

    #[must_use]
    pub fn detect_dynamic_obstacle_invalidation(
        &self,
        registry: &DynamicObstacleRegistry,
        topology: Option<&CorridorNavTopology>,
    ) -> CorridorInvalidationReport {
        if self.is_empty() {
            return CorridorInvalidationReport {
                invalidated: false,
                first_invalidated_index: None,
                invalidated_poly_ids: Vec::new(),
                blocking_obstacle_ids: Vec::new(),
                registry_revision: registry.revision(),
            };
        }

        let clearance = self.config.agent_clearance;
        let rem_polys = self.remaining_polys();
        let rem_portals = self.remaining_portals();
        let mut invalidated_indices = BTreeSet::new();
        let mut blocking_ids = BTreeSet::new();

        let mut prev_anchor = vec3_to_xz(self.position);

        for (offset, portal) in rem_portals.iter().enumerate() {
            let abs_idx = self.current_poly_index + offset;
            let portal_mid = vec3_to_xz(portal.midpoint());
            let portal_l = vec3_to_xz(portal.left);
            let portal_r = vec3_to_xz(portal.right);

            for obs in registry.iter() {
                if !obs.enabled {
                    continue;
                }
                let hits_travel = obs
                    .shape
                    .intersects_segment(prev_anchor, portal_mid, clearance);
                let hits_portal = obs.shape.intersects_segment(portal_l, portal_r, clearance);
                if hits_travel || hits_portal {
                    invalidated_indices.insert(abs_idx);
                    if abs_idx + 1 < self.polys.len() {
                        invalidated_indices.insert(abs_idx + 1);
                    }
                    blocking_ids.insert(obs.id);
                }
            }
            prev_anchor = portal_mid;
        }

        let goal_xz = vec3_to_xz(self.target);
        let last_idx = self.current_poly_index + rem_polys.len() - 1;
        for obs in registry.iter() {
            if !obs.enabled {
                continue;
            }
            if obs
                .shape
                .intersects_segment(prev_anchor, goal_xz, clearance)
            {
                invalidated_indices.insert(last_idx);
                blocking_ids.insert(obs.id);
            }
        }

        if let Some(topo) = topology {
            for (offset, &poly_id) in rem_polys.iter().enumerate() {
                if let Some(poly) = topo.polygon(poly_id) {
                    let center_xz = vec3_to_xz(poly.center);
                    for obs in registry.iter() {
                        if !obs.enabled {
                            continue;
                        }
                        if obs.shape.contains_point(center_xz, clearance) {
                            invalidated_indices.insert(self.current_poly_index + offset);
                            blocking_ids.insert(obs.id);
                        }
                    }
                }
            }
        }

        let first_invalidated_index = invalidated_indices.iter().next().copied();
        let invalidated_poly_ids: Vec<CorridorPolyId> = invalidated_indices
            .iter()
            .filter_map(|&idx| self.polys.get(idx).copied())
            .collect();

        CorridorInvalidationReport {
            invalidated: !invalidated_indices.is_empty(),
            first_invalidated_index,
            invalidated_poly_ids,
            blocking_obstacle_ids: blocking_ids.into_iter().collect(),
            registry_revision: registry.revision(),
        }
    }

    pub fn optimize_path_topology(
        &mut self,
        topology: &CorridorNavTopology,
        tick: u64,
    ) -> CorridorOptimizationOutcome {
        self.last_tick = tick;
        if self.is_empty() {
            return CorridorOptimizationOutcome {
                repaired: false,
                trimmed_polys: 0,
                inserted_prefix_polys: 0,
                shortcuts_applied: 0,
                current_poly: None,
                remaining_len: 0,
            };
        }

        let mut working_polys: Vec<CorridorPolyId> = self.remaining_polys().to_vec();
        let mut working_portals: Vec<CorridorPortal> = self.remaining_portals().to_vec();
        let mut trimmed_polys = 0_usize;
        let mut inserted_prefix_polys = 0_usize;
        let mut shortcuts_applied = 0_usize;

        let mut dedup_polys = Vec::with_capacity(working_polys.len());
        let mut dedup_portals = Vec::with_capacity(working_portals.len());
        let mut last_occurrence: BTreeMap<CorridorPolyId, usize> = BTreeMap::new();
        for (idx, &poly) in working_polys.iter().enumerate() {
            last_occurrence.insert(poly, idx);
        }
        let mut cursor = 0_usize;
        while cursor < working_polys.len() {
            let poly = working_polys[cursor];
            dedup_polys.push(poly);
            let jump_to = last_occurrence.get(&poly).copied().unwrap_or(cursor);
            if jump_to > cursor {
                trimmed_polys += jump_to - cursor;
                cursor = jump_to;
            }
            if cursor < working_portals.len() {
                dedup_portals.push(working_portals[cursor].clone());
            }
            cursor += 1;
        }
        working_polys = dedup_polys;
        working_portals = dedup_portals;

        let mut i = 0_usize;
        while i + 2 < working_polys.len() {
            let mut best_jump: Option<(usize, CorridorPortal)> = None;
            let from_poly = working_polys[i];
            for j in (i + 2..working_polys.len()).rev() {
                let spans_off_mesh = working_portals[i..j]
                    .iter()
                    .any(|portal| portal.off_mesh_link.is_some());
                if spans_off_mesh {
                    continue;
                }
                let to_poly = working_polys[j];
                if let Some(shortcut_portal) = topology.portal_between(from_poly, to_poly)
                    && shortcut_portal.off_mesh_link.is_none()
                {
                    best_jump = Some((j, shortcut_portal.clone()));
                    break;
                }
            }
            if let Some((j, shortcut_portal)) = best_jump {
                let removed = j - i - 1;
                working_polys.drain((i + 1)..j);
                working_portals.drain(i..j);
                working_portals.insert(i, shortcut_portal);
                trimmed_polys += removed;
                shortcuts_applied += 1;
            }
            i += 1;
        }

        if let Some((actual_poly, actual_dist)) = topology.find_nearest_polygon(self.position) {
            if let Some(existing_pos) = working_polys.iter().position(|&p| p == actual_poly) {
                if existing_pos > 0 {
                    let crosses_off_mesh = working_portals[..existing_pos]
                        .iter()
                        .any(|portal| portal.off_mesh_link.is_some());
                    if !crosses_off_mesh {
                        working_polys.drain(0..existing_pos);
                        working_portals.drain(0..existing_pos);
                        trimmed_polys += existing_pos;
                    }
                }
            } else {
                let target_set: BTreeSet<CorridorPolyId> = working_polys.iter().copied().collect();
                if let Some(prefix_polys) = topology.find_local_poly_path(
                    actual_poly,
                    &target_set,
                    self.config.max_local_repair_expansions,
                ) && let Some(&join_poly) = prefix_polys.last()
                    && let Some(join_idx) = working_polys.iter().position(|&p| p == join_poly)
                {
                    let mut new_portals = Vec::with_capacity(
                        prefix_polys.len().saturating_sub(1)
                            + working_portals.len().saturating_sub(join_idx),
                    );
                    let mut all_portals_found = true;
                    for pair in prefix_polys.windows(2) {
                        if let Some(portal) = topology.portal_between(pair[0], pair[1]) {
                            new_portals.push(portal.clone());
                        } else {
                            all_portals_found = false;
                            break;
                        }
                    }
                    if all_portals_found {
                        inserted_prefix_polys = prefix_polys.len().saturating_sub(1);
                        trimmed_polys += join_idx;
                        let mut stitched_polys = prefix_polys;
                        stitched_polys.extend_from_slice(&working_polys[join_idx + 1..]);
                        new_portals.extend_from_slice(&working_portals[join_idx..]);
                        working_polys = stitched_polys;
                        working_portals = new_portals;
                    }
                }
            }
            self.deviation_distance = actual_dist;
            self.is_deviated = actual_dist > self.config.deviation_threshold;
        }

        let repaired = trimmed_polys > 0 || inserted_prefix_polys > 0 || shortcuts_applied > 0;
        if repaired {
            self.polys = working_polys;
            self.portals = working_portals;
            self.current_poly_index = 0;
            self.stall_ticks = 0;
            self.is_stalled = false;
            self.last_progress_tick = tick;
            self.cached_corners = self.find_corners(self.config.max_lookahead_corners);
            self.last_distance_to_next_corner = self.distance_to_steer_anchor(self.position);
        }

        CorridorOptimizationOutcome {
            repaired,
            trimmed_polys,
            inserted_prefix_polys,
            shortcuts_applied,
            current_poly: self.current_poly(),
            remaining_len: self.remaining_len(),
        }
    }

    pub fn reset(&mut self) {
        self.position = Vec3::ZERO;
        self.target = Vec3::ZERO;
        self.polys.clear();
        self.portals.clear();
        self.current_poly_index = 0;
        self.cached_corners.clear();
        self.active_off_mesh_link = None;
        self.last_progress_tick = 0;
        self.stall_ticks = 0;
        self.last_distance_to_next_corner = 0.0;
        self.deviation_distance = 0.0;
        self.is_deviated = false;
        self.is_stalled = false;
        self.last_tick = 0;
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(CORRIDOR_HASH_DOMAIN);
        self.config.update_hash(&mut hasher);
        hash_quantized_vec3(&mut hasher, self.position);
        hash_quantized_vec3(&mut hasher, self.target);
        hasher.update(&(self.polys.len() as u64).to_le_bytes());
        for &poly in &self.polys {
            hasher.update(&poly.raw().to_le_bytes());
        }
        hasher.update(&(self.portals.len() as u64).to_le_bytes());
        for portal in &self.portals {
            portal.update_hash(&mut hasher);
        }
        hasher.update(&(self.current_poly_index as u64).to_le_bytes());
        hasher.update(&(self.cached_corners.len() as u64).to_le_bytes());
        for corner in &self.cached_corners {
            corner.update_hash(&mut hasher);
        }
        match &self.active_off_mesh_link {
            Some(link) => {
                hasher.update(&[1]);
                link.update_hash(&mut hasher);
            }
            None => {
                hasher.update(&[0]);
            }
        }
        hasher.update(&self.last_progress_tick.to_le_bytes());
        hasher.update(&self.stall_ticks.to_le_bytes());
        hasher.update(
            &quantize_distance(f64::from(sanitize_non_negative_f32(
                self.last_distance_to_next_corner,
            )))
            .to_le_bytes(),
        );
        hasher.update(
            &quantize_distance(f64::from(sanitize_non_negative_f32(
                self.deviation_distance,
            )))
            .to_le_bytes(),
        );
        hasher.update(&[u8::from(self.is_deviated), u8::from(self.is_stalled)]);
        hasher.update(&self.last_tick.to_le_bytes());
        *hasher.finalize().as_bytes()
    }

    fn distance_to_steer_anchor(&self, pos: Vec3) -> f32 {
        let anchor = self
            .cached_corners
            .first()
            .map_or(self.target, |corner| corner.position);
        sanitize_non_negative_f32(dist_sq_xz(pos, anchor).sqrt() as f32)
    }

    fn compute_deviation_distance(&self, pos: Vec3, topology: Option<&CorridorNavTopology>) -> f32 {
        if let Some(topo) = topology
            && let Some(poly_id) = self.current_poly()
            && let Some(dist) = topo.distance_to_polygon_xz(poly_id, pos)
        {
            return dist;
        }
        if let Some(portal) = self.portals.get(self.current_poly_index) {
            let prev_anchor = if self.current_poly_index > 0 {
                self.portals[self.current_poly_index - 1].midpoint()
            } else {
                portal.midpoint()
            };
            let next_anchor = portal.midpoint();
            let seg_dist = point_to_segment_dist_sq_xz(pos, prev_anchor, next_anchor).sqrt();
            let portal_dist = point_to_segment_dist_sq_xz(pos, portal.left, portal.right).sqrt();
            return sanitize_non_negative_f32(seg_dist.min(portal_dist) as f32);
        }
        sanitize_non_negative_f32(dist_sq_xz(pos, self.target).sqrt() as f32)
    }
}

impl PieParticipant for PathCorridor {
    fn participant_name(&self) -> &'static str {
        "unbound_engine_nav::path_corridor::corridor"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(PathCorridorSnapshot {
            config: self.config,
            position: self.position,
            target: self.target,
            polys: self.polys.clone(),
            portals: self.portals.clone(),
            current_poly_index: self.current_poly_index,
            cached_corners: self.cached_corners.clone(),
            active_off_mesh_link: self.active_off_mesh_link.clone(),
            last_progress_tick: self.last_progress_tick,
            stall_ticks: self.stall_ticks,
            last_distance_to_next_corner: self.last_distance_to_next_corner,
            deviation_distance: self.deviation_distance,
            is_deviated: self.is_deviated,
            is_stalled: self.is_stalled,
            last_tick: self.last_tick,
        });
    }

    fn reset_pie_state(&mut self) {
        self.reset();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(saved) = self.pie_snapshot.take() {
            self.config = saved.config;
            self.position = saved.position;
            self.target = saved.target;
            self.polys = saved.polys;
            self.portals = saved.portals;
            self.current_poly_index = saved.current_poly_index;
            self.cached_corners = saved.cached_corners;
            self.active_off_mesh_link = saved.active_off_mesh_link;
            self.last_progress_tick = saved.last_progress_tick;
            self.stall_ticks = saved.stall_ticks;
            self.last_distance_to_next_corner = saved.last_distance_to_next_corner;
            self.deviation_distance = saved.deviation_distance;
            self.is_deviated = saved.is_deviated;
            self.is_stalled = saved.is_stalled;
            self.last_tick = saved.last_tick;
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        PathCorridor::state_hash(self)
    }
}

#[derive(Debug, Clone)]
struct PathCorridorManagerSnapshot {
    agents: BTreeMap<CorridorAgentId, PathCorridor>,
    logical_tick: u64,
}

#[derive(Debug, Clone, Default)]
pub struct PathCorridorManager {
    agents: BTreeMap<CorridorAgentId, PathCorridor>,
    logical_tick: u64,
    pie_snapshot: Option<PathCorridorManagerSnapshot>,
}

impl PathCorridorManager {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn agent_count(&self) -> usize {
        self.agents.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.agents.is_empty()
    }

    #[must_use]
    pub const fn logical_tick(&self) -> u64 {
        self.logical_tick
    }

    pub fn set_logical_tick(&mut self, tick: u64) {
        self.logical_tick = tick;
    }

    pub fn advance_tick(&mut self) -> u64 {
        self.logical_tick = self.logical_tick.saturating_add(1);
        self.logical_tick
    }

    pub fn register_agent(
        &mut self,
        id: CorridorAgentId,
        corridor: PathCorridor,
    ) -> Result<(), PathCorridorError> {
        if self.agents.contains_key(&id) {
            return Err(PathCorridorError::DuplicateAgent(id));
        }
        self.agents.insert(id, corridor);
        Ok(())
    }

    pub fn upsert_agent(&mut self, id: CorridorAgentId, corridor: PathCorridor) {
        self.agents.insert(id, corridor);
    }

    pub fn remove_agent(&mut self, id: CorridorAgentId) -> Option<PathCorridor> {
        self.agents.remove(&id)
    }

    #[must_use]
    pub fn agent(&self, id: CorridorAgentId) -> Option<&PathCorridor> {
        self.agents.get(&id)
    }

    pub fn agent_mut(&mut self, id: CorridorAgentId) -> Option<&mut PathCorridor> {
        self.agents.get_mut(&id)
    }

    pub fn iter(&self) -> impl Iterator<Item = (CorridorAgentId, &PathCorridor)> {
        self.agents.iter().map(|(&id, corridor)| (id, corridor))
    }

    pub fn move_agent(
        &mut self,
        id: CorridorAgentId,
        new_pos: Vec3,
        topology: Option<&CorridorNavTopology>,
    ) -> Result<CorridorMoveOutcome, PathCorridorError> {
        let tick = self.logical_tick;
        let Some(corridor) = self.agents.get_mut(&id) else {
            return Err(PathCorridorError::AgentNotFound(id));
        };
        Ok(corridor.move_position(new_pos, tick, topology))
    }

    pub fn optimize_all_topologies(
        &mut self,
        topology: &CorridorNavTopology,
    ) -> BTreeMap<CorridorAgentId, CorridorOptimizationOutcome> {
        let tick = self.logical_tick;
        let mut results = BTreeMap::new();
        for (&id, corridor) in &mut self.agents {
            let outcome = corridor.optimize_path_topology(topology, tick);
            results.insert(id, outcome);
        }
        results
    }

    #[must_use]
    pub fn detect_all_invalidations(
        &self,
        registry: &DynamicObstacleRegistry,
        topology: Option<&CorridorNavTopology>,
    ) -> BTreeMap<CorridorAgentId, CorridorInvalidationReport> {
        let mut results = BTreeMap::new();
        for (&id, corridor) in &self.agents {
            let report = corridor.detect_dynamic_obstacle_invalidation(registry, topology);
            results.insert(id, report);
        }
        results
    }

    pub fn reset(&mut self) {
        self.agents.clear();
        self.logical_tick = 0;
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(MANAGER_HASH_DOMAIN);
        hasher.update(&self.logical_tick.to_le_bytes());
        hasher.update(&(self.agents.len() as u64).to_le_bytes());
        for (&id, corridor) in &self.agents {
            hasher.update(&id.raw().to_le_bytes());
            hasher.update(&corridor.state_hash());
        }
        *hasher.finalize().as_bytes()
    }
}

impl PieParticipant for PathCorridorManager {
    fn participant_name(&self) -> &'static str {
        "unbound_engine_nav::path_corridor::manager"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(PathCorridorManagerSnapshot {
            agents: self.agents.clone(),
            logical_tick: self.logical_tick,
        });
    }

    fn reset_pie_state(&mut self) {
        self.reset();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(saved) = self.pie_snapshot.take() {
            self.agents = saved.agents;
            self.logical_tick = saved.logical_tick;
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        PathCorridorManager::state_hash(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_l_corridor() -> (Vec<CorridorPolyId>, Vec<CorridorPortal>) {
        let polys = vec![
            CorridorPolyId::new(1),
            CorridorPolyId::new(2),
            CorridorPolyId::new(3),
        ];
        let portals = vec![
            CorridorPortal::new(
                CorridorPolyId::new(1),
                CorridorPolyId::new(2),
                Vec3::new(-1.0, 0.0, 4.0),
                Vec3::new(1.0, 0.0, 4.0),
            ),
            CorridorPortal::new(
                CorridorPolyId::new(2),
                CorridorPolyId::new(3),
                Vec3::new(1.0, 0.0, 6.0),
                Vec3::new(1.0, 0.0, 4.0),
            ),
        ];
        (polys, portals)
    }

    #[test]
    fn funnel_straightens_l_corridor_and_emits_corner_and_goal() {
        let (polys, portals) = build_l_corridor();
        let mut corridor = PathCorridor::default();
        assert!(
            corridor
                .set_corridor(
                    Vec3::new(0.0, 0.0, 0.0),
                    Vec3::new(6.0, 0.0, 5.0),
                    polys,
                    portals,
                    0,
                )
                .is_ok()
        );

        let corners = corridor.find_corners(4);
        assert_eq!(corners.len(), 2);
        assert_eq!(corners[0].kind, CorridorCornerKind::Straight);
        assert!((corners[0].position - Vec3::new(1.0, 0.0, 4.0)).length() < 1.0e-4);
        assert!(corners[1].is_goal());
        assert!((corners[1].position - Vec3::new(6.0, 0.0, 5.0)).length() < 1.0e-4);

        let top_one = corridor.find_corners(1);
        assert_eq!(top_one.len(), 1);
        assert_eq!(top_one[0], corners[0]);
    }

    #[test]
    fn degenerate_collinear_nan_inf_and_empty_corridor_never_panic() {
        let mut empty = PathCorridor::default();
        assert!(empty.find_corners(4).is_empty());
        let move_empty = empty.move_position(Vec3::new(f32::NAN, f32::INFINITY, 0.0), 1, None);
        assert_eq!(move_empty.status, CorridorMoveStatus::EmptyCorridor);

        let polys = vec![
            CorridorPolyId::new(10),
            CorridorPolyId::new(11),
            CorridorPolyId::new(12),
        ];
        let portals = vec![
            CorridorPortal::new(
                CorridorPolyId::new(10),
                CorridorPolyId::new(11),
                Vec3::new(0.0, 0.0, 2.0),
                Vec3::new(0.0, 0.0, 2.0),
            ),
            CorridorPortal::new(
                CorridorPolyId::new(11),
                CorridorPolyId::new(12),
                Vec3::new(f32::NAN, 0.0, f32::INFINITY),
                Vec3::new(0.0, 0.0, 4.0),
            ),
        ];
        let mut corridor = PathCorridor::default();
        assert!(
            corridor
                .set_corridor(
                    Vec3::new(f32::NAN, 0.0, 0.0),
                    Vec3::new(0.0, f32::NEG_INFINITY, 6.0),
                    polys,
                    portals,
                    0,
                )
                .is_ok()
        );
        let corners = corridor.find_corners(8);
        assert!(!corners.is_empty());
        for corner in &corners {
            assert!(corner.position.is_finite());
        }
        let invalid_move = corridor.move_position(Vec3::new(f32::NAN, 0.0, 1.0), 2, None);
        assert_eq!(invalid_move.status, CorridorMoveStatus::InvalidInput);
    }

    #[test]
    fn quantized_point_roundtrip_and_non_finite_sanitization() {
        let q = QuantizedPoint3::from_vec3(Vec3::new(1.25, -3.5, 0.0));
        assert_eq!(q.x, 12_500);
        assert_eq!(q.y, -35_000);
        assert_eq!(q.z, 0);
        assert!((q.to_vec3() - Vec3::new(1.25, -3.5, 0.0)).length() < 1.0e-4);

        let bad = QuantizedPoint3::from_vec3(Vec3::new(f32::NAN, f32::INFINITY, f32::NEG_INFINITY));
        assert_eq!(bad, QuantizedPoint3::default());
    }
}
