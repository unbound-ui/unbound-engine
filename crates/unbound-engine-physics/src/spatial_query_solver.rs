use crate::determinism::det_sqrt;
use crate::layers::CollisionLayer;
use crate::types::CollisionGroups;
use glam::Vec3;
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::ops::{BitAnd, BitAndAssign, BitOr, BitOrAssign, Not};
use unbound_engine_core::{Blake3Hasher, Entity, canonical_f32_bits, hash_to_hex};

const NORM_EPSILON_SQ: f32 = 1.0e-12;
const SLAB_PARALLEL_EPSILON: f32 = 1.0e-12;
const FACE_REGION_TOLERANCE: f32 = 1.0e-3;
const CA_HIT_TOLERANCE: f32 = 1.0e-4;
const CA_MAX_ITERATIONS: usize = 64;
const GOLDEN_SEARCH_ITERATIONS: usize = 32;
const DIGEST_DOMAIN_TAG: &[u8] = b"unbound-engine-physics:wf1-phys-03:spatial-hits:v1";

#[must_use]
fn canonical_zero(value: f32) -> f32 {
    if value == 0.0 { 0.0 } else { value }
}

#[must_use]
fn canonical_vec3(value: Vec3) -> Vec3 {
    Vec3::new(
        canonical_zero(value.x),
        canonical_zero(value.y),
        canonical_zero(value.z),
    )
}

#[must_use]
fn det_normalize(value: Vec3) -> Option<Vec3> {
    if !value.is_finite() {
        return None;
    }
    let len_sq = value.length_squared();
    if !len_sq.is_finite() || len_sq <= NORM_EPSILON_SQ {
        return None;
    }
    let inv_len = 1.0 / det_sqrt(len_sq);
    let unit = value * inv_len;
    unit.is_finite().then_some(canonical_vec3(unit))
}

#[must_use]
fn det_length(value: Vec3) -> f32 {
    if !value.is_finite() {
        return 0.0;
    }
    let len_sq = value.length_squared();
    if !len_sq.is_finite() || len_sq <= 0.0 {
        0.0
    } else {
        det_sqrt(len_sq)
    }
}

#[derive(
    Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub struct CollisionMask(u32);

impl CollisionMask {
    pub const NONE: Self = Self(0);
    pub const ALL: Self = Self(u32::MAX);
    pub const ENVIRONMENT: Self = Self(1 << 0);
    pub const PLAYER: Self = Self(1 << 1);
    pub const ENEMY: Self = Self(1 << 2);
    pub const PROJECTILE: Self = Self(1 << 3);
    pub const SENSOR: Self = Self(1 << 4);
    pub const DYNAMIC_PROP: Self = Self(1 << 5);
    pub const INTERACTABLE: Self = Self(1 << 6);
    pub const CAMERA: Self = Self(1 << 7);

    #[must_use]
    pub const fn from_bits(bits: u32) -> Self {
        Self(bits)
    }

    #[must_use]
    pub const fn bits(self) -> u32 {
        self.0
    }

    #[must_use]
    pub const fn bit(index: u8) -> Self {
        if index < 32 {
            Self(1u32 << index)
        } else {
            Self::NONE
        }
    }

    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    #[must_use]
    pub const fn intersects(self, other: Self) -> bool {
        (self.0 & other.0) != 0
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
    pub const fn without(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }

    #[must_use]
    pub const fn to_collision_layer(self) -> CollisionLayer {
        CollisionLayer::from_bits(self.0)
    }
}

impl From<CollisionLayer> for CollisionMask {
    fn from(layer: CollisionLayer) -> Self {
        Self::from_bits(layer.bits())
    }
}

impl BitOr for CollisionMask {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self::Output {
        Self(self.0 | rhs.0)
    }
}

impl BitOrAssign for CollisionMask {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

impl BitAnd for CollisionMask {
    type Output = Self;

    fn bitand(self, rhs: Self) -> Self::Output {
        Self(self.0 & rhs.0)
    }
}

impl BitAndAssign for CollisionMask {
    fn bitand_assign(&mut self, rhs: Self) {
        self.0 &= rhs.0;
    }
}

impl Not for CollisionMask {
    type Output = Self;

    fn not(self) -> Self::Output {
        Self(!self.0)
    }
}

#[derive(
    Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub enum FilterMatchMode {
    #[default]
    Symmetric,
    OneWay,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct CollisionFilterMask {
    pub membership: CollisionMask,
    pub filter: CollisionMask,
}

impl Default for CollisionFilterMask {
    fn default() -> Self {
        Self::all()
    }
}

impl CollisionFilterMask {
    #[must_use]
    pub const fn new(membership: CollisionMask, filter: CollisionMask) -> Self {
        Self { membership, filter }
    }

    #[must_use]
    pub const fn all() -> Self {
        Self {
            membership: CollisionMask::ALL,
            filter: CollisionMask::ALL,
        }
    }

    #[must_use]
    pub const fn none() -> Self {
        Self {
            membership: CollisionMask::NONE,
            filter: CollisionMask::NONE,
        }
    }

    #[must_use]
    pub const fn from_collision_groups(groups: CollisionGroups) -> Self {
        Self {
            membership: CollisionMask::from_bits(groups.memberships),
            filter: CollisionMask::from_bits(groups.filters),
        }
    }

    #[must_use]
    pub const fn matches_symmetric(self, target: Self) -> bool {
        self.filter.intersects(target.membership) && target.filter.intersects(self.membership)
    }

    #[must_use]
    pub const fn matches_one_way(self, target: Self) -> bool {
        self.filter.intersects(target.membership)
    }

    #[must_use]
    pub const fn matches(self, target: Self, mode: FilterMatchMode) -> bool {
        match mode {
            FilterMatchMode::Symmetric => self.matches_symmetric(target),
            FilterMatchMode::OneWay => self.matches_one_way(target),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpatialQueryFilter {
    pub filter_mask: CollisionFilterMask,
    pub mode: FilterMatchMode,
    pub ignored_entities: BTreeSet<u64>,
    pub include_sensors: bool,
}

impl Default for SpatialQueryFilter {
    fn default() -> Self {
        Self {
            filter_mask: CollisionFilterMask::all(),
            mode: FilterMatchMode::Symmetric,
            ignored_entities: BTreeSet::new(),
            include_sensors: true,
        }
    }
}

impl SpatialQueryFilter {
    #[must_use]
    pub fn new(filter_mask: CollisionFilterMask) -> Self {
        Self {
            filter_mask,
            ..Self::default()
        }
    }

    #[must_use]
    pub fn with_mode(mut self, mode: FilterMatchMode) -> Self {
        self.mode = mode;
        self
    }

    #[must_use]
    pub fn with_sensors(mut self, include_sensors: bool) -> Self {
        self.include_sensors = include_sensors;
        self
    }

    #[must_use]
    pub fn exclude_sensors(mut self) -> Self {
        self.include_sensors = false;
        self
    }

    #[must_use]
    pub fn ignore_entity(mut self, entity_id: u64) -> Self {
        self.ignored_entities.insert(entity_id);
        self
    }

    #[must_use]
    pub fn ignore_ecs_entity(mut self, entity: Entity) -> Self {
        self.ignored_entities.insert(entity.to_bits().get());
        self
    }

    #[must_use]
    pub fn ignore_entities<I>(mut self, entity_ids: I) -> Self
    where
        I: IntoIterator<Item = u64>,
    {
        self.ignored_entities.extend(entity_ids);
        self
    }

    #[must_use]
    pub fn accepts(
        &self,
        entity_id: u64,
        target_mask: CollisionFilterMask,
        is_sensor: bool,
    ) -> bool {
        if !self.include_sensors && is_sensor {
            return false;
        }
        if self.ignored_entities.contains(&entity_id) {
            return false;
        }
        self.filter_mask.matches(target_mask, self.mode)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub enum QueryPrimitive {
    Aabb {
        min: Vec3,
        max: Vec3,
    },
    Sphere {
        center: Vec3,
        radius: f32,
    },
    Capsule {
        segment_start: Vec3,
        segment_end: Vec3,
        radius: f32,
    },
}

impl QueryPrimitive {
    #[must_use]
    pub fn aabb(min: Vec3, max: Vec3) -> Self {
        Self::Aabb {
            min: min.min(max),
            max: min.max(max),
        }
    }

    #[must_use]
    pub fn aabb_from_center_half_extents(center: Vec3, half_extents: Vec3) -> Self {
        let abs_half = half_extents.abs();
        Self::Aabb {
            min: center - abs_half,
            max: center + abs_half,
        }
    }

    #[must_use]
    pub const fn sphere(center: Vec3, radius: f32) -> Self {
        Self::Sphere { center, radius }
    }

    #[must_use]
    pub const fn capsule(segment_start: Vec3, segment_end: Vec3, radius: f32) -> Self {
        Self::Capsule {
            segment_start,
            segment_end,
            radius,
        }
    }

    #[must_use]
    pub fn capsule_y(center: Vec3, half_height: f32, radius: f32) -> Self {
        let offset = Vec3::new(0.0, half_height, 0.0);
        Self::Capsule {
            segment_start: center - offset,
            segment_end: center + offset,
            radius,
        }
    }

    #[must_use]
    pub fn is_valid(&self) -> bool {
        match *self {
            Self::Aabb { min, max } => {
                min.is_finite()
                    && max.is_finite()
                    && min.x <= max.x
                    && min.y <= max.y
                    && min.z <= max.z
            }
            Self::Sphere { center, radius } => {
                center.is_finite() && radius.is_finite() && radius >= 0.0
            }
            Self::Capsule {
                segment_start,
                segment_end,
                radius,
            } => {
                segment_start.is_finite()
                    && segment_end.is_finite()
                    && radius.is_finite()
                    && radius >= 0.0
            }
        }
    }

    #[must_use]
    fn world_aabb(&self) -> (Vec3, Vec3) {
        match *self {
            Self::Aabb { min, max } => (min, max),
            Self::Sphere { center, radius } => {
                let r = Vec3::splat(radius);
                (center - r, center + r)
            }
            Self::Capsule {
                segment_start,
                segment_end,
                radius,
            } => {
                let r = Vec3::splat(radius);
                (
                    segment_start.min(segment_end) - r,
                    segment_start.max(segment_end) + r,
                )
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct QueryCollider {
    pub entity_id: u64,
    pub primitive: QueryPrimitive,
    pub filter_mask: CollisionFilterMask,
    pub is_sensor: bool,
}

impl QueryCollider {
    #[must_use]
    pub const fn new(
        entity_id: u64,
        primitive: QueryPrimitive,
        filter_mask: CollisionFilterMask,
    ) -> Self {
        Self {
            entity_id,
            primitive,
            filter_mask,
            is_sensor: false,
        }
    }

    #[must_use]
    pub fn from_ecs_entity(
        entity: Entity,
        primitive: QueryPrimitive,
        filter_mask: CollisionFilterMask,
    ) -> Self {
        Self::new(entity.to_bits().get(), primitive, filter_mask)
    }

    #[must_use]
    pub const fn with_sensor(mut self, is_sensor: bool) -> Self {
        self.is_sensor = is_sensor;
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct RayQuery {
    pub origin: Vec3,
    pub direction: Vec3,
    pub max_distance: f32,
    pub solid: bool,
}

impl RayQuery {
    #[must_use]
    pub const fn new(origin: Vec3, direction: Vec3, max_distance: f32) -> Self {
        Self {
            origin,
            direction,
            max_distance,
            solid: true,
        }
    }

    #[must_use]
    pub const fn with_solid(mut self, solid: bool) -> Self {
        self.solid = solid;
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub enum SweepShape {
    Sphere {
        radius: f32,
    },
    Capsule {
        half_height: f32,
        radius: f32,
        axis: Vec3,
    },
    Aabb {
        half_extents: Vec3,
    },
}

impl SweepShape {
    #[must_use]
    pub const fn sphere(radius: f32) -> Self {
        Self::Sphere { radius }
    }

    #[must_use]
    pub const fn capsule_y(half_height: f32, radius: f32) -> Self {
        Self::Capsule {
            half_height,
            radius,
            axis: Vec3::Y,
        }
    }

    #[must_use]
    pub const fn capsule(half_height: f32, radius: f32, axis: Vec3) -> Self {
        Self::Capsule {
            half_height,
            radius,
            axis,
        }
    }

    #[must_use]
    pub const fn aabb(half_extents: Vec3) -> Self {
        Self::Aabb { half_extents }
    }

    #[must_use]
    fn normalized_half_extents(&self) -> Option<Vec3> {
        match *self {
            Self::Sphere { radius } => {
                if radius.is_finite() && radius >= 0.0 {
                    Some(Vec3::splat(radius))
                } else {
                    None
                }
            }
            Self::Capsule {
                half_height,
                radius,
                axis,
            } => {
                if !half_height.is_finite()
                    || half_height < 0.0
                    || !radius.is_finite()
                    || radius < 0.0
                {
                    return None;
                }
                let unit_axis = det_normalize(axis)?;
                let extent = unit_axis.abs() * half_height + Vec3::splat(radius);
                extent.is_finite().then_some(extent)
            }
            Self::Aabb { half_extents } => {
                if half_extents.is_finite()
                    && half_extents.x >= 0.0
                    && half_extents.y >= 0.0
                    && half_extents.z >= 0.0
                {
                    Some(half_extents)
                } else {
                    None
                }
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct ShapeSweepQuery {
    pub shape: SweepShape,
    pub origin: Vec3,
    pub direction: Vec3,
    pub max_distance: f32,
    pub include_initial_overlap: bool,
}

impl ShapeSweepQuery {
    #[must_use]
    pub const fn new(shape: SweepShape, origin: Vec3, direction: Vec3, max_distance: f32) -> Self {
        Self {
            shape,
            origin,
            direction,
            max_distance,
            include_initial_overlap: true,
        }
    }

    #[must_use]
    pub const fn with_initial_overlap(mut self, include_initial_overlap: bool) -> Self {
        self.include_initial_overlap = include_initial_overlap;
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct SpatialHit {
    pub entity_id: u64,
    pub toi: f32,
    pub distance: f32,
    pub point: Vec3,
    pub normal: Vec3,
    pub started_overlapping: bool,
}

impl SpatialHit {
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        digest_spatial_hit(self)
    }

    #[must_use]
    pub fn canonical_bits_tuple(&self) -> (u64, u32, u32, [u32; 3], [u32; 3], bool) {
        (
            self.entity_id,
            canonical_f32_bits(self.toi),
            canonical_f32_bits(self.distance),
            [
                canonical_f32_bits(self.point.x),
                canonical_f32_bits(self.point.y),
                canonical_f32_bits(self.point.z),
            ],
            [
                canonical_f32_bits(self.normal.x),
                canonical_f32_bits(self.normal.y),
                canonical_f32_bits(self.normal.z),
            ],
            self.started_overlapping,
        )
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SpatialQueryReport {
    pub hits: Vec<SpatialHit>,
    pub digest: [u8; 32],
}

impl SpatialQueryReport {
    #[must_use]
    pub fn from_hits(mut hits: Vec<SpatialHit>) -> Self {
        SpatialHitSorter::sort_hits(&mut hits);
        let digest = digest_spatial_hits(&hits);
        Self { hits, digest }
    }

    #[must_use]
    pub fn first(&self) -> Option<&SpatialHit> {
        self.hits.first()
    }

    #[must_use]
    pub fn digest_hex(&self) -> String {
        hash_to_hex(&self.digest)
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct SpatialHitSorter;

impl SpatialHitSorter {
    #[must_use]
    pub fn compare(a: &SpatialHit, b: &SpatialHit) -> Ordering {
        let toi_a = canonical_zero(a.toi);
        let toi_b = canonical_zero(b.toi);
        let dist_a = canonical_zero(a.distance);
        let dist_b = canonical_zero(b.distance);

        toi_a
            .total_cmp(&toi_b)
            .then_with(|| dist_a.total_cmp(&dist_b))
            .then_with(|| a.entity_id.cmp(&b.entity_id))
            .then_with(|| a.started_overlapping.cmp(&b.started_overlapping))
    }

    pub fn sort_hits(hits: &mut [SpatialHit]) {
        hits.sort_by(Self::compare);
    }

    #[must_use]
    pub fn select_first(hits: &[SpatialHit]) -> Option<SpatialHit> {
        hits.iter().copied().min_by(Self::compare)
    }
}

#[must_use]
pub fn digest_spatial_hit(hit: &SpatialHit) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(DIGEST_DOMAIN_TAG);
    hasher.write_u64(1);
    write_hit_to_hasher(&mut hasher, hit);
    hasher.finalize()
}

#[must_use]
pub fn digest_spatial_hits(hits: &[SpatialHit]) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(DIGEST_DOMAIN_TAG);
    hasher.write_u64(hits.len() as u64);
    for hit in hits {
        write_hit_to_hasher(&mut hasher, hit);
    }
    hasher.finalize()
}

#[must_use]
pub fn digest_spatial_hits_hex(hits: &[SpatialHit]) -> String {
    hash_to_hex(&digest_spatial_hits(hits))
}

fn write_hit_to_hasher(hasher: &mut Blake3Hasher, hit: &SpatialHit) {
    hasher.write_u64(hit.entity_id);
    hasher.write_f32(hit.toi);
    hasher.write_f32(hit.distance);
    hasher.write_vec3(hit.point);
    hasher.write_vec3(hit.normal);
    hasher.write_bool(hit.started_overlapping);
}

#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
pub struct DeterministicQuerySolver {
    colliders: BTreeMap<u64, QueryCollider>,
}

impl DeterministicQuerySolver {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            colliders: BTreeMap::new(),
        }
    }

    pub fn insert_collider(&mut self, collider: QueryCollider) -> bool {
        if !collider.primitive.is_valid() {
            return false;
        }
        self.colliders.insert(collider.entity_id, collider);
        true
    }

    pub fn remove_collider(&mut self, entity_id: u64) -> Option<QueryCollider> {
        self.colliders.remove(&entity_id)
    }

    pub fn clear(&mut self) {
        self.colliders.clear();
    }

    #[must_use]
    pub fn collider_count(&self) -> usize {
        self.colliders.len()
    }

    #[must_use]
    pub fn get_collider(&self, entity_id: u64) -> Option<&QueryCollider> {
        self.colliders.get(&entity_id)
    }

    #[must_use]
    pub fn raycast_all(&self, query: &RayQuery, filter: &SpatialQueryFilter) -> Vec<SpatialHit> {
        let mut hits = Vec::new();
        self.raycast_all_into(query, filter, &mut hits);
        hits
    }

    pub fn raycast_all_into(
        &self,
        query: &RayQuery,
        filter: &SpatialQueryFilter,
        out: &mut Vec<SpatialHit>,
    ) {
        out.clear();
        if !query.origin.is_finite() || !query.max_distance.is_finite() || query.max_distance < 0.0
        {
            return;
        }
        let Some(unit_dir) = det_normalize(query.direction) else {
            return;
        };

        for (&entity_id, collider) in &self.colliders {
            if !filter.accepts(entity_id, collider.filter_mask, collider.is_sensor) {
                continue;
            }
            if let Some(raw) = ray_vs_primitive(
                query.origin,
                unit_dir,
                query.max_distance,
                &collider.primitive,
                query.solid,
            ) {
                out.push(build_spatial_hit(entity_id, raw, query.max_distance));
            }
        }
        SpatialHitSorter::sort_hits(out);
    }

    #[must_use]
    pub fn raycast_first(
        &self,
        query: &RayQuery,
        filter: &SpatialQueryFilter,
    ) -> Option<SpatialHit> {
        let hits = self.raycast_all(query, filter);
        hits.into_iter().next()
    }

    #[must_use]
    pub fn raycast_report(
        &self,
        query: &RayQuery,
        filter: &SpatialQueryFilter,
    ) -> SpatialQueryReport {
        SpatialQueryReport::from_hits(self.raycast_all(query, filter))
    }

    #[must_use]
    pub fn shapecast_all(
        &self,
        query: &ShapeSweepQuery,
        filter: &SpatialQueryFilter,
    ) -> Vec<SpatialHit> {
        let mut hits = Vec::new();
        self.shapecast_all_into(query, filter, &mut hits);
        hits
    }

    pub fn shapecast_all_into(
        &self,
        query: &ShapeSweepQuery,
        filter: &SpatialQueryFilter,
        out: &mut Vec<SpatialHit>,
    ) {
        out.clear();
        if !query.origin.is_finite() || !query.max_distance.is_finite() || query.max_distance < 0.0
        {
            return;
        }
        if query.shape.normalized_half_extents().is_none() {
            return;
        }
        let Some(unit_dir) = det_normalize(query.direction) else {
            return;
        };

        for (&entity_id, collider) in &self.colliders {
            if !filter.accepts(entity_id, collider.filter_mask, collider.is_sensor) {
                continue;
            }
            if let Some(raw) = sweep_shape_vs_primitive(
                &query.shape,
                query.origin,
                unit_dir,
                query.max_distance,
                &collider.primitive,
                query.include_initial_overlap,
            ) {
                out.push(build_spatial_hit(entity_id, raw, query.max_distance));
            }
        }
        SpatialHitSorter::sort_hits(out);
    }

    #[must_use]
    pub fn shapecast_first(
        &self,
        query: &ShapeSweepQuery,
        filter: &SpatialQueryFilter,
    ) -> Option<SpatialHit> {
        let hits = self.shapecast_all(query, filter);
        hits.into_iter().next()
    }

    #[must_use]
    pub fn shapecast_report(
        &self,
        query: &ShapeSweepQuery,
        filter: &SpatialQueryFilter,
    ) -> SpatialQueryReport {
        SpatialQueryReport::from_hits(self.shapecast_all(query, filter))
    }
}

#[derive(Debug, Clone, Copy)]
struct RawHit {
    distance: f32,
    point: Vec3,
    normal: Vec3,
    started_overlapping: bool,
}

#[must_use]
fn build_spatial_hit(entity_id: u64, raw: RawHit, max_distance: f32) -> SpatialHit {
    let clamped_distance = if raw.distance.is_finite() {
        canonical_zero(raw.distance.clamp(0.0, max_distance))
    } else {
        0.0
    };
    let toi = if max_distance > 0.0 {
        canonical_zero((clamped_distance / max_distance).clamp(0.0, 1.0))
    } else {
        0.0
    };
    SpatialHit {
        entity_id,
        toi,
        distance: clamped_distance,
        point: canonical_vec3(raw.point),
        normal: canonical_vec3(raw.normal),
        started_overlapping: raw.started_overlapping,
    }
}

#[must_use]
fn ray_vs_primitive(
    origin: Vec3,
    unit_dir: Vec3,
    max_dist: f32,
    primitive: &QueryPrimitive,
    solid: bool,
) -> Option<RawHit> {
    match *primitive {
        QueryPrimitive::Aabb { min, max } => {
            ray_vs_aabb(origin, unit_dir, max_dist, min, max, solid)
        }
        QueryPrimitive::Sphere { center, radius } => {
            ray_vs_sphere(origin, unit_dir, max_dist, center, radius, solid)
        }
        QueryPrimitive::Capsule {
            segment_start,
            segment_end,
            radius,
        } => ray_vs_capsule(
            origin,
            unit_dir,
            max_dist,
            segment_start,
            segment_end,
            radius,
            solid,
        ),
    }
}

#[must_use]
fn ray_vs_aabb(
    origin: Vec3,
    unit_dir: Vec3,
    max_dist: f32,
    min: Vec3,
    max: Vec3,
    solid: bool,
) -> Option<RawHit> {
    let inside = origin.x >= min.x
        && origin.x <= max.x
        && origin.y >= min.y
        && origin.y <= max.y
        && origin.z >= min.z
        && origin.z <= max.z;
    if inside {
        if solid {
            return Some(RawHit {
                distance: 0.0,
                point: origin,
                normal: -unit_dir,
                started_overlapping: true,
            });
        }
        return None;
    }

    let origin_arr = origin.to_array();
    let dir_arr = unit_dir.to_array();
    let min_arr = min.to_array();
    let max_arr = max.to_array();

    let mut t_min = 0.0_f32;
    let mut t_max = max_dist;
    let mut hit_axis = 0_usize;
    let mut hit_sign = -1.0_f32;
    let mut hit_found = false;

    for axis in 0..3 {
        let o = origin_arr[axis];
        let d = dir_arr[axis];
        let bmin = min_arr[axis];
        let bmax = max_arr[axis];
        if d.abs() <= SLAB_PARALLEL_EPSILON {
            if o < bmin || o > bmax {
                return None;
            }
            continue;
        }
        let inv_d = 1.0 / d;
        let (t0, t1, enter_sign) = if inv_d >= 0.0 {
            ((bmin - o) * inv_d, (bmax - o) * inv_d, -1.0)
        } else {
            ((bmax - o) * inv_d, (bmin - o) * inv_d, 1.0)
        };
        if (t0 > t_min || !hit_found) && t0 >= t_min {
            t_min = t0;
            hit_axis = axis;
            hit_sign = enter_sign;
            hit_found = true;
        }
        if t1 < t_max {
            t_max = t1;
        }
        if t_min > t_max {
            return None;
        }
    }

    if !t_min.is_finite() || t_min < 0.0 || t_min > max_dist {
        return None;
    }

    let mut normal_arr = [0.0_f32; 3];
    if hit_found {
        normal_arr[hit_axis] = hit_sign;
    } else {
        normal_arr = (-unit_dir).to_array();
    }
    let normal = det_normalize(Vec3::from_array(normal_arr)).unwrap_or(-unit_dir);
    let point = origin + unit_dir * t_min;
    Some(RawHit {
        distance: t_min,
        point,
        normal,
        started_overlapping: false,
    })
}

#[must_use]
fn ray_vs_aabb_interval(
    origin: Vec3,
    unit_dir: Vec3,
    max_dist: f32,
    min: Vec3,
    max: Vec3,
) -> Option<(f32, f32)> {
    let origin_arr = origin.to_array();
    let dir_arr = unit_dir.to_array();
    let min_arr = min.to_array();
    let max_arr = max.to_array();

    let mut t_min = 0.0_f32;
    let mut t_max = max_dist;

    for axis in 0..3 {
        let o = origin_arr[axis];
        let d = dir_arr[axis];
        let bmin = min_arr[axis];
        let bmax = max_arr[axis];
        if d.abs() <= SLAB_PARALLEL_EPSILON {
            if o < bmin || o > bmax {
                return None;
            }
            continue;
        }
        let inv_d = 1.0 / d;
        let (t0, t1) = if inv_d >= 0.0 {
            ((bmin - o) * inv_d, (bmax - o) * inv_d)
        } else {
            ((bmax - o) * inv_d, (bmin - o) * inv_d)
        };
        if t0 > t_min {
            t_min = t0;
        }
        if t1 < t_max {
            t_max = t1;
        }
        if t_min > t_max {
            return None;
        }
    }

    if !t_min.is_finite() || !t_max.is_finite() || t_max < 0.0 || t_min > max_dist {
        return None;
    }
    Some((t_min.max(0.0), t_max.min(max_dist)))
}

#[must_use]
fn ray_vs_sphere(
    origin: Vec3,
    unit_dir: Vec3,
    max_dist: f32,
    center: Vec3,
    radius: f32,
    solid: bool,
) -> Option<RawHit> {
    let m = origin - center;
    let c = m.dot(m) - radius * radius;
    if c <= 0.0 {
        if solid {
            let normal = det_normalize(m).unwrap_or(-unit_dir);
            return Some(RawHit {
                distance: 0.0,
                point: origin,
                normal,
                started_overlapping: true,
            });
        }
        return None;
    }
    let b = m.dot(unit_dir);
    if b > 0.0 {
        return None;
    }
    let disc = b * b - c;
    if disc < 0.0 {
        return None;
    }
    let t = (-b - det_sqrt(disc)).max(0.0);
    if !t.is_finite() || t > max_dist {
        return None;
    }
    let point = origin + unit_dir * t;
    let normal = det_normalize(point - center).unwrap_or(-unit_dir);
    Some(RawHit {
        distance: t,
        point,
        normal,
        started_overlapping: false,
    })
}

#[must_use]
fn closest_point_on_segment(point: Vec3, seg_a: Vec3, seg_b: Vec3) -> Vec3 {
    let ab = seg_b - seg_a;
    let ab_len_sq = ab.length_squared();
    if ab_len_sq <= NORM_EPSILON_SQ {
        return seg_a;
    }
    let s = ((point - seg_a).dot(ab) / ab_len_sq).clamp(0.0, 1.0);
    seg_a + ab * s
}

#[must_use]
fn ray_vs_capsule(
    origin: Vec3,
    unit_dir: Vec3,
    max_dist: f32,
    seg_a: Vec3,
    seg_b: Vec3,
    radius: f32,
    solid: bool,
) -> Option<RawHit> {
    let ab = seg_b - seg_a;
    let ab_len_sq = ab.length_squared();
    if ab_len_sq <= NORM_EPSILON_SQ {
        return ray_vs_sphere(origin, unit_dir, max_dist, seg_a, radius, solid);
    }

    let closest_start = closest_point_on_segment(origin, seg_a, seg_b);
    let start_delta = origin - closest_start;
    if start_delta.length_squared() <= radius * radius {
        if solid {
            let normal = det_normalize(start_delta).unwrap_or(-unit_dir);
            return Some(RawHit {
                distance: 0.0,
                point: origin,
                normal,
                started_overlapping: true,
            });
        }
        return None;
    }

    let ab_len = det_sqrt(ab_len_sq);
    let axis = ab / ab_len;
    let ao = origin - seg_a;
    let d_perp = unit_dir - axis * unit_dir.dot(axis);
    let ao_perp = ao - axis * ao.dot(axis);

    let mut best: Option<RawHit> = None;

    let qa = d_perp.dot(d_perp);
    if qa > NORM_EPSILON_SQ {
        let qb = ao_perp.dot(d_perp);
        let qc = ao_perp.dot(ao_perp) - radius * radius;
        let disc = qb * qb - qa * qc;
        if disc >= 0.0 {
            let t = (-qb - det_sqrt(disc)) / qa;
            if t.is_finite() && t >= 0.0 && t <= max_dist {
                let point = origin + unit_dir * t;
                let proj = (point - seg_a).dot(axis);
                if proj >= 0.0 && proj <= ab_len {
                    let spine = seg_a + axis * proj;
                    let normal = det_normalize(point - spine).unwrap_or(-unit_dir);
                    best = Some(RawHit {
                        distance: t,
                        point,
                        normal,
                        started_overlapping: false,
                    });
                }
            }
        }
    }

    for cap_center in [seg_a, seg_b] {
        if let Some(cap_hit) = ray_vs_sphere(origin, unit_dir, max_dist, cap_center, radius, false)
            && best.is_none_or(|cur| cap_hit.distance < cur.distance)
        {
            best = Some(cap_hit);
        }
    }

    best
}

#[must_use]
fn sweep_shape_vs_primitive(
    shape: &SweepShape,
    origin: Vec3,
    unit_dir: Vec3,
    max_dist: f32,
    primitive: &QueryPrimitive,
    include_initial_overlap: bool,
) -> Option<RawHit> {
    match (*shape, *primitive) {
        (SweepShape::Sphere { radius }, QueryPrimitive::Sphere { center, radius: r2 }) => {
            let sum_r = radius + r2;
            let hit = ray_vs_sphere(
                origin,
                unit_dir,
                max_dist,
                center,
                sum_r,
                include_initial_overlap,
            )?;
            let contact_point = if hit.started_overlapping {
                center + hit.normal * r2
            } else {
                let sphere_center_at_hit = origin + unit_dir * hit.distance;
                sphere_center_at_hit - hit.normal * radius
            };
            Some(RawHit {
                distance: hit.distance,
                point: contact_point,
                normal: hit.normal,
                started_overlapping: hit.started_overlapping,
            })
        }
        (
            SweepShape::Sphere { radius },
            QueryPrimitive::Capsule {
                segment_start,
                segment_end,
                radius: r2,
            },
        ) => {
            let sum_r = radius + r2;
            let hit = ray_vs_capsule(
                origin,
                unit_dir,
                max_dist,
                segment_start,
                segment_end,
                sum_r,
                include_initial_overlap,
            )?;
            let sphere_center_at_hit = origin + unit_dir * hit.distance;
            let closest =
                closest_point_on_segment(sphere_center_at_hit, segment_start, segment_end);
            let contact_point = closest + hit.normal * r2;
            Some(RawHit {
                distance: hit.distance,
                point: contact_point,
                normal: hit.normal,
                started_overlapping: hit.started_overlapping,
            })
        }
        (SweepShape::Sphere { radius }, QueryPrimitive::Aabb { min, max }) => sweep_sphere_vs_aabb(
            origin,
            radius,
            unit_dir,
            max_dist,
            min,
            max,
            include_initial_overlap,
        ),
        (SweepShape::Aabb { half_extents }, QueryPrimitive::Aabb { min, max }) => {
            sweep_aabb_vs_aabb(
                origin,
                half_extents,
                unit_dir,
                max_dist,
                min,
                max,
                include_initial_overlap,
            )
        }
        (
            SweepShape::Aabb { half_extents },
            QueryPrimitive::Sphere {
                center,
                radius: sphere_r,
            },
        ) => {
            let aabb_min = origin - half_extents;
            let aabb_max = origin + half_extents;
            let hit = sweep_sphere_vs_aabb(
                center,
                sphere_r,
                -unit_dir,
                max_dist,
                aabb_min,
                aabb_max,
                include_initial_overlap,
            )?;
            let normal = -hit.normal;
            let contact_point = center + normal * sphere_r;
            Some(RawHit {
                distance: hit.distance,
                point: contact_point,
                normal,
                started_overlapping: hit.started_overlapping,
            })
        }
        (
            SweepShape::Aabb { half_extents },
            QueryPrimitive::Capsule {
                segment_start,
                segment_end,
                radius: cap_r,
            },
        ) => {
            let aabb_min = origin - half_extents;
            let aabb_max = origin + half_extents;
            let cap_center = (segment_start + segment_end) * 0.5;
            let hit = sweep_capsule_vs_aabb(
                segment_start - cap_center,
                segment_end - cap_center,
                cap_r,
                cap_center,
                -unit_dir,
                max_dist,
                aabb_min,
                aabb_max,
                include_initial_overlap,
            )?;
            let normal = -hit.normal;
            let contact_point = hit.point + unit_dir * hit.distance;
            Some(RawHit {
                distance: hit.distance,
                point: contact_point,
                normal,
                started_overlapping: hit.started_overlapping,
            })
        }
        (
            SweepShape::Capsule {
                half_height,
                radius,
                axis,
            },
            QueryPrimitive::Sphere {
                center,
                radius: sphere_r,
            },
        ) => {
            let unit_axis = det_normalize(axis)?;
            let seg_a = origin - unit_axis * half_height;
            let seg_b = origin + unit_axis * half_height;
            let hit = ray_vs_capsule(
                center,
                -unit_dir,
                max_dist,
                seg_a,
                seg_b,
                radius + sphere_r,
                include_initial_overlap,
            )?;
            let normal = -hit.normal;
            let contact_point = center + normal * sphere_r;
            Some(RawHit {
                distance: hit.distance,
                point: contact_point,
                normal,
                started_overlapping: hit.started_overlapping,
            })
        }
        (
            SweepShape::Capsule {
                half_height,
                radius,
                axis,
            },
            QueryPrimitive::Aabb { min, max },
        ) => {
            let unit_axis = det_normalize(axis)?;
            let offset = unit_axis * half_height;
            sweep_capsule_vs_aabb(
                -offset,
                offset,
                radius,
                origin,
                unit_dir,
                max_dist,
                min,
                max,
                include_initial_overlap,
            )
        }
        (
            SweepShape::Capsule {
                half_height,
                radius,
                axis,
            },
            QueryPrimitive::Capsule {
                segment_start,
                segment_end,
                radius: r2,
            },
        ) => {
            let unit_axis = det_normalize(axis)?;
            let offset = unit_axis * half_height;
            sweep_capsule_vs_capsule(
                origin - offset,
                origin + offset,
                radius,
                unit_dir,
                max_dist,
                segment_start,
                segment_end,
                r2,
                include_initial_overlap,
            )
        }
    }
}

#[must_use]
fn sweep_sphere_vs_aabb(
    origin: Vec3,
    radius: f32,
    unit_dir: Vec3,
    max_dist: f32,
    min: Vec3,
    max: Vec3,
    include_initial_overlap: bool,
) -> Option<RawHit> {
    let closest_start = origin.clamp(min, max);
    let delta_start = origin - closest_start;
    if delta_start.length_squared() <= radius * radius {
        if include_initial_overlap {
            let normal = det_normalize(delta_start).unwrap_or(-unit_dir);
            return Some(RawHit {
                distance: 0.0,
                point: closest_start,
                normal,
                started_overlapping: true,
            });
        }
        return None;
    }

    let r_vec = Vec3::splat(radius);
    let slab_hit = ray_vs_aabb(origin, unit_dir, max_dist, min - r_vec, max + r_vec, true)?;
    let clamped_slab = slab_hit.point.clamp(min, max);
    let dist_to_box = det_length(slab_hit.point - clamped_slab);
    if (dist_to_box - radius).abs() <= FACE_REGION_TOLERANCE {
        return Some(RawHit {
            distance: slab_hit.distance,
            point: clamped_slab,
            normal: slab_hit.normal,
            started_overlapping: false,
        });
    }

    let corners = [
        Vec3::new(min.x, min.y, min.z),
        Vec3::new(max.x, min.y, min.z),
        Vec3::new(min.x, max.y, min.z),
        Vec3::new(max.x, max.y, min.z),
        Vec3::new(min.x, min.y, max.z),
        Vec3::new(max.x, min.y, max.z),
        Vec3::new(min.x, max.y, max.z),
        Vec3::new(max.x, max.y, max.z),
    ];
    let edge_indices: [(usize, usize); 12] = [
        (0, 1),
        (2, 3),
        (4, 5),
        (6, 7),
        (0, 2),
        (1, 3),
        (4, 6),
        (5, 7),
        (0, 4),
        (1, 5),
        (2, 6),
        (3, 7),
    ];

    let mut best: Option<RawHit> = None;
    for (i0, i1) in edge_indices {
        if let Some(edge_hit) = ray_vs_capsule(
            origin,
            unit_dir,
            max_dist,
            corners[i0],
            corners[i1],
            radius,
            false,
        ) && best.is_none_or(|cur| edge_hit.distance < cur.distance)
        {
            let contact = (edge_hit.point - edge_hit.normal * radius).clamp(min, max);
            best = Some(RawHit {
                distance: edge_hit.distance,
                point: contact,
                normal: edge_hit.normal,
                started_overlapping: false,
            });
        }
    }

    best
}

#[must_use]
fn sweep_aabb_vs_aabb(
    origin: Vec3,
    half_extents: Vec3,
    unit_dir: Vec3,
    max_dist: f32,
    min: Vec3,
    max: Vec3,
    include_initial_overlap: bool,
) -> Option<RawHit> {
    let exp_min = min - half_extents;
    let exp_max = max + half_extents;
    let hit = ray_vs_aabb(
        origin,
        unit_dir,
        max_dist,
        exp_min,
        exp_max,
        include_initial_overlap,
    )?;
    let contact = if hit.started_overlapping {
        origin.clamp(min, max)
    } else {
        (hit.point - hit.normal * half_extents).clamp(min, max)
    };
    Some(RawHit {
        distance: hit.distance,
        point: contact,
        normal: hit.normal,
        started_overlapping: hit.started_overlapping,
    })
}

#[must_use]
fn closest_point_segment_to_aabb(seg_a: Vec3, seg_b: Vec3, min: Vec3, max: Vec3) -> (Vec3, Vec3) {
    let ab = seg_b - seg_a;
    if ab.length_squared() <= NORM_EPSILON_SQ {
        return (seg_a, seg_a.clamp(min, max));
    }

    let mut lo = 0.0_f32;
    let mut hi = 1.0_f32;
    for _ in 0..GOLDEN_SEARCH_ITERATIONS {
        let m1 = lo + (hi - lo) / 3.0;
        let m2 = hi - (hi - lo) / 3.0;
        let p1 = seg_a + ab * m1;
        let p2 = seg_a + ab * m2;
        let d1 = (p1 - p1.clamp(min, max)).length_squared();
        let d2 = (p2 - p2.clamp(min, max)).length_squared();
        if d1 <= d2 {
            hi = m2;
        } else {
            lo = m1;
        }
    }
    let s = (lo + hi) * 0.5;
    let p_seg = seg_a + ab * s;
    let p_box = p_seg.clamp(min, max);
    (p_seg, p_box)
}

#[must_use]
fn closest_points_segment_segment(p1: Vec3, q1: Vec3, p2: Vec3, q2: Vec3) -> (Vec3, Vec3) {
    let d1 = q1 - p1;
    let d2 = q2 - p2;
    let r = p1 - p2;
    let a = d1.dot(d1);
    let e = d2.dot(d2);
    let f = d2.dot(r);

    let (s, t) = if a <= NORM_EPSILON_SQ && e <= NORM_EPSILON_SQ {
        (0.0, 0.0)
    } else if a <= NORM_EPSILON_SQ {
        (0.0, (f / e).clamp(0.0, 1.0))
    } else {
        let c = d1.dot(r);
        if e <= NORM_EPSILON_SQ {
            ((-c / a).clamp(0.0, 1.0), 0.0)
        } else {
            let b = d1.dot(d2);
            let denom = a * e - b * b;
            let mut s_val = if denom > NORM_EPSILON_SQ {
                ((b * f - c * e) / denom).clamp(0.0, 1.0)
            } else {
                0.0
            };
            let mut t_val = (b * s_val + f) / e;
            if t_val < 0.0 {
                t_val = 0.0;
                s_val = (-c / a).clamp(0.0, 1.0);
            } else if t_val > 1.0 {
                t_val = 1.0;
                s_val = ((b - c) / a).clamp(0.0, 1.0);
            }
            (s_val, t_val)
        }
    };

    (p1 + d1 * s, p2 + d2 * t)
}

#[expect(
    clippy::too_many_arguments,
    reason = "capsule sweep against AABB requires explicit capsule endpoints, radius, origin, direction, max_dist, AABB bounds, and overlap flag"
)]
#[must_use]
fn sweep_capsule_vs_aabb(
    rel_a: Vec3,
    rel_b: Vec3,
    radius: f32,
    origin: Vec3,
    unit_dir: Vec3,
    max_dist: f32,
    min: Vec3,
    max: Vec3,
    include_initial_overlap: bool,
) -> Option<RawHit> {
    let cap_half = rel_a.abs().max(rel_b.abs()) + Vec3::splat(radius);
    let (t_enter, t_exit) =
        ray_vs_aabb_interval(origin, unit_dir, max_dist, min - cap_half, max + cap_half)?;

    let (p_seg0, p_box0) = closest_point_segment_to_aabb(origin + rel_a, origin + rel_b, min, max);
    let delta0 = p_seg0 - p_box0;
    if delta0.length_squared() <= radius * radius {
        if include_initial_overlap {
            let normal = det_normalize(delta0).unwrap_or(-unit_dir);
            return Some(RawHit {
                distance: 0.0,
                point: p_box0,
                normal,
                started_overlapping: true,
            });
        }
        return None;
    }

    let mut t = t_enter;
    for _ in 0..CA_MAX_ITERATIONS {
        if t > t_exit + CA_HIT_TOLERANCE {
            return None;
        }
        let center_t = origin + unit_dir * t;
        let (p_seg, p_box) =
            closest_point_segment_to_aabb(center_t + rel_a, center_t + rel_b, min, max);
        let delta = p_seg - p_box;
        let sep = det_length(delta) - radius;
        if sep <= CA_HIT_TOLERANCE {
            let normal = det_normalize(delta).unwrap_or(-unit_dir);
            return Some(RawHit {
                distance: t.min(max_dist),
                point: p_box,
                normal,
                started_overlapping: false,
            });
        }
        t += sep;
    }
    None
}

#[expect(
    clippy::too_many_arguments,
    reason = "capsule-vs-capsule sweep requires explicit endpoints and radii for both capsules, direction, max_dist, and overlap flag"
)]
#[must_use]
fn sweep_capsule_vs_capsule(
    a0: Vec3,
    b0: Vec3,
    r1: f32,
    unit_dir: Vec3,
    max_dist: f32,
    a1: Vec3,
    b1: Vec3,
    r2: f32,
    include_initial_overlap: bool,
) -> Option<RawHit> {
    let sum_r = r1 + r2;
    let center0 = (a0 + b0) * 0.5;
    let half0 = (a0 - center0).abs().max((b0 - center0).abs()) + Vec3::splat(r1);
    let (t_min_box, t_max_box) = QueryPrimitive::Capsule {
        segment_start: a1,
        segment_end: b1,
        radius: r2,
    }
    .world_aabb();
    let (t_enter, t_exit) = ray_vs_aabb_interval(
        center0,
        unit_dir,
        max_dist,
        t_min_box - half0,
        t_max_box + half0,
    )?;

    let (p0, q0) = closest_points_segment_segment(a0, b0, a1, b1);
    let delta0 = p0 - q0;
    if delta0.length_squared() <= sum_r * sum_r {
        if include_initial_overlap {
            let normal = det_normalize(delta0).unwrap_or(-unit_dir);
            let contact = q0 + normal * r2;
            return Some(RawHit {
                distance: 0.0,
                point: contact,
                normal,
                started_overlapping: true,
            });
        }
        return None;
    }

    let mut t = t_enter;
    for _ in 0..CA_MAX_ITERATIONS {
        if t > t_exit + CA_HIT_TOLERANCE {
            return None;
        }
        let shift = unit_dir * t;
        let (p, q) = closest_points_segment_segment(a0 + shift, b0 + shift, a1, b1);
        let delta = p - q;
        let sep = det_length(delta) - sum_r;
        if sep <= CA_HIT_TOLERANCE {
            let normal = det_normalize(delta).unwrap_or(-unit_dir);
            let contact = q + normal * r2;
            return Some(RawHit {
                distance: t.min(max_dist),
                point: contact,
                normal,
                started_overlapping: false,
            });
        }
        t += sep;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collision_mask_bitflags_and_filter_modes() {
        let player = CollisionFilterMask::new(
            CollisionMask::PLAYER,
            CollisionMask::ENVIRONMENT | CollisionMask::ENEMY,
        );
        let enemy_mutual = CollisionFilterMask::new(
            CollisionMask::ENEMY,
            CollisionMask::PLAYER | CollisionMask::ENVIRONMENT,
        );
        let enemy_one_way =
            CollisionFilterMask::new(CollisionMask::ENEMY, CollisionMask::ENVIRONMENT);

        assert!(player.matches_symmetric(enemy_mutual));
        assert!(!player.matches_symmetric(enemy_one_way));
        assert!(player.matches_one_way(enemy_one_way));
        assert!(player.matches(enemy_one_way, FilterMatchMode::OneWay));
        assert!(!player.matches(enemy_one_way, FilterMatchMode::Symmetric));
        assert_eq!(CollisionMask::bit(32), CollisionMask::NONE);
        assert!(
            CollisionMask::PLAYER
                .union(CollisionMask::ENEMY)
                .contains(CollisionMask::PLAYER)
        );
        assert!(
            CollisionMask::PLAYER
                .union(CollisionMask::ENEMY)
                .without(CollisionMask::PLAYER)
                == CollisionMask::ENEMY
        );
    }

    #[test]
    fn raycast_first_all_and_max_distance() {
        let mut solver = DeterministicQuerySolver::new();
        assert!(solver.insert_collider(QueryCollider::new(
            10,
            QueryPrimitive::sphere(Vec3::new(0.0, 0.0, 4.0), 0.5),
            CollisionFilterMask::all(),
        )));
        assert!(solver.insert_collider(QueryCollider::new(
            20,
            QueryPrimitive::aabb(Vec3::new(-1.0, -1.0, 7.0), Vec3::new(1.0, 1.0, 9.0)),
            CollisionFilterMask::all(),
        )));

        let filter = SpatialQueryFilter::default();
        let query = RayQuery::new(Vec3::ZERO, Vec3::Z, 10.0);
        let all = solver.raycast_all(&query, &filter);
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].entity_id, 10);
        assert!((all[0].distance - 3.5).abs() < 1.0e-5);
        assert_eq!(all[1].entity_id, 20);
        assert!((all[1].distance - 7.0).abs() < 1.0e-5);

        let first = solver.raycast_first(&query, &filter).expect("first hit");
        assert_eq!(first.entity_id, 10);

        let short = RayQuery::new(Vec3::ZERO, Vec3::Z, 5.0);
        let short_hits = solver.raycast_all(&short, &filter);
        assert_eq!(short_hits.len(), 1);
        assert_eq!(short_hits[0].entity_id, 10);
    }

    #[test]
    fn hit_sorter_breaks_ties_by_entity_id_ascending() {
        let mut solver = DeterministicQuerySolver::new();
        for id in [300_u64, 100, 200] {
            solver.insert_collider(QueryCollider::new(
                id,
                QueryPrimitive::sphere(Vec3::new(0.0, 0.0, 5.0), 1.0),
                CollisionFilterMask::all(),
            ));
        }
        let hits = solver.raycast_all(
            &RayQuery::new(Vec3::ZERO, Vec3::Z, 10.0),
            &SpatialQueryFilter::default(),
        );
        let ids: Vec<u64> = hits.iter().map(|h| h.entity_id).collect();
        assert_eq!(ids, vec![100, 200, 300]);
    }

    #[test]
    fn degenerate_inputs_do_not_panic() {
        let mut solver = DeterministicQuerySolver::new();
        assert!(!solver.insert_collider(QueryCollider::new(
            1,
            QueryPrimitive::sphere(Vec3::NAN, 1.0),
            CollisionFilterMask::all(),
        )));
        assert!(!solver.insert_collider(QueryCollider::new(
            2,
            QueryPrimitive::sphere(Vec3::ZERO, -1.0),
            CollisionFilterMask::all(),
        )));
        solver.insert_collider(QueryCollider::new(
            3,
            QueryPrimitive::sphere(Vec3::new(0.0, 0.0, 3.0), 1.0),
            CollisionFilterMask::all(),
        ));

        let filter = SpatialQueryFilter::default();
        let bad_rays = [
            RayQuery::new(Vec3::ZERO, Vec3::ZERO, 10.0),
            RayQuery::new(Vec3::NAN, Vec3::Z, 10.0),
            RayQuery::new(Vec3::ZERO, Vec3::INFINITY, 10.0),
            RayQuery::new(Vec3::ZERO, Vec3::Z, f32::NAN),
            RayQuery::new(Vec3::ZERO, Vec3::Z, f32::INFINITY),
            RayQuery::new(Vec3::ZERO, Vec3::Z, -5.0),
        ];
        for ray in bad_rays {
            assert!(solver.raycast_all(&ray, &filter).is_empty());
            assert!(solver.raycast_first(&ray, &filter).is_none());
        }

        let bad_sweeps = [
            ShapeSweepQuery::new(SweepShape::sphere(0.5), Vec3::ZERO, Vec3::ZERO, 10.0),
            ShapeSweepQuery::new(SweepShape::sphere(-0.5), Vec3::ZERO, Vec3::Z, 10.0),
            ShapeSweepQuery::new(SweepShape::sphere(f32::NAN), Vec3::ZERO, Vec3::Z, 10.0),
            ShapeSweepQuery::new(
                SweepShape::capsule(1.0, 0.5, Vec3::ZERO),
                Vec3::ZERO,
                Vec3::Z,
                10.0,
            ),
            ShapeSweepQuery::new(
                SweepShape::aabb(Vec3::new(-1.0, 1.0, 1.0)),
                Vec3::ZERO,
                Vec3::Z,
                10.0,
            ),
            ShapeSweepQuery::new(SweepShape::sphere(0.5), Vec3::NEG_INFINITY, Vec3::Z, 10.0),
        ];
        for sweep in bad_sweeps {
            assert!(solver.shapecast_all(&sweep, &filter).is_empty());
            assert!(solver.shapecast_first(&sweep, &filter).is_none());
        }
    }

    #[test]
    fn blake3_digest_is_bit_identical_across_runs() {
        let build_report = |order: [u64; 3]| {
            let mut solver = DeterministicQuerySolver::new();
            for id in order {
                let z = match id {
                    1 => 4.0,
                    2 => 4.0,
                    _ => 7.5,
                };
                solver.insert_collider(QueryCollider::new(
                    id,
                    QueryPrimitive::sphere(Vec3::new(0.0, 0.0, z), 0.5),
                    CollisionFilterMask::all(),
                ));
            }
            solver.raycast_report(
                &RayQuery::new(Vec3::ZERO, Vec3::Z, 10.0),
                &SpatialQueryFilter::default(),
            )
        };

        let r1 = build_report([1, 2, 3]);
        let r2 = build_report([3, 2, 1]);
        assert_eq!(r1.hits, r2.hits);
        assert_eq!(r1.digest, r2.digest);
        assert_eq!(r1.digest_hex().len(), 64);
    }
}
