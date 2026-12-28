use crate::spatial_query_solver::{CollisionFilterMask, FilterMatchMode};
use glam::{DVec3, Vec3};
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use unbound_engine_core::{Blake3Hasher, Entity, PieParticipant, hash_to_hex};

pub const TOI_QUANTIZATION_SCALE: f64 = 1_000_000.0;
pub const DEFAULT_MAX_QUERIES_PER_TICK: usize = 256;

const BATCH_RESULTS_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-physics:e1-ccd-batch-query:batch-results:v1";
const PIPELINE_STATE_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-physics:e1-ccd-batch-query:pipeline-state:v1";
const CUMULATIVE_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-physics:e1-ccd-batch-query:cumulative-stream:v1";

const DIR_EPSILON_SQ: f64 = 1.0e-18;
const PARALLEL_EPSILON: f64 = 1.0e-12;
const CA_HIT_TOLERANCE: f64 = 1.0e-6;
const CA_MAX_ITERATIONS: usize = 64;
const SANITIZE_MAX_DISTANCE: f32 = 1.0e6;
const SANITIZE_MIN_POSITIVE: f32 = 1.0e-4;

#[must_use]
fn det_sqrt_f64(value: f64) -> f64 {
    if !value.is_finite() || value <= 0.0 {
        0.0
    } else {
        value.sqrt()
    }
}

#[must_use]
fn canonical_zero_f32(value: f32) -> f32 {
    if value == 0.0 { 0.0 } else { value }
}

#[must_use]
fn canonical_vec3_f32(value: Vec3) -> Vec3 {
    Vec3::new(
        canonical_zero_f32(value.x),
        canonical_zero_f32(value.y),
        canonical_zero_f32(value.z),
    )
}

#[must_use]
fn dvec3_from_vec3(v: Vec3) -> DVec3 {
    DVec3::new(f64::from(v.x), f64::from(v.y), f64::from(v.z))
}

#[must_use]
fn vec3_from_dvec3(v: DVec3) -> Vec3 {
    canonical_vec3_f32(Vec3::new(v.x as f32, v.y as f32, v.z as f32))
}

#[must_use]
fn normalize_dvec3(v: DVec3) -> Option<DVec3> {
    if !v.is_finite() {
        return None;
    }
    let len_sq = v.length_squared();
    if !len_sq.is_finite() || len_sq <= DIR_EPSILON_SQ {
        return None;
    }
    let inv_len = 1.0 / det_sqrt_f64(len_sq);
    let unit = v * inv_len;
    unit.is_finite().then_some(unit)
}

#[must_use]
pub fn quantize_toi(toi: f64) -> u64 {
    if !toi.is_finite() || toi <= 0.0 {
        return 0;
    }
    let scaled = toi * TOI_QUANTIZATION_SCALE;
    if !scaled.is_finite() || scaled >= (u64::MAX as f64) {
        u64::MAX
    } else {
        scaled.round() as u64
    }
}

#[must_use]
fn sanitize_f32_finite(value: f32, fallback: f32) -> f32 {
    if value.is_finite() {
        canonical_zero_f32(value)
    } else {
        fallback
    }
}

#[must_use]
fn sanitize_vec3_finite(value: Vec3, fallback: Vec3) -> Vec3 {
    Vec3::new(
        sanitize_f32_finite(value.x, fallback.x),
        sanitize_f32_finite(value.y, fallback.y),
        sanitize_f32_finite(value.z, fallback.z),
    )
}

#[derive(
    Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub enum NonFiniteInputPolicy {
    #[default]
    RejectWithError,
    Sanitize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum CcdQueryError {
    NonFiniteOrigin,
    NonFiniteDirection,
    ZeroLengthDirection,
    InvalidMaxDistance,
    InvalidShapeParameter,
    InvalidColliderShape,
    InvalidBudget,
}

impl CcdQueryError {
    #[must_use]
    pub const fn discriminant(self) -> u8 {
        match self {
            Self::NonFiniteOrigin => 1,
            Self::NonFiniteDirection => 2,
            Self::ZeroLengthDirection => 3,
            Self::InvalidMaxDistance => 4,
            Self::InvalidShapeParameter => 5,
            Self::InvalidColliderShape => 6,
            Self::InvalidBudget => 7,
        }
    }
}

impl fmt::Display for CcdQueryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NonFiniteOrigin => write!(f, "ccd query origin contains non-finite float"),
            Self::NonFiniteDirection => write!(f, "ccd query direction contains non-finite float"),
            Self::ZeroLengthDirection => write!(f, "ccd query direction length is zero"),
            Self::InvalidMaxDistance => {
                write!(f, "ccd query max_distance must be finite and non-negative")
            }
            Self::InvalidShapeParameter => {
                write!(f, "ccd query shape parameter is non-finite or out of range")
            }
            Self::InvalidColliderShape => {
                write!(
                    f,
                    "ccd collider shape contains non-finite or invalid dimensions"
                )
            }
            Self::InvalidBudget => write!(f, "max_queries_per_tick must be at least 1"),
        }
    }
}

impl std::error::Error for CcdQueryError {}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub enum CcdColliderShape {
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

impl CcdColliderShape {
    #[must_use]
    pub fn aabb(min: Vec3, max: Vec3) -> Self {
        Self::Aabb {
            min: min.min(max),
            max: min.max(max),
        }
    }

    #[must_use]
    pub fn aabb_from_center_half_extents(center: Vec3, half_extents: Vec3) -> Self {
        Self::Aabb {
            min: center - half_extents,
            max: center + half_extents,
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

    pub fn validate(&self) -> Result<(), CcdQueryError> {
        match *self {
            Self::Aabb { min, max } => {
                if !min.is_finite() || !max.is_finite() {
                    return Err(CcdQueryError::InvalidColliderShape);
                }
                if min.x > max.x || min.y > max.y || min.z > max.z {
                    return Err(CcdQueryError::InvalidColliderShape);
                }
                Ok(())
            }
            Self::Sphere { center, radius } => {
                if !center.is_finite() || !radius.is_finite() || radius < 0.0 {
                    return Err(CcdQueryError::InvalidColliderShape);
                }
                Ok(())
            }
            Self::Capsule {
                segment_start,
                segment_end,
                radius,
            } => {
                if !segment_start.is_finite()
                    || !segment_end.is_finite()
                    || !radius.is_finite()
                    || radius < 0.0
                {
                    return Err(CcdQueryError::InvalidColliderShape);
                }
                Ok(())
            }
        }
    }

    #[must_use]
    fn bounding_aabb_f64(&self) -> (DVec3, DVec3) {
        match *self {
            Self::Aabb { min, max } => (dvec3_from_vec3(min), dvec3_from_vec3(max)),
            Self::Sphere { center, radius } => {
                let c = dvec3_from_vec3(center);
                let r = DVec3::splat(f64::from(radius));
                (c - r, c + r)
            }
            Self::Capsule {
                segment_start,
                segment_end,
                radius,
            } => {
                let a = dvec3_from_vec3(segment_start);
                let b = dvec3_from_vec3(segment_end);
                let r = DVec3::splat(f64::from(radius));
                (a.min(b) - r, a.max(b) + r)
            }
        }
    }

    fn write_to_hasher(&self, hasher: &mut Blake3Hasher) {
        match *self {
            Self::Aabb { min, max } => {
                hasher.write_u32(1);
                hasher.write_vec3(min);
                hasher.write_vec3(max);
            }
            Self::Sphere { center, radius } => {
                hasher.write_u32(2);
                hasher.write_vec3(center);
                hasher.write_f32(radius);
            }
            Self::Capsule {
                segment_start,
                segment_end,
                radius,
            } => {
                hasher.write_u32(3);
                hasher.write_vec3(segment_start);
                hasher.write_vec3(segment_end);
                hasher.write_f32(radius);
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CcdColliderRecord {
    pub entity_bits: u64,
    pub shape_index: u32,
    pub shape: CcdColliderShape,
    pub filter_mask: CollisionFilterMask,
    pub is_sensor: bool,
    pub enabled: bool,
}

impl CcdColliderRecord {
    #[must_use]
    pub fn new(entity_bits: u64, shape: CcdColliderShape) -> Self {
        Self {
            entity_bits,
            shape_index: 0,
            shape,
            filter_mask: CollisionFilterMask::all(),
            is_sensor: false,
            enabled: true,
        }
    }

    #[must_use]
    pub fn from_entity(entity: Entity, shape: CcdColliderShape) -> Self {
        Self::new(entity.to_bits().get(), shape)
    }

    #[must_use]
    pub const fn with_shape_index(mut self, shape_index: u32) -> Self {
        self.shape_index = shape_index;
        self
    }

    #[must_use]
    pub const fn with_filter_mask(mut self, filter_mask: CollisionFilterMask) -> Self {
        self.filter_mask = filter_mask;
        self
    }

    #[must_use]
    pub const fn with_sensor(mut self, is_sensor: bool) -> Self {
        self.is_sensor = is_sensor;
        self
    }

    #[must_use]
    pub const fn with_enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CcdQueryFilter {
    pub layer_mask: CollisionFilterMask,
    pub match_mode: FilterMatchMode,
    pub excluded_entities: BTreeSet<u64>,
    pub include_sensors: bool,
}

impl Default for CcdQueryFilter {
    fn default() -> Self {
        Self {
            layer_mask: CollisionFilterMask::all(),
            match_mode: FilterMatchMode::Symmetric,
            excluded_entities: BTreeSet::new(),
            include_sensors: true,
        }
    }
}

impl CcdQueryFilter {
    #[must_use]
    pub fn all() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn new(layer_mask: CollisionFilterMask) -> Self {
        Self {
            layer_mask,
            ..Self::default()
        }
    }

    #[must_use]
    pub const fn with_match_mode(mut self, match_mode: FilterMatchMode) -> Self {
        self.match_mode = match_mode;
        self
    }

    #[must_use]
    pub const fn with_sensors(mut self, include_sensors: bool) -> Self {
        self.include_sensors = include_sensors;
        self
    }

    #[must_use]
    pub const fn exclude_sensors(mut self) -> Self {
        self.include_sensors = false;
        self
    }

    #[must_use]
    pub fn exclude_entity(mut self, entity_bits: u64) -> Self {
        self.excluded_entities.insert(entity_bits);
        self
    }

    #[must_use]
    pub fn exclude_ecs_entity(mut self, entity: Entity) -> Self {
        self.excluded_entities.insert(entity.to_bits().get());
        self
    }

    #[must_use]
    pub fn exclude_entities<I>(mut self, entity_bits_iter: I) -> Self
    where
        I: IntoIterator<Item = u64>,
    {
        self.excluded_entities.extend(entity_bits_iter);
        self
    }

    #[must_use]
    pub fn accepts(&self, collider: &CcdColliderRecord) -> bool {
        if !collider.enabled {
            return false;
        }
        if !self.include_sensors && collider.is_sensor {
            return false;
        }
        if self.excluded_entities.contains(&collider.entity_bits) {
            return false;
        }
        self.layer_mask
            .matches(collider.filter_mask, self.match_mode)
    }

    fn write_to_hasher(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u32(self.layer_mask.membership.bits());
        hasher.write_u32(self.layer_mask.filter.bits());
        hasher.write_u32(match self.match_mode {
            FilterMatchMode::Symmetric => 0,
            FilterMatchMode::OneWay => 1,
        });
        hasher.write_bool(self.include_sensors);
        hasher.write_u64(self.excluded_entities.len() as u64);
        for &entity_bits in &self.excluded_entities {
            hasher.write_u64(entity_bits);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub enum CcdQueryKind {
    Raycast,
    SphereCast {
        radius: f32,
    },
    CapsuleCast {
        half_height: f32,
        radius: f32,
        axis: Vec3,
    },
    BoxCast {
        half_extents: Vec3,
    },
}

impl CcdQueryKind {
    fn write_to_hasher(&self, hasher: &mut Blake3Hasher) {
        match *self {
            Self::Raycast => {
                hasher.write_u32(1);
            }
            Self::SphereCast { radius } => {
                hasher.write_u32(2);
                hasher.write_f32(radius);
            }
            Self::CapsuleCast {
                half_height,
                radius,
                axis,
            } => {
                hasher.write_u32(3);
                hasher.write_f32(half_height);
                hasher.write_f32(radius);
                hasher.write_vec3(axis);
            }
            Self::BoxCast { half_extents } => {
                hasher.write_u32(4);
                hasher.write_vec3(half_extents);
            }
        }
    }
}

#[derive(
    Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub enum CcdHitMode {
    #[default]
    Closest,
    All,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CcdBatchQueryRequest {
    pub query_id: u64,
    pub origin: Vec3,
    pub direction: Vec3,
    pub max_distance: f32,
    pub kind: CcdQueryKind,
    pub filter: CcdQueryFilter,
    pub hit_mode: CcdHitMode,
    pub solid: bool,
}

impl CcdBatchQueryRequest {
    #[must_use]
    pub fn raycast(query_id: u64, origin: Vec3, direction: Vec3, max_distance: f32) -> Self {
        Self {
            query_id,
            origin,
            direction,
            max_distance,
            kind: CcdQueryKind::Raycast,
            filter: CcdQueryFilter::default(),
            hit_mode: CcdHitMode::Closest,
            solid: true,
        }
    }

    #[must_use]
    pub fn sphere_cast(
        query_id: u64,
        origin: Vec3,
        direction: Vec3,
        max_distance: f32,
        radius: f32,
    ) -> Self {
        Self {
            query_id,
            origin,
            direction,
            max_distance,
            kind: CcdQueryKind::SphereCast { radius },
            filter: CcdQueryFilter::default(),
            hit_mode: CcdHitMode::Closest,
            solid: true,
        }
    }

    #[must_use]
    pub fn capsule_cast(
        query_id: u64,
        origin: Vec3,
        direction: Vec3,
        max_distance: f32,
        half_height: f32,
        radius: f32,
        axis: Vec3,
    ) -> Self {
        Self {
            query_id,
            origin,
            direction,
            max_distance,
            kind: CcdQueryKind::CapsuleCast {
                half_height,
                radius,
                axis,
            },
            filter: CcdQueryFilter::default(),
            hit_mode: CcdHitMode::Closest,
            solid: true,
        }
    }

    #[must_use]
    pub fn capsule_cast_y(
        query_id: u64,
        origin: Vec3,
        direction: Vec3,
        max_distance: f32,
        half_height: f32,
        radius: f32,
    ) -> Self {
        Self::capsule_cast(
            query_id,
            origin,
            direction,
            max_distance,
            half_height,
            radius,
            Vec3::Y,
        )
    }

    #[must_use]
    pub fn box_cast(
        query_id: u64,
        origin: Vec3,
        direction: Vec3,
        max_distance: f32,
        half_extents: Vec3,
    ) -> Self {
        Self {
            query_id,
            origin,
            direction,
            max_distance,
            kind: CcdQueryKind::BoxCast { half_extents },
            filter: CcdQueryFilter::default(),
            hit_mode: CcdHitMode::Closest,
            solid: true,
        }
    }

    #[must_use]
    pub fn with_filter(mut self, filter: CcdQueryFilter) -> Self {
        self.filter = filter;
        self
    }

    #[must_use]
    pub const fn with_hit_mode(mut self, hit_mode: CcdHitMode) -> Self {
        self.hit_mode = hit_mode;
        self
    }

    #[must_use]
    pub const fn with_solid(mut self, solid: bool) -> Self {
        self.solid = solid;
        self
    }

    fn write_to_hasher(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.query_id);
        hasher.write_vec3(self.origin);
        hasher.write_vec3(self.direction);
        hasher.write_f32(self.max_distance);
        self.kind.write_to_hasher(hasher);
        self.filter.write_to_hasher(hasher);
        hasher.write_u32(match self.hit_mode {
            CcdHitMode::Closest => 0,
            CcdHitMode::All => 1,
        });
        hasher.write_bool(self.solid);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct CcdSweepHit {
    pub query_id: u64,
    pub entity_bits: u64,
    pub shape_index: u32,
    pub toi: f32,
    pub toi_quantized: u64,
    pub point: Vec3,
    pub normal: Vec3,
    pub started_penetrating: bool,
    pub layer_bits: u32,
}

impl CcdSweepHit {
    #[must_use]
    pub const fn sort_key(&self) -> (u64, u64, u32) {
        (self.toi_quantized, self.entity_bits, self.shape_index)
    }

    #[must_use]
    pub fn cmp_deterministic(&self, other: &Self) -> Ordering {
        self.sort_key()
            .cmp(&other.sort_key())
            .then_with(|| self.query_id.cmp(&other.query_id))
    }

    fn write_to_hasher(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.query_id);
        hasher.write_u64(self.entity_bits);
        hasher.write_u32(self.shape_index);
        hasher.write_u64(self.toi_quantized);
        hasher.write_f32(self.toi);
        hasher.write_vec3(self.point);
        hasher.write_vec3(self.normal);
        hasher.write_bool(self.started_penetrating);
        hasher.write_u32(self.layer_bits);
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum CcdQueryOutcome {
    Hits(Vec<CcdSweepHit>),
    Invalid(CcdQueryError),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CcdQueryResult {
    pub query_id: u64,
    pub enqueued_tick: u64,
    pub executed_tick: u64,
    pub outcome: CcdQueryOutcome,
}

impl CcdQueryResult {
    #[must_use]
    pub fn hits(&self) -> &[CcdSweepHit] {
        match &self.outcome {
            CcdQueryOutcome::Hits(hits) => hits.as_slice(),
            CcdQueryOutcome::Invalid(_) => &[],
        }
    }

    #[must_use]
    pub const fn error(&self) -> Option<CcdQueryError> {
        match &self.outcome {
            CcdQueryOutcome::Hits(_) => None,
            CcdQueryOutcome::Invalid(err) => Some(*err),
        }
    }

    #[must_use]
    pub const fn is_ok(&self) -> bool {
        matches!(self.outcome, CcdQueryOutcome::Hits(_))
    }

    fn write_to_hasher(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.query_id);
        hasher.write_u64(self.enqueued_tick);
        hasher.write_u64(self.executed_tick);
        match &self.outcome {
            CcdQueryOutcome::Hits(hits) => {
                hasher.write_u32(1);
                hasher.write_u64(hits.len() as u64);
                for hit in hits {
                    hit.write_to_hasher(hasher);
                }
            }
            CcdQueryOutcome::Invalid(err) => {
                hasher.write_u32(2);
                hasher.write_u32(u32::from(err.discriminant()));
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CcdBatchTickReport {
    pub tick: u64,
    pub budget_limit: usize,
    pub executed_count: usize,
    pub deferred_count: usize,
    pub invalid_count: usize,
    pub total_hits: usize,
    pub results: Vec<CcdQueryResult>,
    pub batch_digest: [u8; 32],
}

impl CcdBatchTickReport {
    #[must_use]
    pub fn batch_digest_hex(&self) -> String {
        hash_to_hex(&self.batch_digest)
    }
}

#[must_use]
pub fn digest_ccd_batch_results(results: &[CcdQueryResult]) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(BATCH_RESULTS_DIGEST_DOMAIN);
    hasher.write_u64(results.len() as u64);
    for result in results {
        result.write_to_hasher(&mut hasher);
    }
    hasher.finalize()
}

#[must_use]
pub fn digest_ccd_batch_results_hex(results: &[CcdQueryResult]) -> String {
    hash_to_hex(&digest_ccd_batch_results(results))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CcdBatchConfig {
    pub max_queries_per_tick: usize,
    pub non_finite_policy: NonFiniteInputPolicy,
}

impl Default for CcdBatchConfig {
    fn default() -> Self {
        Self {
            max_queries_per_tick: DEFAULT_MAX_QUERIES_PER_TICK,
            non_finite_policy: NonFiniteInputPolicy::RejectWithError,
        }
    }
}

impl CcdBatchConfig {
    pub fn try_new(max_queries_per_tick: usize) -> Result<Self, CcdQueryError> {
        if max_queries_per_tick == 0 {
            return Err(CcdQueryError::InvalidBudget);
        }
        Ok(Self {
            max_queries_per_tick,
            non_finite_policy: NonFiniteInputPolicy::RejectWithError,
        })
    }

    #[must_use]
    pub const fn with_non_finite_policy(mut self, policy: NonFiniteInputPolicy) -> Self {
        self.non_finite_policy = policy;
        self
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct PendingCcdQuery {
    enqueued_tick: u64,
    request: CcdBatchQueryRequest,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct CcdPipelineSnapshot {
    config: CcdBatchConfig,
    colliders: BTreeMap<(u64, u32), CcdColliderRecord>,
    pending_queue: Vec<PendingCcdQuery>,
    current_tick: u64,
    last_batch_digest: [u8; 32],
    cumulative_digest: [u8; 32],
    total_executed_queries: u64,
    total_deferred_events: u64,
}

#[derive(Debug, Clone)]
pub struct CcdBatchQueryPipeline {
    initial_config: CcdBatchConfig,
    config: CcdBatchConfig,
    colliders: BTreeMap<(u64, u32), CcdColliderRecord>,
    pending_queue: Vec<PendingCcdQuery>,
    current_tick: u64,
    last_batch_digest: [u8; 32],
    cumulative_digest: [u8; 32],
    total_executed_queries: u64,
    total_deferred_events: u64,
    pie_snapshot: Option<CcdPipelineSnapshot>,
}

impl Default for CcdBatchQueryPipeline {
    fn default() -> Self {
        Self::new(CcdBatchConfig::default())
    }
}

impl CcdBatchQueryPipeline {
    #[must_use]
    pub fn new(config: CcdBatchConfig) -> Self {
        let safe_config = CcdBatchConfig {
            max_queries_per_tick: config.max_queries_per_tick.max(1),
            non_finite_policy: config.non_finite_policy,
        };
        let empty_digest = digest_ccd_batch_results(&[]);
        Self {
            initial_config: safe_config,
            config: safe_config,
            colliders: BTreeMap::new(),
            pending_queue: Vec::new(),
            current_tick: 0,
            last_batch_digest: empty_digest,
            cumulative_digest: initial_cumulative_digest(),
            total_executed_queries: 0,
            total_deferred_events: 0,
            pie_snapshot: None,
        }
    }

    pub fn try_with_budget(max_queries_per_tick: usize) -> Result<Self, CcdQueryError> {
        Ok(Self::new(CcdBatchConfig::try_new(max_queries_per_tick)?))
    }

    #[must_use]
    pub const fn config(&self) -> CcdBatchConfig {
        self.config
    }

    pub fn set_max_queries_per_tick(
        &mut self,
        max_queries_per_tick: usize,
    ) -> Result<(), CcdQueryError> {
        if max_queries_per_tick == 0 {
            return Err(CcdQueryError::InvalidBudget);
        }
        self.config.max_queries_per_tick = max_queries_per_tick;
        Ok(())
    }

    pub fn set_non_finite_policy(&mut self, policy: NonFiniteInputPolicy) {
        self.config.non_finite_policy = policy;
    }

    pub fn upsert_collider(&mut self, record: CcdColliderRecord) -> Result<(), CcdQueryError> {
        record.shape.validate()?;
        self.colliders
            .insert((record.entity_bits, record.shape_index), record);
        Ok(())
    }

    pub fn remove_collider(&mut self, entity_bits: u64, shape_index: u32) -> bool {
        self.colliders.remove(&(entity_bits, shape_index)).is_some()
    }

    pub fn remove_entity_colliders(&mut self, entity_bits: u64) -> usize {
        let keys: Vec<(u64, u32)> = self
            .colliders
            .keys()
            .copied()
            .filter(|&(eid, _)| eid == entity_bits)
            .collect();
        let count = keys.len();
        for key in keys {
            self.colliders.remove(&key);
        }
        count
    }

    pub fn clear_colliders(&mut self) {
        self.colliders.clear();
    }

    #[must_use]
    pub fn collider_count(&self) -> usize {
        self.colliders.len()
    }

    pub fn enqueue(&mut self, request: CcdBatchQueryRequest) {
        self.pending_queue.push(PendingCcdQuery {
            enqueued_tick: self.current_tick,
            request,
        });
    }

    pub fn enqueue_batch<I>(&mut self, requests: I)
    where
        I: IntoIterator<Item = CcdBatchQueryRequest>,
    {
        for request in requests {
            self.enqueue(request);
        }
    }

    #[must_use]
    pub fn pending_count(&self) -> usize {
        self.pending_queue.len()
    }

    #[must_use]
    pub const fn current_tick(&self) -> u64 {
        self.current_tick
    }

    #[must_use]
    pub const fn last_batch_digest(&self) -> [u8; 32] {
        self.last_batch_digest
    }

    #[must_use]
    pub fn last_batch_digest_hex(&self) -> String {
        hash_to_hex(&self.last_batch_digest)
    }

    #[must_use]
    pub const fn cumulative_digest(&self) -> [u8; 32] {
        self.cumulative_digest
    }

    #[must_use]
    pub fn cumulative_digest_hex(&self) -> String {
        hash_to_hex(&self.cumulative_digest)
    }

    #[must_use]
    pub const fn total_executed_queries(&self) -> u64 {
        self.total_executed_queries
    }

    #[must_use]
    pub const fn total_deferred_events(&self) -> u64 {
        self.total_deferred_events
    }

    pub fn reset(&mut self) {
        self.reset_pie_state();
    }

    pub fn execute_single(
        &self,
        request: &CcdBatchQueryRequest,
    ) -> Result<Vec<CcdSweepHit>, CcdQueryError> {
        let prepared = prepare_query(request, self.config.non_finite_policy)?;
        let Some(prepared) = prepared else {
            return Ok(Vec::new());
        };
        Ok(self.run_prepared_query(&prepared))
    }

    pub fn step_tick(&mut self) -> CcdBatchTickReport {
        self.pending_queue.sort_by(|a, b| {
            a.enqueued_tick
                .cmp(&b.enqueued_tick)
                .then_with(|| a.request.query_id.cmp(&b.request.query_id))
        });

        let budget = self.config.max_queries_per_tick.max(1);
        let take_count = self.pending_queue.len().min(budget);
        let remaining = self.pending_queue.split_off(take_count);
        let batch = std::mem::replace(&mut self.pending_queue, remaining);
        let deferred_count = self.pending_queue.len();

        let executed_tick = self.current_tick;
        let mut results = Vec::with_capacity(batch.len());
        let mut invalid_count = 0usize;
        let mut total_hits = 0usize;

        for item in batch {
            let outcome = match prepare_query(&item.request, self.config.non_finite_policy) {
                Ok(Some(prepared)) => {
                    let hits = self.run_prepared_query(&prepared);
                    total_hits += hits.len();
                    CcdQueryOutcome::Hits(hits)
                }
                Ok(None) => CcdQueryOutcome::Hits(Vec::new()),
                Err(err) => {
                    invalid_count += 1;
                    CcdQueryOutcome::Invalid(err)
                }
            };
            results.push(CcdQueryResult {
                query_id: item.request.query_id,
                enqueued_tick: item.enqueued_tick,
                executed_tick,
                outcome,
            });
        }

        let batch_digest = digest_ccd_batch_results(&results);
        let executed_count = results.len();

        self.last_batch_digest = batch_digest;
        self.total_executed_queries = self
            .total_executed_queries
            .saturating_add(executed_count as u64);
        self.total_deferred_events = self
            .total_deferred_events
            .saturating_add(deferred_count as u64);
        self.cumulative_digest = chain_cumulative_digest(
            &self.cumulative_digest,
            executed_tick,
            &batch_digest,
            deferred_count as u64,
        );
        self.current_tick = self.current_tick.saturating_add(1);

        CcdBatchTickReport {
            tick: executed_tick,
            budget_limit: budget,
            executed_count,
            deferred_count,
            invalid_count,
            total_hits,
            results,
            batch_digest,
        }
    }

    fn run_prepared_query(&self, prepared: &PreparedQuery<'_>) -> Vec<CcdSweepHit> {
        let mut hits = Vec::new();
        let (query_min, query_max) = prepared.swept_aabb();

        for collider in self.colliders.values() {
            if !prepared.filter.accepts(collider) {
                continue;
            }
            let (col_min, col_max) = collider.shape.bounding_aabb_f64();
            if !aabb_overlaps(query_min, query_max, col_min, col_max) {
                continue;
            }
            if let Some(raw_hit) = sweep_query_against_collider(prepared, &collider.shape) {
                let toi_clamped = raw_hit.toi.clamp(0.0, prepared.max_distance);
                let toi_quantized = quantize_toi(toi_clamped);
                let normal_unit = normalize_dvec3(raw_hit.normal).unwrap_or(-prepared.direction);
                hits.push(CcdSweepHit {
                    query_id: prepared.query_id,
                    entity_bits: collider.entity_bits,
                    shape_index: collider.shape_index,
                    toi: canonical_zero_f32(toi_clamped as f32),
                    toi_quantized,
                    point: vec3_from_dvec3(raw_hit.point),
                    normal: vec3_from_dvec3(normal_unit),
                    started_penetrating: raw_hit.started_penetrating,
                    layer_bits: collider.filter_mask.membership.bits(),
                });
            }
        }

        hits.sort_by(CcdSweepHit::cmp_deterministic);
        if prepared.hit_mode == CcdHitMode::Closest && hits.len() > 1 {
            hits.truncate(1);
        }
        hits
    }

    fn compute_state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(PIPELINE_STATE_DIGEST_DOMAIN);
        hasher.write_u64(self.config.max_queries_per_tick as u64);
        hasher.write_u32(match self.config.non_finite_policy {
            NonFiniteInputPolicy::RejectWithError => 0,
            NonFiniteInputPolicy::Sanitize => 1,
        });
        hasher.write_u64(self.current_tick);
        hasher.write_bytes(&self.last_batch_digest);
        hasher.write_bytes(&self.cumulative_digest);
        hasher.write_u64(self.total_executed_queries);
        hasher.write_u64(self.total_deferred_events);

        hasher.write_u64(self.colliders.len() as u64);
        for collider in self.colliders.values() {
            hasher.write_u64(collider.entity_bits);
            hasher.write_u32(collider.shape_index);
            collider.shape.write_to_hasher(&mut hasher);
            hasher.write_u32(collider.filter_mask.membership.bits());
            hasher.write_u32(collider.filter_mask.filter.bits());
            hasher.write_bool(collider.is_sensor);
            hasher.write_bool(collider.enabled);
        }

        let mut sorted_pending: Vec<&PendingCcdQuery> = self.pending_queue.iter().collect();
        sorted_pending.sort_by(|a, b| {
            a.enqueued_tick
                .cmp(&b.enqueued_tick)
                .then_with(|| a.request.query_id.cmp(&b.request.query_id))
        });
        hasher.write_u64(sorted_pending.len() as u64);
        for item in sorted_pending {
            hasher.write_u64(item.enqueued_tick);
            item.request.write_to_hasher(&mut hasher);
        }

        hasher.finalize()
    }
}

impl PieParticipant for CcdBatchQueryPipeline {
    fn participant_name(&self) -> &'static str {
        "physics.ccd_batch_query"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(CcdPipelineSnapshot {
            config: self.config,
            colliders: self.colliders.clone(),
            pending_queue: self.pending_queue.clone(),
            current_tick: self.current_tick,
            last_batch_digest: self.last_batch_digest,
            cumulative_digest: self.cumulative_digest,
            total_executed_queries: self.total_executed_queries,
            total_deferred_events: self.total_deferred_events,
        });
    }

    fn reset_pie_state(&mut self) {
        self.config = self.initial_config;
        self.colliders.clear();
        self.pending_queue.clear();
        self.current_tick = 0;
        self.last_batch_digest = digest_ccd_batch_results(&[]);
        self.cumulative_digest = initial_cumulative_digest();
        self.total_executed_queries = 0;
        self.total_deferred_events = 0;
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.clone() {
            self.config = snapshot.config;
            self.colliders = snapshot.colliders;
            self.pending_queue = snapshot.pending_queue;
            self.current_tick = snapshot.current_tick;
            self.last_batch_digest = snapshot.last_batch_digest;
            self.cumulative_digest = snapshot.cumulative_digest;
            self.total_executed_queries = snapshot.total_executed_queries;
            self.total_deferred_events = snapshot.total_deferred_events;
        } else {
            self.reset_pie_state();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        self.compute_state_hash()
    }
}

#[must_use]
fn initial_cumulative_digest() -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(CUMULATIVE_DIGEST_DOMAIN);
    hasher.finalize()
}

#[must_use]
fn chain_cumulative_digest(
    prev: &[u8; 32],
    tick: u64,
    batch_digest: &[u8; 32],
    deferred_count: u64,
) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(CUMULATIVE_DIGEST_DOMAIN);
    hasher.write_bytes(prev);
    hasher.write_u64(tick);
    hasher.write_bytes(batch_digest);
    hasher.write_u64(deferred_count);
    hasher.finalize()
}

#[derive(Debug, Clone, Copy)]
enum PreparedKind {
    Ray,
    Sphere { radius: f64 },
    Capsule { half_segment: DVec3, radius: f64 },
    Box { half_extents: DVec3 },
}

struct PreparedQuery<'a> {
    query_id: u64,
    origin: DVec3,
    direction: DVec3,
    max_distance: f64,
    kind: PreparedKind,
    filter: &'a CcdQueryFilter,
    hit_mode: CcdHitMode,
    solid: bool,
}

impl PreparedQuery<'_> {
    #[must_use]
    fn swept_aabb(&self) -> (DVec3, DVec3) {
        let end = self.origin + self.direction * self.max_distance;
        let path_min = self.origin.min(end);
        let path_max = self.origin.max(end);
        let pad = match self.kind {
            PreparedKind::Ray => DVec3::ZERO,
            PreparedKind::Sphere { radius } => DVec3::splat(radius),
            PreparedKind::Capsule {
                half_segment,
                radius,
            } => half_segment.abs() + DVec3::splat(radius),
            PreparedKind::Box { half_extents } => half_extents,
        };
        let eps = DVec3::splat(CA_HIT_TOLERANCE * 2.0);
        (path_min - pad - eps, path_max + pad + eps)
    }
}

fn prepare_query<'a>(
    request: &'a CcdBatchQueryRequest,
    policy: NonFiniteInputPolicy,
) -> Result<Option<PreparedQuery<'a>>, CcdQueryError> {
    match policy {
        NonFiniteInputPolicy::RejectWithError => {
            if !request.origin.is_finite() {
                return Err(CcdQueryError::NonFiniteOrigin);
            }
            if !request.direction.is_finite() {
                return Err(CcdQueryError::NonFiniteDirection);
            }
            let direction = normalize_dvec3(dvec3_from_vec3(request.direction))
                .ok_or(CcdQueryError::ZeroLengthDirection)?;
            if !request.max_distance.is_finite() || request.max_distance < 0.0 {
                return Err(CcdQueryError::InvalidMaxDistance);
            }
            let kind = match request.kind {
                CcdQueryKind::Raycast => PreparedKind::Ray,
                CcdQueryKind::SphereCast { radius } => {
                    if !radius.is_finite() || radius <= 0.0 {
                        return Err(CcdQueryError::InvalidShapeParameter);
                    }
                    PreparedKind::Sphere {
                        radius: f64::from(radius),
                    }
                }
                CcdQueryKind::CapsuleCast {
                    half_height,
                    radius,
                    axis,
                } => {
                    if !half_height.is_finite()
                        || half_height < 0.0
                        || !radius.is_finite()
                        || radius <= 0.0
                        || !axis.is_finite()
                    {
                        return Err(CcdQueryError::InvalidShapeParameter);
                    }
                    let unit_axis = normalize_dvec3(dvec3_from_vec3(axis))
                        .ok_or(CcdQueryError::InvalidShapeParameter)?;
                    PreparedKind::Capsule {
                        half_segment: unit_axis * f64::from(half_height),
                        radius: f64::from(radius),
                    }
                }
                CcdQueryKind::BoxCast { half_extents } => {
                    if !half_extents.is_finite()
                        || half_extents.x < 0.0
                        || half_extents.y < 0.0
                        || half_extents.z < 0.0
                    {
                        return Err(CcdQueryError::InvalidShapeParameter);
                    }
                    PreparedKind::Box {
                        half_extents: dvec3_from_vec3(half_extents),
                    }
                }
            };
            Ok(Some(PreparedQuery {
                query_id: request.query_id,
                origin: dvec3_from_vec3(request.origin),
                direction,
                max_distance: f64::from(request.max_distance),
                kind,
                filter: &request.filter,
                hit_mode: request.hit_mode,
                solid: request.solid,
            }))
        }
        NonFiniteInputPolicy::Sanitize => {
            let origin = dvec3_from_vec3(sanitize_vec3_finite(request.origin, Vec3::ZERO));
            let clean_dir = sanitize_vec3_finite(request.direction, Vec3::ZERO);
            let Some(direction) = normalize_dvec3(dvec3_from_vec3(clean_dir)) else {
                return Ok(None);
            };
            let max_distance = f64::from(
                sanitize_f32_finite(request.max_distance, 0.0).clamp(0.0, SANITIZE_MAX_DISTANCE),
            );
            let kind = match request.kind {
                CcdQueryKind::Raycast => PreparedKind::Ray,
                CcdQueryKind::SphereCast { radius } => {
                    let r = sanitize_f32_finite(radius, SANITIZE_MIN_POSITIVE)
                        .clamp(SANITIZE_MIN_POSITIVE, SANITIZE_MAX_DISTANCE);
                    PreparedKind::Sphere {
                        radius: f64::from(r),
                    }
                }
                CcdQueryKind::CapsuleCast {
                    half_height,
                    radius,
                    axis,
                } => {
                    let hh =
                        sanitize_f32_finite(half_height, 0.0).clamp(0.0, SANITIZE_MAX_DISTANCE);
                    let r = sanitize_f32_finite(radius, SANITIZE_MIN_POSITIVE)
                        .clamp(SANITIZE_MIN_POSITIVE, SANITIZE_MAX_DISTANCE);
                    let clean_axis = sanitize_vec3_finite(axis, Vec3::Y);
                    let unit_axis =
                        normalize_dvec3(dvec3_from_vec3(clean_axis)).unwrap_or(DVec3::Y);
                    PreparedKind::Capsule {
                        half_segment: unit_axis * f64::from(hh),
                        radius: f64::from(r),
                    }
                }
                CcdQueryKind::BoxCast { half_extents } => {
                    let clean_he = sanitize_vec3_finite(half_extents, Vec3::ZERO);
                    PreparedKind::Box {
                        half_extents: DVec3::new(
                            f64::from(clean_he.x.clamp(0.0, SANITIZE_MAX_DISTANCE)),
                            f64::from(clean_he.y.clamp(0.0, SANITIZE_MAX_DISTANCE)),
                            f64::from(clean_he.z.clamp(0.0, SANITIZE_MAX_DISTANCE)),
                        ),
                    }
                }
            };
            Ok(Some(PreparedQuery {
                query_id: request.query_id,
                origin,
                direction,
                max_distance,
                kind,
                filter: &request.filter,
                hit_mode: request.hit_mode,
                solid: request.solid,
            }))
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct RawSweepHit {
    toi: f64,
    point: DVec3,
    normal: DVec3,
    started_penetrating: bool,
}

#[must_use]
fn aabb_overlaps(min_a: DVec3, max_a: DVec3, min_b: DVec3, max_b: DVec3) -> bool {
    min_a.x <= max_b.x
        && max_a.x >= min_b.x
        && min_a.y <= max_b.y
        && max_a.y >= min_b.y
        && min_a.z <= max_b.z
        && max_a.z >= min_b.z
}

#[must_use]
fn sweep_query_against_collider(
    query: &PreparedQuery<'_>,
    collider: &CcdColliderShape,
) -> Option<RawSweepHit> {
    match (query.kind, *collider) {
        (PreparedKind::Ray, CcdColliderShape::Aabb { min, max }) => ray_vs_aabb(
            query.origin,
            query.direction,
            query.max_distance,
            dvec3_from_vec3(min),
            dvec3_from_vec3(max),
            query.solid,
        ),
        (PreparedKind::Ray, CcdColliderShape::Sphere { center, radius }) => ray_vs_sphere(
            query.origin,
            query.direction,
            query.max_distance,
            dvec3_from_vec3(center),
            f64::from(radius),
            query.solid,
        ),
        (
            PreparedKind::Ray,
            CcdColliderShape::Capsule {
                segment_start,
                segment_end,
                radius,
            },
        ) => ray_vs_capsule(
            query.origin,
            query.direction,
            query.max_distance,
            dvec3_from_vec3(segment_start),
            dvec3_from_vec3(segment_end),
            f64::from(radius),
            query.solid,
        ),
        (PreparedKind::Sphere { radius: qr }, CcdColliderShape::Sphere { center, radius: tr }) => {
            let c = dvec3_from_vec3(center);
            let mut hit = ray_vs_sphere(
                query.origin,
                query.direction,
                query.max_distance,
                c,
                qr + f64::from(tr),
                query.solid,
            )?;
            hit.point = c + hit.normal * f64::from(tr);
            Some(hit)
        }
        (
            PreparedKind::Sphere { radius: qr },
            CcdColliderShape::Capsule {
                segment_start,
                segment_end,
                radius: tr,
            },
        ) => {
            let a = dvec3_from_vec3(segment_start);
            let b = dvec3_from_vec3(segment_end);
            let mut hit = ray_vs_capsule(
                query.origin,
                query.direction,
                query.max_distance,
                a,
                b,
                qr + f64::from(tr),
                query.solid,
            )?;
            let sphere_center_at_toi = query.origin + query.direction * hit.toi;
            let seg_pt = closest_point_on_segment(sphere_center_at_toi, a, b);
            hit.point = seg_pt + hit.normal * f64::from(tr);
            Some(hit)
        }
        (PreparedKind::Sphere { radius: qr }, CcdColliderShape::Aabb { min, max }) => {
            sphere_cast_vs_aabb(
                query.origin,
                query.direction,
                query.max_distance,
                qr,
                dvec3_from_vec3(min),
                dvec3_from_vec3(max),
                query.solid,
            )
        }
        (PreparedKind::Box { half_extents }, CcdColliderShape::Aabb { min, max }) => {
            let a_min = dvec3_from_vec3(min);
            let a_max = dvec3_from_vec3(max);
            let expanded_min = a_min - half_extents;
            let expanded_max = a_max + half_extents;
            let mut hit = ray_vs_aabb(
                query.origin,
                query.direction,
                query.max_distance,
                expanded_min,
                expanded_max,
                query.solid,
            )?;
            let box_center_at_toi = query.origin + query.direction * hit.toi;
            hit.point = box_center_at_toi.clamp(a_min, a_max);
            Some(hit)
        }
        (PreparedKind::Box { half_extents }, CcdColliderShape::Sphere { center, radius }) => {
            let b_min = query.origin - half_extents;
            let b_max = query.origin + half_extents;
            let s_center = dvec3_from_vec3(center);
            let mut hit = sphere_cast_vs_aabb(
                s_center,
                -query.direction,
                query.max_distance,
                f64::from(radius),
                b_min,
                b_max,
                query.solid,
            )?;
            hit.normal = -hit.normal;
            hit.point = s_center + hit.normal * f64::from(radius);
            Some(hit)
        }
        (
            PreparedKind::Capsule {
                half_segment,
                radius: qr,
            },
            CcdColliderShape::Sphere { center, radius: tr },
        ) => {
            let a = query.origin - half_segment;
            let b = query.origin + half_segment;
            let s_center = dvec3_from_vec3(center);
            let mut hit = ray_vs_capsule(
                s_center,
                -query.direction,
                query.max_distance,
                a,
                b,
                qr + f64::from(tr),
                query.solid,
            )?;
            hit.normal = -hit.normal;
            hit.point = s_center + hit.normal * f64::from(tr);
            Some(hit)
        }
        (
            PreparedKind::Capsule {
                half_segment,
                radius: qr,
            },
            CcdColliderShape::Capsule {
                segment_start,
                segment_end,
                radius: tr,
            },
        ) => {
            let t_a = dvec3_from_vec3(segment_start);
            let t_b = dvec3_from_vec3(segment_end);
            let sum_r = qr + f64::from(tr);
            convex_ca_sweep(query.direction, query.max_distance, query.solid, |t| {
                let center = query.origin + query.direction * t;
                let (p_m, p_s) =
                    closest_points_segments(center - half_segment, center + half_segment, t_a, t_b);
                let diff = p_s - p_m;
                let raw_dist = det_sqrt_f64(diff.length_squared());
                let sep = raw_dist - sum_r;
                let normal_m_to_s = if raw_dist > PARALLEL_EPSILON {
                    diff / raw_dist
                } else {
                    query.direction
                };
                let contact_on_target = p_s - normal_m_to_s * f64::from(tr);
                (sep, normal_m_to_s, contact_on_target)
            })
        }
        (
            PreparedKind::Capsule {
                half_segment,
                radius: qr,
            },
            CcdColliderShape::Aabb { min, max },
        ) => {
            let a_min = dvec3_from_vec3(min);
            let a_max = dvec3_from_vec3(max);
            convex_ca_sweep(query.direction, query.max_distance, query.solid, |t| {
                let center = query.origin + query.direction * t;
                let (p_seg, p_box) = closest_points_segment_aabb(
                    center - half_segment,
                    center + half_segment,
                    a_min,
                    a_max,
                );
                let diff = p_box - p_seg;
                let raw_dist = det_sqrt_f64(diff.length_squared());
                let sep = raw_dist - qr;
                let normal_m_to_s = if raw_dist > PARALLEL_EPSILON {
                    diff / raw_dist
                } else {
                    query.direction
                };
                (sep, normal_m_to_s, p_box)
            })
        }
        (
            PreparedKind::Box { half_extents },
            CcdColliderShape::Capsule {
                segment_start,
                segment_end,
                radius: tr,
            },
        ) => {
            let t_a = dvec3_from_vec3(segment_start);
            let t_b = dvec3_from_vec3(segment_end);
            convex_ca_sweep(query.direction, query.max_distance, query.solid, |t| {
                let center = query.origin + query.direction * t;
                let b_min = center - half_extents;
                let b_max = center + half_extents;
                let (p_seg, p_box) = closest_points_segment_aabb(t_a, t_b, b_min, b_max);
                let diff = p_seg - p_box;
                let raw_dist = det_sqrt_f64(diff.length_squared());
                let sep = raw_dist - f64::from(tr);
                let normal_m_to_s = if raw_dist > PARALLEL_EPSILON {
                    diff / raw_dist
                } else {
                    query.direction
                };
                let contact_on_target = p_seg - normal_m_to_s * f64::from(tr);
                (sep, normal_m_to_s, contact_on_target)
            })
        }
    }
}

#[must_use]
fn convex_ca_sweep<F>(
    direction: DVec3,
    max_distance: f64,
    solid: bool,
    eval: F,
) -> Option<RawSweepHit>
where
    F: Fn(f64) -> (f64, DVec3, DVec3),
{
    let mut t = 0.0_f64;
    let (sep0, normal0, point0) = eval(0.0);
    if sep0 <= CA_HIT_TOLERANCE {
        if solid {
            return Some(RawSweepHit {
                toi: 0.0,
                point: point0,
                normal: -normal0,
                started_penetrating: true,
            });
        }
        return None;
    }

    for _ in 0..CA_MAX_ITERATIONS {
        let (sep, normal_m_to_s, contact_point) = eval(t);
        if sep <= CA_HIT_TOLERANCE {
            return Some(RawSweepHit {
                toi: t,
                point: contact_point,
                normal: -normal_m_to_s,
                started_penetrating: false,
            });
        }
        let proj = direction.dot(normal_m_to_s);
        if proj <= PARALLEL_EPSILON {
            return None;
        }
        let step = sep / proj;
        if !step.is_finite() || step <= 0.0 {
            return None;
        }
        t += step;
        if t > max_distance {
            return None;
        }
    }

    let (sep_end, normal_end, point_end) = eval(t);
    if sep_end <= CA_HIT_TOLERANCE * 10.0 && t <= max_distance {
        Some(RawSweepHit {
            toi: t,
            point: point_end,
            normal: -normal_end,
            started_penetrating: false,
        })
    } else {
        None
    }
}

#[must_use]
fn ray_vs_aabb(
    origin: DVec3,
    direction: DVec3,
    max_distance: f64,
    min: DVec3,
    max: DVec3,
    solid: bool,
) -> Option<RawSweepHit> {
    let mut t_min = 0.0_f64;
    let mut t_max = max_distance;
    let mut enter_normal = -direction;
    let mut inside_all = true;

    let orig = [origin.x, origin.y, origin.z];
    let dir = [direction.x, direction.y, direction.z];
    let bmin = [min.x, min.y, min.z];
    let bmax = [max.x, max.y, max.z];

    for axis in 0..3 {
        if orig[axis] < bmin[axis] || orig[axis] > bmax[axis] {
            inside_all = false;
        }
        if dir[axis].abs() < PARALLEL_EPSILON {
            if orig[axis] < bmin[axis] || orig[axis] > bmax[axis] {
                return None;
            }
        } else {
            let inv_d = 1.0 / dir[axis];
            let mut t1 = (bmin[axis] - orig[axis]) * inv_d;
            let mut t2 = (bmax[axis] - orig[axis]) * inv_d;
            let mut n1 = DVec3::ZERO;
            if t1 <= t2 {
                n1[axis] = -1.0;
            } else {
                std::mem::swap(&mut t1, &mut t2);
                n1[axis] = 1.0;
            }
            if t1 > t_min {
                t_min = t1;
                enter_normal = n1;
            }
            if t2 < t_max {
                t_max = t2;
            }
            if t_min > t_max {
                return None;
            }
        }
    }

    if inside_all {
        if solid {
            return Some(RawSweepHit {
                toi: 0.0,
                point: origin,
                normal: -direction,
                started_penetrating: true,
            });
        }
        return None;
    }

    if t_min < 0.0 || t_min > max_distance {
        return None;
    }

    Some(RawSweepHit {
        toi: t_min,
        point: origin + direction * t_min,
        normal: enter_normal,
        started_penetrating: false,
    })
}

#[must_use]
fn ray_vs_sphere(
    origin: DVec3,
    direction: DVec3,
    max_distance: f64,
    center: DVec3,
    radius: f64,
    solid: bool,
) -> Option<RawSweepHit> {
    let m = origin - center;
    let c = m.dot(m) - radius * radius;
    if c <= 0.0 {
        if solid {
            let normal = normalize_dvec3(m).unwrap_or(-direction);
            return Some(RawSweepHit {
                toi: 0.0,
                point: origin,
                normal,
                started_penetrating: true,
            });
        }
        return None;
    }

    let b = m.dot(direction);
    if b > 0.0 {
        return None;
    }
    let discr = b * b - c;
    if discr < 0.0 {
        return None;
    }
    let t = (-b - det_sqrt_f64(discr)).max(0.0);
    if t > max_distance {
        return None;
    }
    let point = origin + direction * t;
    let normal = normalize_dvec3(point - center).unwrap_or(-direction);
    Some(RawSweepHit {
        toi: t,
        point,
        normal,
        started_penetrating: false,
    })
}

#[must_use]
fn ray_vs_capsule(
    origin: DVec3,
    direction: DVec3,
    max_distance: f64,
    seg_a: DVec3,
    seg_b: DVec3,
    radius: f64,
    solid: bool,
) -> Option<RawSweepHit> {
    let closest_start = closest_point_on_segment(origin, seg_a, seg_b);
    let diff0 = origin - closest_start;
    if diff0.length_squared() <= radius * radius {
        if solid {
            let normal = normalize_dvec3(diff0).unwrap_or(-direction);
            return Some(RawSweepHit {
                toi: 0.0,
                point: origin,
                normal,
                started_penetrating: true,
            });
        }
        return None;
    }

    let ab = seg_b - seg_a;
    let ab_len_sq = ab.length_squared();
    if ab_len_sq <= DIR_EPSILON_SQ {
        return ray_vs_sphere(origin, direction, max_distance, seg_a, radius, solid);
    }

    let mut best: Option<RawSweepHit> = None;

    let oa = origin - seg_a;
    let d_dot_ab = direction.dot(ab);
    let oa_dot_ab = oa.dot(ab);

    let d_perp = direction - ab * (d_dot_ab / ab_len_sq);
    let oa_perp = oa - ab * (oa_dot_ab / ab_len_sq);

    let a_coef = d_perp.length_squared();
    let b_coef = oa_perp.dot(d_perp);
    let c_coef = oa_perp.length_squared() - radius * radius;

    if a_coef > DIR_EPSILON_SQ {
        let discr = b_coef * b_coef - a_coef * c_coef;
        if discr >= 0.0 {
            let t = (-b_coef - det_sqrt_f64(discr)) / a_coef;
            if t >= 0.0 && t <= max_distance {
                let s = (oa_dot_ab + t * d_dot_ab) / ab_len_sq;
                if (0.0..=1.0).contains(&s) {
                    let point = origin + direction * t;
                    let axis_pt = seg_a + ab * s;
                    let normal = normalize_dvec3(point - axis_pt).unwrap_or(-direction);
                    best = Some(RawSweepHit {
                        toi: t,
                        point,
                        normal,
                        started_penetrating: false,
                    });
                }
            }
        }
    }

    for cap_center in [seg_a, seg_b] {
        if let Some(cap_hit) =
            ray_vs_sphere(origin, direction, max_distance, cap_center, radius, solid)
            && best.is_none_or(|prev| cap_hit.toi < prev.toi)
        {
            best = Some(cap_hit);
        }
    }

    best
}

#[must_use]
fn sphere_cast_vs_aabb(
    origin: DVec3,
    direction: DVec3,
    max_distance: f64,
    radius: f64,
    aabb_min: DVec3,
    aabb_max: DVec3,
    solid: bool,
) -> Option<RawSweepHit> {
    let clamped0 = origin.clamp(aabb_min, aabb_max);
    let diff0 = origin - clamped0;
    if diff0.length_squared() <= radius * radius {
        if solid {
            let normal = normalize_dvec3(diff0).unwrap_or(-direction);
            return Some(RawSweepHit {
                toi: 0.0,
                point: clamped0,
                normal,
                started_penetrating: true,
            });
        }
        return None;
    }

    let mut cuts = [0.0_f64; 8];
    let mut cut_count = 2usize;
    cuts[0] = 0.0;
    cuts[1] = max_distance;

    let orig = [origin.x, origin.y, origin.z];
    let dir = [direction.x, direction.y, direction.z];
    let bmin = [aabb_min.x, aabb_min.y, aabb_min.z];
    let bmax = [aabb_max.x, aabb_max.y, aabb_max.z];

    for axis in 0..3 {
        if dir[axis].abs() > PARALLEL_EPSILON {
            for plane in [bmin[axis], bmax[axis]] {
                let t = (plane - orig[axis]) / dir[axis];
                if t > 0.0 && t < max_distance {
                    cuts[cut_count] = t;
                    cut_count += 1;
                }
            }
        }
    }

    let slice = &mut cuts[..cut_count];
    slice.sort_by(f64::total_cmp);

    let r_sq = radius * radius;
    for pair in slice.windows(2) {
        let t0 = pair[0];
        let t1 = pair[1];
        if t1 - t0 <= 1.0e-15 {
            continue;
        }
        let t_mid = 0.5 * (t0 + t1);
        let p_mid = origin + direction * t_mid;

        let mut a_coef = 0.0_f64;
        let mut b_coef = 0.0_f64;
        let mut c_coef = -r_sq;

        for axis in 0..3 {
            let pm = p_mid[axis];
            let bound = if pm < bmin[axis] {
                Some(bmin[axis])
            } else if pm > bmax[axis] {
                Some(bmax[axis])
            } else {
                None
            };
            if let Some(b) = bound {
                let delta = orig[axis] - b;
                let d = dir[axis];
                a_coef += d * d;
                b_coef += 2.0 * delta * d;
                c_coef += delta * delta;
            }
        }

        let eval_q = |t: f64| a_coef * t * t + b_coef * t + c_coef;
        if eval_q(t0) <= 1.0e-12 {
            let p_at = origin + direction * t0;
            let contact = p_at.clamp(aabb_min, aabb_max);
            let normal = normalize_dvec3(p_at - contact).unwrap_or(-direction);
            return Some(RawSweepHit {
                toi: t0,
                point: contact,
                normal,
                started_penetrating: false,
            });
        }

        if a_coef > DIR_EPSILON_SQ {
            let discr = b_coef * b_coef - 4.0 * a_coef * c_coef;
            if discr >= 0.0 {
                let root = (-b_coef - det_sqrt_f64(discr)) / (2.0 * a_coef);
                if root >= t0 - 1.0e-12 && root <= t1 + 1.0e-12 {
                    let toi = root.clamp(t0, t1);
                    let p_at = origin + direction * toi;
                    let contact = p_at.clamp(aabb_min, aabb_max);
                    let normal = normalize_dvec3(p_at - contact).unwrap_or(-direction);
                    return Some(RawSweepHit {
                        toi,
                        point: contact,
                        normal,
                        started_penetrating: false,
                    });
                }
            }
        } else if b_coef.abs() > DIR_EPSILON_SQ {
            let root = -c_coef / b_coef;
            if root >= t0 - 1.0e-12 && root <= t1 + 1.0e-12 {
                let toi = root.clamp(t0, t1);
                let p_at = origin + direction * toi;
                let contact = p_at.clamp(aabb_min, aabb_max);
                let normal = normalize_dvec3(p_at - contact).unwrap_or(-direction);
                return Some(RawSweepHit {
                    toi,
                    point: contact,
                    normal,
                    started_penetrating: false,
                });
            }
        }
    }

    None
}

#[must_use]
fn closest_point_on_segment(point: DVec3, a: DVec3, b: DVec3) -> DVec3 {
    let ab = b - a;
    let denom = ab.length_squared();
    if denom <= DIR_EPSILON_SQ {
        return a;
    }
    let t = ((point - a).dot(ab) / denom).clamp(0.0, 1.0);
    a + ab * t
}

#[must_use]
fn closest_points_segments(p1: DVec3, q1: DVec3, p2: DVec3, q2: DVec3) -> (DVec3, DVec3) {
    let d1 = q1 - p1;
    let d2 = q2 - p2;
    let r = p1 - p2;
    let a = d1.dot(d1);
    let e = d2.dot(d2);
    let f = d2.dot(r);

    let (s, t) = if a <= DIR_EPSILON_SQ && e <= DIR_EPSILON_SQ {
        (0.0, 0.0)
    } else if a <= DIR_EPSILON_SQ {
        (0.0, (f / e).clamp(0.0, 1.0))
    } else {
        let c = d1.dot(r);
        if e <= DIR_EPSILON_SQ {
            ((-c / a).clamp(0.0, 1.0), 0.0)
        } else {
            let b = d1.dot(d2);
            let denom = a * e - b * b;
            let mut s_val = if denom != 0.0 {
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

#[must_use]
fn closest_points_segment_aabb(
    seg_a: DVec3,
    seg_b: DVec3,
    aabb_min: DVec3,
    aabb_max: DVec3,
) -> (DVec3, DVec3) {
    let ab = seg_b - seg_a;
    if ab.length_squared() <= DIR_EPSILON_SQ {
        return (seg_a, seg_a.clamp(aabb_min, aabb_max));
    }

    let mut cuts = [0.0_f64; 8];
    let mut cut_count = 2usize;
    cuts[0] = 0.0;
    cuts[1] = 1.0;

    let a_arr = [seg_a.x, seg_a.y, seg_a.z];
    let d_arr = [ab.x, ab.y, ab.z];
    let bmin = [aabb_min.x, aabb_min.y, aabb_min.z];
    let bmax = [aabb_max.x, aabb_max.y, aabb_max.z];

    for axis in 0..3 {
        if d_arr[axis].abs() > PARALLEL_EPSILON {
            for plane in [bmin[axis], bmax[axis]] {
                let u = (plane - a_arr[axis]) / d_arr[axis];
                if u > 0.0 && u < 1.0 {
                    cuts[cut_count] = u;
                    cut_count += 1;
                }
            }
        }
    }

    let slice = &mut cuts[..cut_count];
    slice.sort_by(f64::total_cmp);

    let mut best_u = 0.0_f64;
    let mut best_dist_sq = f64::INFINITY;

    let mut consider = |u: f64| {
        let p = seg_a + ab * u;
        let q = p.clamp(aabb_min, aabb_max);
        let d2 = (p - q).length_squared();
        if d2 < best_dist_sq {
            best_dist_sq = d2;
            best_u = u;
        }
    };

    for &u in slice.iter() {
        consider(u);
    }

    for pair in slice.windows(2) {
        let u0 = pair[0];
        let u1 = pair[1];
        if u1 - u0 <= 1.0e-15 {
            continue;
        }
        let u_mid = 0.5 * (u0 + u1);
        let p_mid = seg_a + ab * u_mid;

        let mut a_coef = 0.0_f64;
        let mut b_coef = 0.0_f64;
        for axis in 0..3 {
            let pm = p_mid[axis];
            let bound = if pm < bmin[axis] {
                Some(bmin[axis])
            } else if pm > bmax[axis] {
                Some(bmax[axis])
            } else {
                None
            };
            if let Some(b) = bound {
                let d = d_arr[axis];
                a_coef += d * d;
                b_coef += (a_arr[axis] - b) * d;
            }
        }
        if a_coef > DIR_EPSILON_SQ {
            let u_star = (-b_coef / a_coef).clamp(u0, u1);
            consider(u_star);
        }
    }

    let p = seg_a + ab * best_u;
    let q = p.clamp(aabb_min, aabb_max);
    (p, q)
}

#[cfg(test)]
mod tests {
    use super::{
        CcdBatchConfig, CcdBatchQueryPipeline, CcdBatchQueryRequest, CcdColliderRecord,
        CcdColliderShape, CcdHitMode, CcdQueryError, CcdQueryFilter, CcdSweepHit,
        NonFiniteInputPolicy, digest_ccd_batch_results, quantize_toi,
    };
    use crate::spatial_query_solver::{CollisionFilterMask, CollisionMask, FilterMatchMode};
    use glam::Vec3;
    use unbound_engine_core::PieParticipant;

    #[test]
    fn raycast_sphere_capsule_box_casts_hit_exact_toi() {
        let mut pipeline = CcdBatchQueryPipeline::default();
        pipeline
            .upsert_collider(CcdColliderRecord::new(
                10,
                CcdColliderShape::aabb_from_center_half_extents(
                    Vec3::new(0.0, 0.0, -5.0),
                    Vec3::new(1.0, 1.0, 0.5),
                ),
            ))
            .expect("valid wall collider");

        let ray = CcdBatchQueryRequest::raycast(1, Vec3::ZERO, Vec3::NEG_Z, 20.0);
        let ray_hits = pipeline.execute_single(&ray).expect("raycast ok");
        assert_eq!(ray_hits.len(), 1);
        assert_eq!(ray_hits[0].entity_bits, 10);
        assert!((ray_hits[0].toi - 4.5).abs() < 1.0e-4);
        assert!(ray_hits[0].normal.z > 0.99);

        let sphere = CcdBatchQueryRequest::sphere_cast(2, Vec3::ZERO, Vec3::NEG_Z, 20.0, 0.5);
        let sphere_hits = pipeline.execute_single(&sphere).expect("sphere cast ok");
        assert_eq!(sphere_hits.len(), 1);
        assert!((sphere_hits[0].toi - 4.0).abs() < 1.0e-4);

        let capsule =
            CcdBatchQueryRequest::capsule_cast_y(3, Vec3::ZERO, Vec3::NEG_Z, 20.0, 0.5, 0.25);
        let capsule_hits = pipeline.execute_single(&capsule).expect("capsule cast ok");
        assert_eq!(capsule_hits.len(), 1);
        assert!((capsule_hits[0].toi - 4.25).abs() < 1.0e-3);

        let box_q = CcdBatchQueryRequest::box_cast(
            4,
            Vec3::ZERO,
            Vec3::NEG_Z,
            20.0,
            Vec3::new(0.5, 0.5, 0.5),
        );
        let box_hits = pipeline.execute_single(&box_q).expect("box cast ok");
        assert_eq!(box_hits.len(), 1);
        assert!((box_hits[0].toi - 4.0).abs() < 1.0e-4);
    }

    #[test]
    fn layer_mask_and_excluded_entities_filter_correctly() {
        let mut pipeline = CcdBatchQueryPipeline::default();
        pipeline
            .upsert_collider(
                CcdColliderRecord::new(1, CcdColliderShape::sphere(Vec3::new(0.0, 0.0, -3.0), 0.5))
                    .with_filter_mask(CollisionFilterMask::new(
                        CollisionMask::ENEMY,
                        CollisionMask::PROJECTILE,
                    )),
            )
            .expect("enemy collider");
        pipeline
            .upsert_collider(
                CcdColliderRecord::new(2, CcdColliderShape::sphere(Vec3::new(0.0, 0.0, -6.0), 0.5))
                    .with_filter_mask(CollisionFilterMask::new(
                        CollisionMask::ENVIRONMENT,
                        CollisionMask::ALL,
                    )),
            )
            .expect("env collider");
        pipeline
            .upsert_collider(
                CcdColliderRecord::new(3, CcdColliderShape::sphere(Vec3::new(0.0, 0.0, -2.0), 0.5))
                    .with_sensor(true),
            )
            .expect("sensor collider");

        let filter = CcdQueryFilter::new(CollisionFilterMask::new(
            CollisionMask::PROJECTILE,
            CollisionMask::ENEMY | CollisionMask::ENVIRONMENT,
        ))
        .with_match_mode(FilterMatchMode::Symmetric)
        .exclude_sensors()
        .exclude_entity(1);

        let req = CcdBatchQueryRequest::raycast(7, Vec3::ZERO, Vec3::NEG_Z, 20.0)
            .with_filter(filter)
            .with_hit_mode(CcdHitMode::All);
        let hits = pipeline.execute_single(&req).expect("filtered query ok");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].entity_bits, 2);
    }

    #[test]
    fn deterministic_total_order_ties_break_by_entity_then_shape_index() {
        let mut pipeline = CcdBatchQueryPipeline::default();
        let entries = [
            (20_u64, 2_u32),
            (10_u64, 1_u32),
            (10_u64, 0_u32),
            (20_u64, 0_u32),
        ];
        for (entity_bits, shape_index) in entries {
            pipeline
                .upsert_collider(
                    CcdColliderRecord::new(
                        entity_bits,
                        CcdColliderShape::sphere(Vec3::new(0.0, 0.0, -5.0), 0.5),
                    )
                    .with_shape_index(shape_index),
                )
                .expect("collider");
        }

        let req = CcdBatchQueryRequest::raycast(1, Vec3::ZERO, Vec3::NEG_Z, 20.0)
            .with_hit_mode(CcdHitMode::All);
        let hits = pipeline.execute_single(&req).expect("query ok");
        let keys: Vec<(u64, u64, u32)> = hits.iter().map(CcdSweepHit::sort_key).collect();
        let expected_toi = quantize_toi(4.5);
        assert_eq!(
            keys,
            vec![
                (expected_toi, 10, 0),
                (expected_toi, 10, 1),
                (expected_toi, 20, 0),
                (expected_toi, 20, 2),
            ]
        );
    }

    #[test]
    fn non_finite_inputs_never_panic_under_reject_and_sanitize_policies() {
        let mut pipeline = CcdBatchQueryPipeline::default();
        pipeline
            .upsert_collider(CcdColliderRecord::new(
                1,
                CcdColliderShape::sphere(Vec3::new(0.0, 0.0, -4.0), 0.5),
            ))
            .expect("valid collider");

        assert_eq!(
            pipeline.upsert_collider(CcdColliderRecord::new(
                2,
                CcdColliderShape::sphere(Vec3::NAN, 0.5),
            )),
            Err(CcdQueryError::InvalidColliderShape)
        );
        assert_eq!(
            pipeline.execute_single(&CcdBatchQueryRequest::raycast(
                1,
                Vec3::NAN,
                Vec3::NEG_Z,
                10.0
            )),
            Err(CcdQueryError::NonFiniteOrigin)
        );
        assert_eq!(
            pipeline.execute_single(&CcdBatchQueryRequest::raycast(
                2,
                Vec3::ZERO,
                Vec3::new(0.0, f32::INFINITY, 0.0),
                10.0
            )),
            Err(CcdQueryError::NonFiniteDirection)
        );
        assert_eq!(
            pipeline.execute_single(&CcdBatchQueryRequest::raycast(
                3,
                Vec3::ZERO,
                Vec3::ZERO,
                10.0
            )),
            Err(CcdQueryError::ZeroLengthDirection)
        );
        assert_eq!(
            pipeline.execute_single(&CcdBatchQueryRequest::raycast(
                4,
                Vec3::ZERO,
                Vec3::NEG_Z,
                f32::NAN
            )),
            Err(CcdQueryError::InvalidMaxDistance)
        );
        assert_eq!(
            pipeline.execute_single(&CcdBatchQueryRequest::sphere_cast(
                5,
                Vec3::ZERO,
                Vec3::NEG_Z,
                10.0,
                f32::INFINITY
            )),
            Err(CcdQueryError::InvalidShapeParameter)
        );

        pipeline.set_non_finite_policy(NonFiniteInputPolicy::Sanitize);
        let sanitized_hits = pipeline
            .execute_single(&CcdBatchQueryRequest::raycast(
                6,
                Vec3::NAN,
                Vec3::NEG_Z,
                f32::INFINITY,
            ))
            .expect("sanitize policy must not error or panic");
        assert!(sanitized_hits.is_empty());
        let zero_dir = pipeline
            .execute_single(&CcdBatchQueryRequest::sphere_cast(
                7,
                Vec3::ZERO,
                Vec3::NAN,
                10.0,
                f32::NAN,
            ))
            .expect("sanitize policy handles NaN dir and radius");
        assert!(zero_dir.is_empty());
    }

    #[test]
    fn budget_deferral_and_out_of_order_input_produce_identical_digests() {
        let build_pipeline = |order: &[u64]| -> (Vec<[u8; 32]>, [u8; 32]) {
            let config = CcdBatchConfig::try_new(2).expect("valid budget");
            let mut pipe = CcdBatchQueryPipeline::new(config);
            pipe.upsert_collider(CcdColliderRecord::new(
                42,
                CcdColliderShape::sphere(Vec3::new(0.0, 0.0, -5.0), 1.0),
            ))
            .expect("collider");

            for &qid in order {
                pipe.enqueue(CcdBatchQueryRequest::raycast(
                    qid,
                    Vec3::new(0.0, 0.0, 0.0),
                    Vec3::NEG_Z,
                    20.0,
                ));
            }
            let r0 = pipe.step_tick();
            assert_eq!(r0.executed_count, 2);
            assert_eq!(r0.deferred_count, 3);
            assert_eq!(r0.batch_digest, digest_ccd_batch_results(&r0.results));

            let r1 = pipe.step_tick();
            assert_eq!(r1.executed_count, 2);
            assert_eq!(r1.deferred_count, 1);

            let r2 = pipe.step_tick();
            assert_eq!(r2.executed_count, 1);
            assert_eq!(r2.deferred_count, 0);

            (
                vec![r0.batch_digest, r1.batch_digest, r2.batch_digest],
                pipe.cumulative_digest(),
            )
        };

        let (digests_a, cum_a) = build_pipeline(&[1, 2, 3, 4, 5]);
        let (digests_b, cum_b) = build_pipeline(&[5, 3, 1, 4, 2]);
        assert_eq!(digests_a, digests_b);
        assert_eq!(cum_a, cum_b);
    }

    #[test]
    fn pie_participant_capture_reset_restore_is_bit_exact() {
        let mut pipe = CcdBatchQueryPipeline::try_with_budget(2).expect("valid budget");
        pipe.upsert_collider(CcdColliderRecord::new(
            100,
            CcdColliderShape::aabb_from_center_half_extents(
                Vec3::new(0.0, 0.0, -6.0),
                Vec3::new(1.0, 1.0, 1.0),
            ),
        ))
        .expect("collider");
        pipe.enqueue(CcdBatchQueryRequest::raycast(
            1,
            Vec3::ZERO,
            Vec3::NEG_Z,
            15.0,
        ));

        assert_eq!(pipe.participant_name(), "physics.ccd_batch_query");
        let before_hash = pipe.state_hash();
        pipe.capture_pie_snapshot();
        assert_eq!(pipe.state_hash(), before_hash);

        let _ = pipe.step_tick();
        assert_ne!(pipe.state_hash(), before_hash);

        pipe.reset_pie_state();
        assert_eq!(pipe.collider_count(), 0);
        assert_eq!(pipe.pending_count(), 0);
        assert_eq!(pipe.current_tick(), 0);
        assert_ne!(pipe.state_hash(), before_hash);

        pipe.restore_pie_snapshot();
        assert_eq!(pipe.state_hash(), before_hash);
        assert_eq!(pipe.collider_count(), 1);
        assert_eq!(pipe.pending_count(), 1);
        assert_eq!(pipe.current_tick(), 0);
    }
}
