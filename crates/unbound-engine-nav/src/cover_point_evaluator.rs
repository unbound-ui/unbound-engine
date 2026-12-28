use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use unbound_engine_core::math::Vec3;
use unbound_engine_core::{PieParticipant, canonical_f32_bits};

/// Maximum number of cover points allowed in a single [`CoverPointEvaluator`].
pub const MAX_COVER_POINTS: usize = 65_536;

/// Default XZ spatial index cell size in world units.
pub const DEFAULT_COVER_CELL_SIZE: f32 = 8.0;

/// Minimum squared length accepted when normalizing a cover normal or threat direction.
pub const MIN_NORMAL_LEN_SQ: f32 = 1e-8;

const STATE_HASH_DOMAIN: &[u8] = b"unbound_engine_nav::cover_point_evaluator::v1";
const VISIBILITY_CACHE_DOMAIN: &[u8] = b"unbound_engine_nav::cover_point_evaluator::vis_cache::v1";

/// Stable, deterministic identifier for a discrete tactical cover point.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CoverPointId(u32);

impl CoverPointId {
    #[must_use]
    pub const fn new(raw: u32) -> Self {
        Self(raw)
    }

    #[must_use]
    pub const fn raw(self) -> u32 {
        self.0
    }
}

impl fmt::Display for CoverPointId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CoverPointId({})", self.0)
    }
}

/// Stable, deterministic identifier for an agent/entity reserving a cover point.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CoverOccupantId(u64);

impl CoverOccupantId {
    #[must_use]
    pub const fn new(raw: u64) -> Self {
        Self(raw)
    }

    #[must_use]
    pub const fn raw(self) -> u64 {
        self.0
    }
}

impl fmt::Display for CoverOccupantId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CoverOccupantId({})", self.0)
    }
}

/// Stable, deterministic identifier for a tactical threat source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ThreatId(u64);

impl ThreatId {
    #[must_use]
    pub const fn new(raw: u64) -> Self {
        Self(raw)
    }

    #[must_use]
    pub const fn raw(self) -> u64 {
        self.0
    }
}

impl fmt::Display for ThreatId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ThreatId({})", self.0)
    }
}

/// Vertical protection profile of a discrete cover point.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CoverHeight {
    /// Waist-high cover requiring crouch posture to stay occluded.
    Low,
    /// Full-height cover providing standing line-of-sight occlusion.
    High,
}

impl CoverHeight {
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::Low => 1,
            Self::High => 2,
        }
    }

    /// Nominal vertical occlusion height in world meters.
    #[must_use]
    pub const fn occlusion_height_meters(self) -> f32 {
        match self {
            Self::Low => 1.1,
            Self::High => 2.2,
        }
    }
}

/// Explicit error type for cover point registration, configuration, validation, and occupancy operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CoverPointError {
    /// Position contains NaN or infinite components.
    InvalidPosition,
    /// Normal or direction contains NaN/Inf or has zero length.
    InvalidNormal,
    /// Radius or distance is negative, NaN, or infinite.
    InvalidRadius,
    /// Threat weight is NaN, infinite, or negative.
    InvalidWeight,
    /// Evaluation configuration parameter is invalid.
    InvalidConfig(&'static str),
    /// A cover point with this ID is already registered.
    DuplicateCoverPoint(CoverPointId),
    /// Referenced cover point ID does not exist.
    CoverPointNotFound(CoverPointId),
    /// Cover point is already reserved by an occupant.
    AlreadyOccupied {
        cover_id: CoverPointId,
        holder: CoverOccupantId,
    },
    /// No active occupancy exists for this cover point.
    OccupancyNotFound(CoverPointId),
    /// Release requested by an occupant that does not hold the reservation.
    OccupantMismatch {
        cover_id: CoverPointId,
        expected: CoverOccupantId,
        actual: CoverOccupantId,
    },
    /// Evaluator reached [`MAX_COVER_POINTS`].
    CapacityExceeded { max: usize },
}

impl fmt::Display for CoverPointError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPosition => write!(f, "cover point or threat position must be finite"),
            Self::InvalidNormal => {
                write!(f, "cover normal or direction must be finite and non-zero")
            }
            Self::InvalidRadius => write!(f, "cover radius or distance must be finite and >= 0"),
            Self::InvalidWeight => write!(f, "threat weight must be finite and >= 0"),
            Self::InvalidConfig(field) => write!(f, "invalid cover evaluator config: {field}"),
            Self::DuplicateCoverPoint(id) => write!(f, "duplicate cover point {id}"),
            Self::CoverPointNotFound(id) => write!(f, "cover point {id} not found"),
            Self::AlreadyOccupied { cover_id, holder } => {
                write!(f, "cover point {cover_id} is already occupied by {holder}")
            }
            Self::OccupancyNotFound(id) => write!(f, "no active occupancy for cover point {id}"),
            Self::OccupantMismatch {
                cover_id,
                expected,
                actual,
            } => write!(
                f,
                "occupancy mismatch on {cover_id}: held by {expected}, release requested by {actual}"
            ),
            Self::CapacityExceeded { max } => {
                write!(f, "cover point capacity exceeded (max {max})")
            }
        }
    }
}

impl std::error::Error for CoverPointError {}

/// A discrete tactical cover slot with normalized threat-facing barrier normal.
///
/// Convention: `normal` points from the cover slot outward toward the blocking geometry
/// (i.e., toward the threat direction that this cover shields against). When
/// `normal.dot(dir_from_cover_to_threat) >= min_cover_dot`, the cover point is shielded
/// from that threat.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CoverPoint {
    pub id: CoverPointId,
    pub position: Vec3,
    pub normal: Vec3,
    pub height: CoverHeight,
    pub radius: f32,
    pub enabled: bool,
}

impl CoverPoint {
    /// Creates and validates a new enabled [`CoverPoint`], normalizing `normal` to unit length.
    pub fn new(
        id: CoverPointId,
        position: Vec3,
        normal: Vec3,
        height: CoverHeight,
        radius: f32,
    ) -> Result<Self, CoverPointError> {
        if !is_finite_vec3(position) {
            return Err(CoverPointError::InvalidPosition);
        }
        let unit_normal = Self::try_normalize_normal(normal)?;
        if !radius.is_finite() || radius < 0.0 {
            return Err(CoverPointError::InvalidRadius);
        }
        Ok(Self {
            id,
            position,
            normal: unit_normal,
            height,
            radius,
            enabled: true,
        })
    }

    /// Validates and normalizes a cover normal vector without panicking on zero or non-finite inputs.
    pub fn try_normalize_normal(normal: Vec3) -> Result<Vec3, CoverPointError> {
        if !is_finite_vec3(normal) {
            return Err(CoverPointError::InvalidNormal);
        }
        let len_sq = normal.length_squared();
        if !len_sq.is_finite() || len_sq < MIN_NORMAL_LEN_SQ {
            return Err(CoverPointError::InvalidNormal);
        }
        let inv_len = 1.0 / len_sq.sqrt();
        let unit = normal * inv_len;
        if !is_finite_vec3(unit) {
            return Err(CoverPointError::InvalidNormal);
        }
        Ok(unit)
    }

    /// Returns a copy with `enabled` updated.
    #[must_use]
    pub const fn with_enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }

    fn update_hash(&self, hasher: &mut blake3::Hasher) {
        hasher.update(&self.id.raw().to_le_bytes());
        hash_vec3(hasher, self.position);
        hash_vec3(hasher, self.normal);
        hasher.update(&[self.height.tag()]);
        hash_f32(hasher, self.radius);
        hasher.update(&[u8::from(self.enabled)]);
    }
}

/// Tactical threat source used to evaluate cover alignment and sightline occlusion.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ThreatSource {
    pub id: ThreatId,
    pub position: Vec3,
    /// Optional threat facing direction (normalized when evaluated). `None` means omnidirectional 360-degree threat.
    pub direction: Option<Vec3>,
    /// Relative threat importance weight.
    pub weight: f32,
    /// Effective threat range in world units. Values `<= 0.0` mean unlimited range.
    pub range: f32,
    /// Cosine of threat sightline half-angle when `direction` is `Some`. Defaults to `-1.0` (full sphere).
    pub sector_half_angle_cos: f32,
}

impl ThreatSource {
    /// Creates an omnidirectional threat source with unlimited range.
    #[must_use]
    pub const fn new(id: ThreatId, position: Vec3, weight: f32) -> Self {
        Self {
            id,
            position,
            direction: None,
            weight,
            range: 0.0,
            sector_half_angle_cos: -1.0,
        }
    }

    /// Creates a directional threat source with range and sightline sector cosine.
    #[must_use]
    pub const fn with_sector(
        id: ThreatId,
        position: Vec3,
        direction: Vec3,
        weight: f32,
        range: f32,
        sector_half_angle_cos: f32,
    ) -> Self {
        Self {
            id,
            position,
            direction: Some(direction),
            weight,
            range,
            sector_half_angle_cos,
        }
    }

    /// Validates all numeric fields of this threat source strictly.
    pub fn validate(&self) -> Result<(), CoverPointError> {
        if !is_finite_vec3(self.position) {
            return Err(CoverPointError::InvalidPosition);
        }
        if !self.weight.is_finite() || self.weight < 0.0 {
            return Err(CoverPointError::InvalidWeight);
        }
        if !self.range.is_finite() || self.range < 0.0 {
            return Err(CoverPointError::InvalidRadius);
        }
        if !self.sector_half_angle_cos.is_finite() {
            return Err(CoverPointError::InvalidConfig("sector_half_angle_cos"));
        }
        if let Some(dir) = self.direction {
            let _ = CoverPoint::try_normalize_normal(dir)?;
        }
        Ok(())
    }

    fn cache_key(&self, max_radius: f32) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(VISIBILITY_CACHE_DOMAIN);
        hasher.update(&self.id.raw().to_le_bytes());
        hash_vec3(&mut hasher, sanitize_vec3(self.position));
        match self.direction {
            Some(dir) => {
                hasher.update(&[1]);
                hash_vec3(&mut hasher, sanitize_vec3(dir));
            }
            None => {
                hasher.update(&[0]);
            }
        }
        hash_f32(&mut hasher, sanitize_non_negative_f32(self.weight));
        hash_f32(&mut hasher, sanitize_non_negative_f32(self.range));
        hash_f32(
            &mut hasher,
            sanitize_unit_clamped_f32(self.sector_half_angle_cos),
        );
        hash_f32(&mut hasher, sanitize_non_negative_f32(max_radius));
        *hasher.finalize().as_bytes()
    }
}

/// Deterministic scoring and occlusion thresholds for [`CoverPointEvaluator`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CoverEvalConfig {
    /// Weight applied to weighted threat-normal alignment score.
    pub alignment_weight: f32,
    /// Weight applied to seeker proximity score `[0, 1]`.
    pub distance_weight: f32,
    /// Additive bonus for [`CoverHeight::Low`] cover points.
    pub low_cover_bonus: f32,
    /// Additive bonus for [`CoverHeight::High`] cover points.
    pub high_cover_bonus: f32,
    /// Penalty scaled by fraction of exposed (unoccluded) threat weight.
    pub exposed_threat_penalty: f32,
    /// Default maximum distance from seeker to candidate cover point.
    pub max_search_distance: f32,
    /// Minimum `dot(cover.normal, dir_to_threat)` required to count as occluded from that threat.
    pub min_cover_dot: f32,
    /// Minimum alignment dot used by the sightline sector visibility index.
    pub los_sector_min_dot: f32,
    /// XZ spatial bucket cell size in world units.
    pub spatial_cell_size: f32,
}

impl Default for CoverEvalConfig {
    fn default() -> Self {
        Self {
            alignment_weight: 1.0,
            distance_weight: 0.45,
            low_cover_bonus: 0.15,
            high_cover_bonus: 0.35,
            exposed_threat_penalty: 0.5,
            max_search_distance: 50.0,
            min_cover_dot: 0.35,
            los_sector_min_dot: 0.25,
            spatial_cell_size: DEFAULT_COVER_CELL_SIZE,
        }
    }
}

impl CoverEvalConfig {
    /// Validates that all configuration weights and thresholds are finite and in valid ranges.
    pub fn validate(&self) -> Result<(), CoverPointError> {
        if !self.alignment_weight.is_finite() || self.alignment_weight < 0.0 {
            return Err(CoverPointError::InvalidConfig("alignment_weight"));
        }
        if !self.distance_weight.is_finite() || self.distance_weight < 0.0 {
            return Err(CoverPointError::InvalidConfig("distance_weight"));
        }
        if !self.low_cover_bonus.is_finite() || self.low_cover_bonus < 0.0 {
            return Err(CoverPointError::InvalidConfig("low_cover_bonus"));
        }
        if !self.high_cover_bonus.is_finite() || self.high_cover_bonus < 0.0 {
            return Err(CoverPointError::InvalidConfig("high_cover_bonus"));
        }
        if !self.exposed_threat_penalty.is_finite() || self.exposed_threat_penalty < 0.0 {
            return Err(CoverPointError::InvalidConfig("exposed_threat_penalty"));
        }
        if !self.max_search_distance.is_finite() || self.max_search_distance <= 0.0 {
            return Err(CoverPointError::InvalidConfig("max_search_distance"));
        }
        if !self.min_cover_dot.is_finite() || !(-1.0..=1.0).contains(&self.min_cover_dot) {
            return Err(CoverPointError::InvalidConfig("min_cover_dot"));
        }
        if !self.los_sector_min_dot.is_finite() || !(-1.0..=1.0).contains(&self.los_sector_min_dot)
        {
            return Err(CoverPointError::InvalidConfig("los_sector_min_dot"));
        }
        if !self.spatial_cell_size.is_finite() || self.spatial_cell_size <= 0.0 {
            return Err(CoverPointError::InvalidConfig("spatial_cell_size"));
        }
        Ok(())
    }

    fn update_hash(&self, hasher: &mut blake3::Hasher) {
        hash_f32(hasher, self.alignment_weight);
        hash_f32(hasher, self.distance_weight);
        hash_f32(hasher, self.low_cover_bonus);
        hash_f32(hasher, self.high_cover_bonus);
        hash_f32(hasher, self.exposed_threat_penalty);
        hash_f32(hasher, self.max_search_distance);
        hash_f32(hasher, self.min_cover_dot);
        hash_f32(hasher, self.los_sector_min_dot);
        hash_f32(hasher, self.spatial_cell_size);
    }
}

/// Filter options for cover point evaluation queries.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CoverQueryFilter {
    /// Optional requester ID; if `Some`, cover points already reserved by this requester are allowed.
    pub requester: Option<CoverOccupantId>,
    /// Exclude cover points reserved by other occupants.
    pub exclude_occupied: bool,
    /// Only return cover points that occlude every active threat in the query.
    pub require_full_occlusion: bool,
    /// Optional minimum cover height filter.
    pub min_height: Option<CoverHeight>,
    /// Optional override for maximum search distance from seeker.
    pub max_distance: Option<f32>,
    /// Optional minimum total score threshold.
    pub min_total_score: Option<f32>,
    /// Optional cap on the number of returned candidates.
    pub max_results: Option<usize>,
}

impl Default for CoverQueryFilter {
    fn default() -> Self {
        Self {
            requester: None,
            exclude_occupied: true,
            require_full_occlusion: false,
            min_height: None,
            max_distance: None,
            min_total_score: None,
            max_results: None,
        }
    }
}

/// Detailed deterministic scoring breakdown for a single evaluated cover point.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CoverScoreBreakdown {
    pub cover_id: CoverPointId,
    pub total_score: f32,
    pub alignment_score: f32,
    pub distance_score: f32,
    pub height_bonus: f32,
    pub exposed_penalty: f32,
    pub occlusion_ratio: f32,
    pub occluded_threats: u32,
    pub exposed_threats: u32,
    pub distance_to_seeker: f32,
    pub is_occupied: bool,
    pub occupied_by: Option<CoverOccupantId>,
}

/// Active reservation record for an occupied cover point.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CoverOccupancy {
    pub cover_id: CoverPointId,
    pub occupant: CoverOccupantId,
    pub reserved_tick: u64,
    pub expires_at_tick: Option<u64>,
}

impl CoverOccupancy {
    fn update_hash(&self, hasher: &mut blake3::Hasher) {
        hasher.update(&self.cover_id.raw().to_le_bytes());
        hasher.update(&self.occupant.raw().to_le_bytes());
        hasher.update(&self.reserved_tick.to_le_bytes());
        match self.expires_at_tick {
            Some(tick) => {
                hasher.update(&[1]);
                hasher.update(&tick.to_le_bytes());
            }
            None => {
                hasher.update(&[0]);
            }
        }
    }
}

/// Result entry returned by the deterministic sightline occlusion sector index.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CoverVisibilityHit {
    pub cover_id: CoverPointId,
    pub alignment_dot: f32,
    pub distance_to_threat: f32,
    pub occludes_los: bool,
}

#[derive(Debug, Clone)]
struct CoverPointEvaluatorPieSnapshot {
    config: CoverEvalConfig,
    cover_points: BTreeMap<CoverPointId, CoverPoint>,
    occupancies: BTreeMap<CoverPointId, CoverOccupancy>,
    occupant_index: BTreeMap<CoverOccupantId, BTreeSet<CoverPointId>>,
    spatial_index: BTreeMap<(i32, i32), BTreeSet<CoverPointId>>,
}

/// Single source of truth (SSOT) for deterministic tactical cover point evaluation,
/// sightline occlusion sector indexing, and occupancy reservation management.
#[derive(Debug, Clone)]
pub struct CoverPointEvaluator {
    config: CoverEvalConfig,
    cover_points: BTreeMap<CoverPointId, CoverPoint>,
    occupancies: BTreeMap<CoverPointId, CoverOccupancy>,
    occupant_index: BTreeMap<CoverOccupantId, BTreeSet<CoverPointId>>,
    spatial_index: BTreeMap<(i32, i32), BTreeSet<CoverPointId>>,
    visibility_cache: BTreeMap<[u8; 32], Vec<CoverVisibilityHit>>,
    pie_snapshot: Option<CoverPointEvaluatorPieSnapshot>,
}

impl Default for CoverPointEvaluator {
    fn default() -> Self {
        Self::new()
    }
}

impl CoverPointEvaluator {
    /// Creates an empty evaluator with default [`CoverEvalConfig`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            config: CoverEvalConfig::default(),
            cover_points: BTreeMap::new(),
            occupancies: BTreeMap::new(),
            occupant_index: BTreeMap::new(),
            spatial_index: BTreeMap::new(),
            visibility_cache: BTreeMap::new(),
            pie_snapshot: None,
        }
    }

    /// Creates an empty evaluator with a validated [`CoverEvalConfig`].
    pub fn with_config(config: CoverEvalConfig) -> Result<Self, CoverPointError> {
        config.validate()?;
        Ok(Self {
            config,
            cover_points: BTreeMap::new(),
            occupancies: BTreeMap::new(),
            occupant_index: BTreeMap::new(),
            spatial_index: BTreeMap::new(),
            visibility_cache: BTreeMap::new(),
            pie_snapshot: None,
        })
    }

    /// Returns the active evaluation configuration.
    #[must_use]
    pub const fn config(&self) -> &CoverEvalConfig {
        &self.config
    }

    /// Updates the evaluation configuration, rebuilding the spatial index if cell size changed.
    pub fn set_config(&mut self, config: CoverEvalConfig) -> Result<(), CoverPointError> {
        config.validate()?;
        let rebuild_spatial = canonical_f32_bits(self.config.spatial_cell_size)
            != canonical_f32_bits(config.spatial_cell_size);
        self.config = config;
        self.visibility_cache.clear();
        if rebuild_spatial {
            self.rebuild_spatial_index();
        }
        Ok(())
    }

    /// Registers a new cover point, rejecting duplicate IDs or invalid geometry.
    pub fn register_cover_point(&mut self, point: CoverPoint) -> Result<(), CoverPointError> {
        if self.cover_points.contains_key(&point.id) {
            return Err(CoverPointError::DuplicateCoverPoint(point.id));
        }
        if self.cover_points.len() >= MAX_COVER_POINTS {
            return Err(CoverPointError::CapacityExceeded {
                max: MAX_COVER_POINTS,
            });
        }
        let validated = validate_and_normalize_cover_point(point)?;
        self.insert_into_spatial_index(&validated);
        self.cover_points.insert(validated.id, validated);
        self.visibility_cache.clear();
        Ok(())
    }

    /// Inserts or replaces a cover point, returning the previous definition if one existed.
    pub fn upsert_cover_point(
        &mut self,
        point: CoverPoint,
    ) -> Result<Option<CoverPoint>, CoverPointError> {
        let is_new = !self.cover_points.contains_key(&point.id);
        if is_new && self.cover_points.len() >= MAX_COVER_POINTS {
            return Err(CoverPointError::CapacityExceeded {
                max: MAX_COVER_POINTS,
            });
        }
        let validated = validate_and_normalize_cover_point(point)?;
        if let Some(prev) = self.cover_points.get(&validated.id).copied() {
            self.remove_from_spatial_index(&prev);
        }
        self.insert_into_spatial_index(&validated);
        let prev = self.cover_points.insert(validated.id, validated);
        self.visibility_cache.clear();
        Ok(prev)
    }

    /// Removes a cover point and clears any active occupancy bound to it.
    pub fn remove_cover_point(&mut self, id: CoverPointId) -> Result<CoverPoint, CoverPointError> {
        let Some(removed) = self.cover_points.remove(&id) else {
            return Err(CoverPointError::CoverPointNotFound(id));
        };
        self.remove_from_spatial_index(&removed);
        let _ = self.remove_occupancy_internal(id);
        self.visibility_cache.clear();
        Ok(removed)
    }

    /// Enables or disables an existing cover point.
    pub fn set_cover_enabled(
        &mut self,
        id: CoverPointId,
        enabled: bool,
    ) -> Result<(), CoverPointError> {
        let Some(point) = self.cover_points.get_mut(&id) else {
            return Err(CoverPointError::CoverPointNotFound(id));
        };
        point.enabled = enabled;
        self.visibility_cache.clear();
        Ok(())
    }

    /// Looks up a registered cover point by ID.
    #[must_use]
    pub fn get_cover_point(&self, id: CoverPointId) -> Option<&CoverPoint> {
        self.cover_points.get(&id)
    }

    /// Returns the total number of registered cover points.
    #[must_use]
    pub fn cover_point_count(&self) -> usize {
        self.cover_points.len()
    }

    /// Returns all registered cover point IDs in ascending deterministic order.
    #[must_use]
    pub fn cover_point_ids(&self) -> Vec<CoverPointId> {
        self.cover_points.keys().copied().collect()
    }

    /// Reserves a cover point indefinitely for `occupant` at `tick`.
    ///
    /// Returns [`CoverPointError::AlreadyOccupied`] if the cover point is already reserved
    /// (including duplicate reservation attempts by the same occupant).
    pub fn reserve_cover(
        &mut self,
        cover_id: CoverPointId,
        occupant: CoverOccupantId,
        tick: u64,
    ) -> Result<CoverOccupancy, CoverPointError> {
        self.reserve_cover_internal(cover_id, occupant, tick, None)
    }

    /// Reserves a cover point with a tick TTL (`expires_at_tick = tick.saturating_add(ttl_ticks)`).
    pub fn reserve_cover_with_ttl(
        &mut self,
        cover_id: CoverPointId,
        occupant: CoverOccupantId,
        tick: u64,
        ttl_ticks: u64,
    ) -> Result<CoverOccupancy, CoverPointError> {
        let expires = Some(tick.saturating_add(ttl_ticks));
        self.reserve_cover_internal(cover_id, occupant, tick, expires)
    }

    fn reserve_cover_internal(
        &mut self,
        cover_id: CoverPointId,
        occupant: CoverOccupantId,
        tick: u64,
        expires_at_tick: Option<u64>,
    ) -> Result<CoverOccupancy, CoverPointError> {
        if !self.cover_points.contains_key(&cover_id) {
            return Err(CoverPointError::CoverPointNotFound(cover_id));
        }
        if let Some(existing) = self.occupancies.get(&cover_id) {
            return Err(CoverPointError::AlreadyOccupied {
                cover_id,
                holder: existing.occupant,
            });
        }
        let record = CoverOccupancy {
            cover_id,
            occupant,
            reserved_tick: tick,
            expires_at_tick,
        };
        self.occupancies.insert(cover_id, record);
        self.occupant_index
            .entry(occupant)
            .or_default()
            .insert(cover_id);
        Ok(record)
    }

    /// Releases a cover point held by `occupant`.
    pub fn release_cover(
        &mut self,
        cover_id: CoverPointId,
        occupant: CoverOccupantId,
    ) -> Result<CoverOccupancy, CoverPointError> {
        let Some(existing) = self.occupancies.get(&cover_id) else {
            return Err(CoverPointError::OccupancyNotFound(cover_id));
        };
        if existing.occupant != occupant {
            return Err(CoverPointError::OccupantMismatch {
                cover_id,
                expected: existing.occupant,
                actual: occupant,
            });
        }
        self.remove_occupancy_internal(cover_id)
            .ok_or(CoverPointError::OccupancyNotFound(cover_id))
    }

    /// Forcefully releases any active reservation on `cover_id`, regardless of holder.
    pub fn force_release_cover(
        &mut self,
        cover_id: CoverPointId,
    ) -> Result<CoverOccupancy, CoverPointError> {
        self.remove_occupancy_internal(cover_id)
            .ok_or(CoverPointError::OccupancyNotFound(cover_id))
    }

    /// Releases all cover points currently held by `occupant`, returning the count released.
    pub fn release_all_for_occupant(&mut self, occupant: CoverOccupantId) -> usize {
        let Some(ids) = self.occupant_index.remove(&occupant) else {
            return 0;
        };
        let mut released = 0usize;
        for cover_id in ids {
            if self.occupancies.remove(&cover_id).is_some() {
                released += 1;
            }
        }
        released
    }

    /// Expires all TTL reservations whose `expires_at_tick <= current_tick`, returning count expired.
    pub fn expire_occupancies(&mut self, current_tick: u64) -> usize {
        let expired_ids: Vec<CoverPointId> = self
            .occupancies
            .iter()
            .filter_map(|(&id, occ)| match occ.expires_at_tick {
                Some(exp) if exp <= current_tick => Some(id),
                _ => None,
            })
            .collect();
        let mut count = 0usize;
        for id in expired_ids {
            if self.remove_occupancy_internal(id).is_some() {
                count += 1;
            }
        }
        count
    }

    /// Returns the active occupancy record for `cover_id`, if any.
    #[must_use]
    pub fn occupancy(&self, cover_id: CoverPointId) -> Option<&CoverOccupancy> {
        self.occupancies.get(&cover_id)
    }

    /// Returns all cover point IDs currently reserved by `occupant` in ascending order.
    #[must_use]
    pub fn occupancies_for(&self, occupant: CoverOccupantId) -> Vec<CoverPointId> {
        self.occupant_index
            .get(&occupant)
            .map(|set| set.iter().copied().collect())
            .unwrap_or_default()
    }

    /// Returns the total number of active occupancies.
    #[must_use]
    pub fn occupancy_count(&self) -> usize {
        self.occupancies.len()
    }

    /// Clears all active occupancy reservations.
    pub fn clear_occupancies(&mut self) {
        self.occupancies.clear();
        self.occupant_index.clear();
    }

    /// Queries enabled cover points within `radius` (Euclidean 3D distance) of `center`
    /// using the deterministic XZ spatial bucket index. Returns IDs sorted ascending.
    #[must_use]
    pub fn query_spatial_radius(&self, center: Vec3, radius: f32) -> Vec<CoverPointId> {
        if !is_finite_vec3(center) || !radius.is_finite() || radius < 0.0 {
            return Vec::new();
        }
        let cell_size = self.config.spatial_cell_size;
        let min_x = cell_coord(center.x - radius, cell_size);
        let max_x = cell_coord(center.x + radius, cell_size);
        let min_z = cell_coord(center.z - radius, cell_size);
        let max_z = cell_coord(center.z + radius, cell_size);

        let radius_sq = radius * radius;
        let mut hits = BTreeSet::new();
        for cx in min_x..=max_x {
            for cz in min_z..=max_z {
                if let Some(bucket) = self.spatial_index.get(&(cx, cz)) {
                    for &id in bucket {
                        if let Some(point) = self.cover_points.get(&id)
                            && point.enabled
                            && point.position.distance_squared(center) <= radius_sq
                        {
                            hits.insert(id);
                        }
                    }
                }
            }
        }
        hits.into_iter().collect()
    }

    /// Evaluates sightline sector occlusion for all enabled cover points within `max_radius`
    /// of `threat`, using a deterministic memoized cache.
    ///
    /// Results are sorted deterministically by `alignment_dot` descending, then `cover_id` ascending.
    #[must_use]
    pub fn evaluate_visibility_sector(
        &mut self,
        threat: &ThreatSource,
        max_radius: f32,
    ) -> Vec<CoverVisibilityHit> {
        if !is_finite_vec3(threat.position) || !max_radius.is_finite() || max_radius < 0.0 {
            return Vec::new();
        }
        let key = threat.cache_key(max_radius);
        if let Some(cached) = self.visibility_cache.get(&key) {
            return cached.clone();
        }

        let effective_radius = if threat.range.is_finite() && threat.range > 0.0 {
            max_radius.min(threat.range)
        } else {
            max_radius
        };

        let candidates = self.query_spatial_radius(threat.position, effective_radius);
        let threat_dir = threat
            .direction
            .and_then(|d| CoverPoint::try_normalize_normal(d).ok());
        let sector_cos = sanitize_unit_clamped_f32(threat.sector_half_angle_cos);

        let mut hits = Vec::with_capacity(candidates.len());
        for cover_id in candidates {
            let Some(point) = self.cover_points.get(&cover_id) else {
                continue;
            };
            let to_threat = threat.position - point.position;
            let dist_sq = to_threat.length_squared();
            let dist = if dist_sq.is_finite() && dist_sq >= MIN_NORMAL_LEN_SQ {
                dist_sq.sqrt()
            } else {
                0.0
            };

            // If threat has a directional sightline cone, filter cover points outside that cone.
            if let Some(t_dir) = threat_dir
                && dist > 0.0
            {
                let from_threat_to_cover = -to_threat / dist;
                if t_dir.dot(from_threat_to_cover) < sector_cos {
                    continue;
                }
            }

            let alignment_dot = if dist > 0.0 {
                let dir_to_threat = to_threat / dist;
                point.normal.dot(dir_to_threat).clamp(-1.0, 1.0)
            } else {
                0.0
            };

            let occludes_los = alignment_dot >= self.config.los_sector_min_dot && dist > 0.0;
            hits.push(CoverVisibilityHit {
                cover_id,
                alignment_dot,
                distance_to_threat: dist,
                occludes_los,
            });
        }

        hits.sort_by(|a, b| {
            cmp_f32_desc(a.alignment_dot, b.alignment_dot).then_with(|| a.cover_id.cmp(&b.cover_id))
        });
        self.visibility_cache.insert(key, hits.clone());
        hits
    }

    /// Checks whether a specific cover point provides line-of-sight occlusion against `threat`.
    ///
    /// Returns `None` if `cover_id` is unknown or disabled, or if `threat.position` is non-finite.
    #[must_use]
    pub fn is_cover_occluded_from_threat(
        &self,
        cover_id: CoverPointId,
        threat: &ThreatSource,
    ) -> Option<bool> {
        if !is_finite_vec3(threat.position) {
            return None;
        }
        let point = self.cover_points.get(&cover_id)?;
        if !point.enabled {
            return None;
        }
        let (active, occluded, _) =
            evaluate_single_threat(point, threat, self.config.min_cover_dot);
        if !active {
            return Some(true);
        }
        Some(occluded)
    }

    /// Strict variant of [`Self::evaluate_cover_points`] that returns an explicit error on
    /// non-finite seeker position or invalid threat inputs.
    pub fn try_evaluate_cover_points(
        &self,
        seeker_pos: Vec3,
        threats: &[ThreatSource],
        filter: &CoverQueryFilter,
    ) -> Result<Vec<CoverScoreBreakdown>, CoverPointError> {
        if !is_finite_vec3(seeker_pos) {
            return Err(CoverPointError::InvalidPosition);
        }
        if let Some(max_dist) = filter.max_distance
            && (!max_dist.is_finite() || max_dist <= 0.0)
        {
            return Err(CoverPointError::InvalidRadius);
        }
        if let Some(min_score) = filter.min_total_score
            && !min_score.is_finite()
        {
            return Err(CoverPointError::InvalidConfig("min_total_score"));
        }
        for threat in threats {
            threat.validate()?;
        }
        Ok(self.evaluate_cover_points(seeker_pos, threats, filter))
    }

    /// Evaluates all eligible cover points against `threats` from `seeker_pos`.
    ///
    /// Zero-panic tolerant contract:
    /// - Non-finite `seeker_pos` returns an empty result.
    /// - Empty cover set or empty threat set is handled safely without division by zero.
    /// - Threats with non-finite positions or non-finite/non-positive weights are safely skipped.
    /// - Results are sorted deterministically by `total_score` descending, with exact ties
    ///   broken by `CoverPointId` ascending.
    #[must_use]
    pub fn evaluate_cover_points(
        &self,
        seeker_pos: Vec3,
        threats: &[ThreatSource],
        filter: &CoverQueryFilter,
    ) -> Vec<CoverScoreBreakdown> {
        if !is_finite_vec3(seeker_pos) || self.cover_points.is_empty() {
            return Vec::new();
        }
        if filter.max_results == Some(0) {
            return Vec::new();
        }

        let max_dist = match filter.max_distance {
            Some(d) if d.is_finite() && d > 0.0 => d,
            _ => self.config.max_search_distance,
        };
        let min_score = filter.min_total_score.filter(|v| v.is_finite());

        let valid_threats: Vec<&ThreatSource> = threats
            .iter()
            .filter(|t| is_finite_vec3(t.position) && t.weight.is_finite() && t.weight > 0.0)
            .collect();

        let candidate_ids = self.query_spatial_radius(seeker_pos, max_dist);
        let mut results = Vec::with_capacity(candidate_ids.len());

        for cover_id in candidate_ids {
            let Some(point) = self.cover_points.get(&cover_id) else {
                continue;
            };
            if !point.enabled {
                continue;
            }
            if let Some(min_h) = filter.min_height
                && point.height < min_h
            {
                continue;
            }

            let occupied_by = self.occupancies.get(&cover_id).map(|occ| occ.occupant);
            let is_occupied = occupied_by.is_some();
            if filter.exclude_occupied
                && let Some(holder) = occupied_by
                && filter.requester != Some(holder)
            {
                continue;
            }

            let dist_to_seeker = point.position.distance(seeker_pos);
            if !dist_to_seeker.is_finite() || dist_to_seeker > max_dist {
                continue;
            }

            let breakdown = self.score_single_cover(
                point,
                dist_to_seeker,
                max_dist,
                &valid_threats,
                is_occupied,
                occupied_by,
            );

            if filter.require_full_occlusion && breakdown.exposed_threats > 0 {
                continue;
            }
            if let Some(threshold) = min_score
                && breakdown.total_score < threshold
            {
                continue;
            }
            results.push(breakdown);
        }

        results.sort_by(|a, b| {
            cmp_f32_desc(a.total_score, b.total_score).then_with(|| a.cover_id.cmp(&b.cover_id))
        });

        if let Some(limit) = filter.max_results
            && results.len() > limit
        {
            results.truncate(limit);
        }

        results
    }

    /// Convenience helper returning the highest-scoring eligible cover point, if any.
    #[must_use]
    pub fn best_cover_point(
        &self,
        seeker_pos: Vec3,
        threats: &[ThreatSource],
        filter: &CoverQueryFilter,
    ) -> Option<CoverScoreBreakdown> {
        let mut bounded = *filter;
        bounded.max_results = Some(1);
        self.evaluate_cover_points(seeker_pos, threats, &bounded)
            .into_iter()
            .next()
    }

    /// Clears the transient sightline visibility cache without altering cover points or occupancies.
    pub fn clear_visibility_cache(&mut self) {
        self.visibility_cache.clear();
    }

    /// Returns the number of cached visibility sector queries.
    #[must_use]
    pub fn visibility_cache_len(&self) -> usize {
        self.visibility_cache.len()
    }

    /// Computes a domain-separated BLAKE3 hash over configuration, all cover points, and all occupancies.
    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(STATE_HASH_DOMAIN);
        self.config.update_hash(&mut hasher);

        hasher.update(&(self.cover_points.len() as u64).to_le_bytes());
        for point in self.cover_points.values() {
            point.update_hash(&mut hasher);
        }

        hasher.update(&(self.occupancies.len() as u64).to_le_bytes());
        for occ in self.occupancies.values() {
            occ.update_hash(&mut hasher);
        }

        *hasher.finalize().as_bytes()
    }

    fn score_single_cover(
        &self,
        point: &CoverPoint,
        dist_to_seeker: f32,
        max_dist: f32,
        threats: &[&ThreatSource],
        is_occupied: bool,
        occupied_by: Option<CoverOccupantId>,
    ) -> CoverScoreBreakdown {
        let distance_factor = if max_dist > 0.0 {
            (1.0 - (dist_to_seeker / max_dist)).clamp(0.0, 1.0)
        } else {
            0.0
        };
        let distance_score = distance_factor * self.config.distance_weight;
        let height_bonus = match point.height {
            CoverHeight::Low => self.config.low_cover_bonus,
            CoverHeight::High => self.config.high_cover_bonus,
        };

        let mut total_weight = 0.0_f32;
        let mut weighted_alignment = 0.0_f32;
        let mut exposed_weight = 0.0_f32;
        let mut occluded_threats = 0_u32;
        let mut exposed_threats = 0_u32;

        for threat in threats {
            let (active, occluded, dot) =
                evaluate_single_threat(point, threat, self.config.min_cover_dot);
            if !active {
                continue;
            }
            let w = threat.weight;
            total_weight += w;
            // Map dot [-1, 1] into [0, 1] positive alignment contribution, clamped safely.
            let norm_align = ((dot + 1.0) * 0.5).clamp(0.0, 1.0);
            weighted_alignment += norm_align * w;
            if occluded {
                occluded_threats = occluded_threats.saturating_add(1);
            } else {
                exposed_threats = exposed_threats.saturating_add(1);
                exposed_weight += w;
            }
        }

        let (alignment_score, exposed_penalty, occlusion_ratio) = if total_weight > 0.0 {
            let avg_align = (weighted_alignment / total_weight).clamp(0.0, 1.0);
            let exposed_frac = (exposed_weight / total_weight).clamp(0.0, 1.0);
            let occ_ratio = (1.0 - exposed_frac).clamp(0.0, 1.0);
            (
                avg_align * self.config.alignment_weight,
                exposed_frac * self.config.exposed_threat_penalty,
                occ_ratio,
            )
        } else {
            (0.0, 0.0, 1.0)
        };

        let raw_total = alignment_score + distance_score + height_bonus - exposed_penalty;
        let total_score = if raw_total.is_finite() {
            raw_total
        } else {
            0.0
        };

        CoverScoreBreakdown {
            cover_id: point.id,
            total_score,
            alignment_score,
            distance_score,
            height_bonus,
            exposed_penalty,
            occlusion_ratio,
            occluded_threats,
            exposed_threats,
            distance_to_seeker: dist_to_seeker,
            is_occupied,
            occupied_by,
        }
    }

    fn remove_occupancy_internal(&mut self, cover_id: CoverPointId) -> Option<CoverOccupancy> {
        let removed = self.occupancies.remove(&cover_id)?;
        if let Some(set) = self.occupant_index.get_mut(&removed.occupant) {
            set.remove(&cover_id);
            if set.is_empty() {
                self.occupant_index.remove(&removed.occupant);
            }
        }
        Some(removed)
    }

    fn insert_into_spatial_index(&mut self, point: &CoverPoint) {
        let key = spatial_key(point.position, self.config.spatial_cell_size);
        self.spatial_index.entry(key).or_default().insert(point.id);
    }

    fn remove_from_spatial_index(&mut self, point: &CoverPoint) {
        let key = spatial_key(point.position, self.config.spatial_cell_size);
        if let Some(bucket) = self.spatial_index.get_mut(&key) {
            bucket.remove(&point.id);
            if bucket.is_empty() {
                self.spatial_index.remove(&key);
            }
        }
    }

    fn rebuild_spatial_index(&mut self) {
        self.spatial_index.clear();
        let cell_size = self.config.spatial_cell_size;
        for (&id, point) in &self.cover_points {
            let key = spatial_key(point.position, cell_size);
            self.spatial_index.entry(key).or_default().insert(id);
        }
    }
}

impl PieParticipant for CoverPointEvaluator {
    fn participant_name(&self) -> &'static str {
        "unbound_engine_nav::cover_point_evaluator"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(CoverPointEvaluatorPieSnapshot {
            config: self.config,
            cover_points: self.cover_points.clone(),
            occupancies: self.occupancies.clone(),
            occupant_index: self.occupant_index.clone(),
            spatial_index: self.spatial_index.clone(),
        });
    }

    fn reset_pie_state(&mut self) {
        self.occupancies.clear();
        self.occupant_index.clear();
        self.visibility_cache.clear();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(saved) = self.pie_snapshot.take() {
            self.config = saved.config;
            self.cover_points = saved.cover_points;
            self.occupancies = saved.occupancies;
            self.occupant_index = saved.occupant_index;
            self.spatial_index = saved.spatial_index;
            self.visibility_cache.clear();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

fn validate_and_normalize_cover_point(point: CoverPoint) -> Result<CoverPoint, CoverPointError> {
    let mut validated = CoverPoint::new(
        point.id,
        point.position,
        point.normal,
        point.height,
        point.radius,
    )?;
    validated.enabled = point.enabled;
    Ok(validated)
}

/// Evaluates whether `threat` is active against `point` and whether `point` occludes it.
///
/// Returns `(is_active, is_occluded, alignment_dot)`.
fn evaluate_single_threat(
    point: &CoverPoint,
    threat: &ThreatSource,
    min_cover_dot: f32,
) -> (bool, bool, f32) {
    let to_threat = threat.position - point.position;
    let dist_sq = to_threat.length_squared();
    if !dist_sq.is_finite() {
        return (false, false, 0.0);
    }

    if threat.range.is_finite() && threat.range > 0.0 {
        let range_sq = threat.range * threat.range;
        if dist_sq > range_sq {
            return (false, true, 1.0);
        }
    }

    if dist_sq < MIN_NORMAL_LEN_SQ {
        // Threat is co-located with cover point: zero-length vector, safely treated as exposed.
        return (true, false, 0.0);
    }

    let dist = dist_sq.sqrt();
    let dir_to_threat = to_threat / dist;

    if let Some(t_dir) = threat.direction
        && let Ok(unit_t_dir) = CoverPoint::try_normalize_normal(t_dir)
    {
        let sector_cos = sanitize_unit_clamped_f32(threat.sector_half_angle_cos);
        let from_threat_to_cover = -dir_to_threat;
        if unit_t_dir.dot(from_threat_to_cover) < sector_cos {
            return (false, true, 1.0);
        }
    }

    let dot = point.normal.dot(dir_to_threat).clamp(-1.0, 1.0);
    // Cover radius provides a small angular tolerance at close range when cover has physical width.
    let angular_margin = if point.radius > 0.0 && dist > point.radius {
        (point.radius / dist).min(0.25) * 0.25
    } else {
        0.0
    };
    let effective_threshold = (min_cover_dot - angular_margin).clamp(-1.0, 1.0);
    let occluded = dot >= effective_threshold;
    (true, occluded, dot)
}

#[inline]
fn is_finite_vec3(v: Vec3) -> bool {
    v.x.is_finite() && v.y.is_finite() && v.z.is_finite()
}

#[inline]
fn sanitize_vec3(v: Vec3) -> Vec3 {
    Vec3::new(
        if v.x.is_finite() { v.x } else { 0.0 },
        if v.y.is_finite() { v.y } else { 0.0 },
        if v.z.is_finite() { v.z } else { 0.0 },
    )
}

#[inline]
fn sanitize_non_negative_f32(v: f32) -> f32 {
    if v.is_finite() && v > 0.0 { v } else { 0.0 }
}

#[inline]
fn sanitize_unit_clamped_f32(v: f32) -> f32 {
    if v.is_finite() {
        v.clamp(-1.0, 1.0)
    } else {
        -1.0
    }
}

#[inline]
fn cell_coord(value: f32, cell_size: f32) -> i32 {
    let scaled = (value / cell_size).floor();
    if !scaled.is_finite() {
        return 0;
    }
    scaled.clamp(i32::MIN as f32, i32::MAX as f32) as i32
}

#[inline]
fn spatial_key(position: Vec3, cell_size: f32) -> (i32, i32) {
    (
        cell_coord(position.x, cell_size),
        cell_coord(position.z, cell_size),
    )
}

#[inline]
fn cmp_f32_desc(a: f32, b: f32) -> Ordering {
    let na = if a.is_finite() { a } else { f32::NEG_INFINITY };
    let nb = if b.is_finite() { b } else { f32::NEG_INFINITY };
    nb.total_cmp(&na)
}

#[inline]
fn hash_f32(hasher: &mut blake3::Hasher, value: f32) {
    hasher.update(&canonical_f32_bits(value).to_le_bytes());
}

#[inline]
fn hash_vec3(hasher: &mut blake3::Hasher, v: Vec3) {
    hash_f32(hasher, v.x);
    hash_f32(hasher, v.y);
    hash_f32(hasher, v.z);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cover_point_normalizes_and_rejects_zero_or_nan_normal() {
        let p = CoverPoint::new(
            CoverPointId::new(1),
            Vec3::new(1.0, 0.0, 2.0),
            Vec3::new(0.0, 0.0, 5.0),
            CoverHeight::High,
            0.5,
        )
        .expect("valid cover point");
        assert!((p.normal.z - 1.0).abs() < 1e-6);

        assert_eq!(
            CoverPoint::new(
                CoverPointId::new(2),
                Vec3::ZERO,
                Vec3::ZERO,
                CoverHeight::Low,
                0.5
            ),
            Err(CoverPointError::InvalidNormal)
        );
        assert_eq!(
            CoverPoint::new(
                CoverPointId::new(3),
                Vec3::new(f32::NAN, 0.0, 0.0),
                Vec3::Z,
                CoverHeight::Low,
                0.5
            ),
            Err(CoverPointError::InvalidPosition)
        );
        assert_eq!(
            CoverPoint::new(
                CoverPointId::new(4),
                Vec3::ZERO,
                Vec3::Z,
                CoverHeight::Low,
                -0.1
            ),
            Err(CoverPointError::InvalidRadius)
        );
    }

    #[test]
    fn tie_break_orders_by_cover_point_id_ascending() {
        let mut eval = CoverPointEvaluator::new();
        for id in [9_u32, 2, 5] {
            eval.register_cover_point(
                CoverPoint::new(
                    CoverPointId::new(id),
                    Vec3::new(0.0, 0.0, 5.0),
                    Vec3::Z,
                    CoverHeight::High,
                    0.5,
                )
                .expect("valid"),
            )
            .expect("register");
        }
        let threats = [ThreatSource::new(
            ThreatId::new(1),
            Vec3::new(0.0, 0.0, 20.0),
            1.0,
        )];
        let ranked = eval.evaluate_cover_points(Vec3::ZERO, &threats, &CoverQueryFilter::default());
        let ids: Vec<u32> = ranked.iter().map(|r| r.cover_id.raw()).collect();
        assert_eq!(ids, vec![2, 5, 9]);
    }

    #[test]
    fn state_hash_is_order_independent_and_pie_roundtrip_restores_exact_hash() {
        let mut eval_a = CoverPointEvaluator::new();
        let mut eval_b = CoverPointEvaluator::new();
        let p1 = CoverPoint::new(
            CoverPointId::new(10),
            Vec3::new(2.0, 0.0, 4.0),
            Vec3::Z,
            CoverHeight::Low,
            0.4,
        )
        .expect("p1");
        let p2 = CoverPoint::new(
            CoverPointId::new(20),
            Vec3::new(-3.0, 0.0, 6.0),
            Vec3::X,
            CoverHeight::High,
            0.8,
        )
        .expect("p2");

        eval_a.register_cover_point(p1).expect("a1");
        eval_a.register_cover_point(p2).expect("a2");
        eval_b.register_cover_point(p2).expect("b2");
        eval_b.register_cover_point(p1).expect("b1");
        assert_eq!(eval_a.state_hash(), eval_b.state_hash());

        let before = eval_a.state_hash();
        eval_a.capture_pie_snapshot();
        eval_a
            .reserve_cover(CoverPointId::new(10), CoverOccupantId::new(7), 12)
            .expect("reserve");
        let _ = eval_a.evaluate_visibility_sector(
            &ThreatSource::new(ThreatId::new(1), Vec3::new(0.0, 0.0, 20.0), 1.0),
            30.0,
        );
        assert_ne!(eval_a.state_hash(), before);
        assert!(eval_a.visibility_cache_len() > 0);

        eval_a.reset_pie_state();
        assert_eq!(eval_a.occupancy_count(), 0);
        assert_eq!(eval_a.visibility_cache_len(), 0);
        eval_a.restore_pie_snapshot();
        assert_eq!(eval_a.state_hash(), before);
    }
}
