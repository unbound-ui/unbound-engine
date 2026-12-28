use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use unbound_engine_core::{Blake3Hasher, PieParticipant};

/// Domain separator for deterministic BLAKE3 hashing of motion matching state.
pub const MOTION_MATCHING_HASH_DOMAIN: &[u8] = b"unbound.animation.motion_matching.v1";

/// Fixed dimensionality of [`MotionFeatureVector`]:
/// 3 trajectory positions (6) + 3 trajectory directions (6)
/// + left/right foot positions (6) + left/right foot velocities (6) = 24 scalars.
pub const MOTION_FEATURE_DIM: usize = 24;

/// Standard trajectory sample horizons in seconds (`+0.2s`, `+0.4s`, `+0.6s`).
pub const MOTION_TRAJECTORY_HORIZONS_SEC: [f32; 3] = [0.2, 0.4, 0.6];

/// Minimum standard deviation threshold below which Z-score normalization safely falls back to `1.0`.
pub const MIN_FEATURE_STD_DEV: f32 = 1e-4;

#[inline]
fn canonical_f32(value: f32) -> f32 {
    if value == 0.0 { 0.0 } else { value }
}

/// Stable identifier of a sampled frame inside a [`MotionMatchingDatabase`].
///
/// Ordering is strictly `(clip_id ASC, frame_index ASC)` for deterministic scanning and tie-breaking.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MotionFrameKey {
    pub clip_id: u32,
    pub frame_index: u32,
}

impl MotionFrameKey {
    #[must_use]
    pub const fn new(clip_id: u32, frame_index: u32) -> Self {
        Self {
            clip_id,
            frame_index,
        }
    }
}

/// Fixed-dimension trajectory and foot pose/velocity feature vector for Motion Matching.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct MotionFeatureVector {
    /// Future root planar displacements `[x, z]` at `+0.2s`, `+0.4s`, `+0.6s`.
    pub trajectory_positions: [[f32; 2]; 3],
    /// Future root planar facing directions `[dx, dz]` at `+0.2s`, `+0.4s`, `+0.6s`.
    pub trajectory_directions: [[f32; 2]; 3],
    /// Left foot position in character root space `[x, y, z]`.
    pub left_foot_pos: [f32; 3],
    /// Right foot position in character root space `[x, y, z]`.
    pub right_foot_pos: [f32; 3],
    /// Left foot velocity in character root space `[vx, vy, vz]`.
    pub left_foot_vel: [f32; 3],
    /// Right foot velocity in character root space `[vx, vy, vz]`.
    pub right_foot_vel: [f32; 3],
}

impl Default for MotionFeatureVector {
    fn default() -> Self {
        Self::ZERO
    }
}

impl MotionFeatureVector {
    /// All-zero feature vector.
    pub const ZERO: Self = Self {
        trajectory_positions: [[0.0; 2]; 3],
        trajectory_directions: [[0.0; 2]; 3],
        left_foot_pos: [0.0; 3],
        right_foot_pos: [0.0; 3],
        left_foot_vel: [0.0; 3],
        right_foot_vel: [0.0; 3],
    };

    #[must_use]
    pub const fn new(
        trajectory_positions: [[f32; 2]; 3],
        trajectory_directions: [[f32; 2]; 3],
        left_foot_pos: [f32; 3],
        right_foot_pos: [f32; 3],
        left_foot_vel: [f32; 3],
        right_foot_vel: [f32; 3],
    ) -> Self {
        Self {
            trajectory_positions,
            trajectory_directions,
            left_foot_pos,
            right_foot_pos,
            left_foot_vel,
            right_foot_vel,
        }
    }

    #[must_use]
    pub const fn from_array(values: [f32; MOTION_FEATURE_DIM]) -> Self {
        Self {
            trajectory_positions: [
                [values[0], values[1]],
                [values[2], values[3]],
                [values[4], values[5]],
            ],
            trajectory_directions: [
                [values[6], values[7]],
                [values[8], values[9]],
                [values[10], values[11]],
            ],
            left_foot_pos: [values[12], values[13], values[14]],
            right_foot_pos: [values[15], values[16], values[17]],
            left_foot_vel: [values[18], values[19], values[20]],
            right_foot_vel: [values[21], values[22], values[23]],
        }
    }

    #[must_use]
    pub const fn to_array(&self) -> [f32; MOTION_FEATURE_DIM] {
        [
            self.trajectory_positions[0][0],
            self.trajectory_positions[0][1],
            self.trajectory_positions[1][0],
            self.trajectory_positions[1][1],
            self.trajectory_positions[2][0],
            self.trajectory_positions[2][1],
            self.trajectory_directions[0][0],
            self.trajectory_directions[0][1],
            self.trajectory_directions[1][0],
            self.trajectory_directions[1][1],
            self.trajectory_directions[2][0],
            self.trajectory_directions[2][1],
            self.left_foot_pos[0],
            self.left_foot_pos[1],
            self.left_foot_pos[2],
            self.right_foot_pos[0],
            self.right_foot_pos[1],
            self.right_foot_pos[2],
            self.left_foot_vel[0],
            self.left_foot_vel[1],
            self.left_foot_vel[2],
            self.right_foot_vel[0],
            self.right_foot_vel[1],
            self.right_foot_vel[2],
        ]
    }

    /// Returns `Ok(())` if every scalar component is finite, otherwise returns the first offending dimension.
    pub fn validate(&self) -> Result<(), MotionMatchError> {
        let arr = self.to_array();
        for (dim, &v) in arr.iter().enumerate() {
            if !v.is_finite() {
                return Err(MotionMatchError::NonFiniteFeature { dim });
            }
        }
        Ok(())
    }

    /// Returns `true` if every scalar component is finite.
    #[must_use]
    pub fn is_finite(&self) -> bool {
        self.validate().is_ok()
    }

    /// Replaces any non-finite scalar with `0.0` and canonicalizes `-0.0` to `0.0`.
    #[must_use]
    pub fn sanitized(&self) -> Self {
        let mut arr = self.to_array();
        for v in &mut arr {
            *v = if v.is_finite() {
                canonical_f32(*v)
            } else {
                0.0
            };
        }
        Self::from_array(arr)
    }
}

/// Per-feature weights and clip continuity bias used when evaluating match cost.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FeatureWeights {
    pub trajectory_position: f32,
    pub trajectory_direction: f32,
    pub foot_position: f32,
    pub foot_velocity: f32,
    /// Non-negative cost penalty applied when switching away from the currently playing clip.
    pub responsiveness_bias: f32,
}

impl Default for FeatureWeights {
    fn default() -> Self {
        Self {
            trajectory_position: 1.0,
            trajectory_direction: 1.0,
            foot_position: 1.0,
            foot_velocity: 1.0,
            responsiveness_bias: 0.15,
        }
    }
}

impl FeatureWeights {
    #[must_use]
    pub const fn new(
        trajectory_position: f32,
        trajectory_direction: f32,
        foot_position: f32,
        foot_velocity: f32,
        responsiveness_bias: f32,
    ) -> Self {
        Self {
            trajectory_position,
            trajectory_direction,
            foot_position,
            foot_velocity,
            responsiveness_bias,
        }
    }

    /// Validates that all weights are finite and non-negative.
    pub fn validate(&self) -> Result<(), MotionMatchError> {
        let fields = [
            ("trajectory_position", self.trajectory_position),
            ("trajectory_direction", self.trajectory_direction),
            ("foot_position", self.foot_position),
            ("foot_velocity", self.foot_velocity),
            ("responsiveness_bias", self.responsiveness_bias),
        ];
        for (field, value) in fields {
            if !value.is_finite() {
                return Err(MotionMatchError::NonFiniteWeight { field });
            }
            if value < 0.0 {
                return Err(MotionMatchError::NegativeWeight { field });
            }
        }
        Ok(())
    }

    /// Returns a sanitized copy where non-finite or negative weights are clamped to `0.0`.
    #[must_use]
    pub fn sanitized(&self) -> Self {
        let clamp = |v: f32| {
            if v.is_finite() && v > 0.0 {
                canonical_f32(v)
            } else {
                0.0
            }
        };
        Self {
            trajectory_position: clamp(self.trajectory_position),
            trajectory_direction: clamp(self.trajectory_direction),
            foot_position: clamp(self.foot_position),
            foot_velocity: clamp(self.foot_velocity),
            responsiveness_bias: clamp(self.responsiveness_bias),
        }
    }

    #[inline]
    fn dimension_weight(&self, dim: usize) -> f64 {
        let w = match dim {
            0..=5 => self.trajectory_position,
            6..=11 => self.trajectory_direction,
            12..=17 => self.foot_position,
            _ => self.foot_velocity,
        };
        f64::from(w)
    }
}

/// Configuration for building and querying a [`MotionMatchingDatabase`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MotionDatabaseConfig {
    /// Minimum number of ticks between two clip/frame switches.
    pub min_switch_interval_ticks: u32,
    /// Number of frames around the current frame in the same clip skipped during search to prevent jitter.
    pub same_clip_skip_window_frames: u32,
    /// Maximum number of distinct clips allowed in the database.
    pub max_clips: usize,
}

impl Default for MotionDatabaseConfig {
    fn default() -> Self {
        Self {
            min_switch_interval_ticks: 10,
            same_clip_skip_window_frames: 4,
            max_clips: 256,
        }
    }
}

impl MotionDatabaseConfig {
    #[must_use]
    pub const fn new(
        min_switch_interval_ticks: u32,
        same_clip_skip_window_frames: u32,
        max_clips: usize,
    ) -> Self {
        Self {
            min_switch_interval_ticks,
            same_clip_skip_window_frames,
            max_clips,
        }
    }
}

/// Single frame sample used when building a [`MotionMatchingDatabase`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct MotionFrameSample {
    pub key: MotionFrameKey,
    pub feature: MotionFeatureVector,
    /// Bitmask of semantic tags associated with this frame (`0` for untagged).
    pub tags: u64,
}

impl MotionFrameSample {
    #[must_use]
    pub const fn new(key: MotionFrameKey, feature: MotionFeatureVector, tags: u64) -> Self {
        Self { key, feature, tags }
    }
}

/// Query input for a single Motion Matching search tick.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct MotionQuery {
    /// Current character pose/foot feature vector.
    pub current_feature: MotionFeatureVector,
    /// Desired future planar trajectory displacements at `+0.2s`, `+0.4s`, `+0.6s`.
    pub desired_trajectory_positions: [[f32; 2]; 3],
    /// Desired future planar trajectory directions at `+0.2s`, `+0.4s`, `+0.6s`.
    pub desired_trajectory_directions: [[f32; 2]; 3],
    /// Optional allowed tag bitmask. `0` matches all frames; non-zero requires `(frame.tags & tag_mask) != 0`.
    pub tag_mask: u64,
}

impl MotionQuery {
    #[must_use]
    pub const fn new(
        current_feature: MotionFeatureVector,
        desired_trajectory_positions: [[f32; 2]; 3],
        desired_trajectory_directions: [[f32; 2]; 3],
        tag_mask: u64,
    ) -> Self {
        Self {
            current_feature,
            desired_trajectory_positions,
            desired_trajectory_directions,
            tag_mask,
        }
    }

    /// Constructs a query using `feature`'s own trajectory fields as the desired trajectory.
    #[must_use]
    pub const fn from_feature(feature: MotionFeatureVector, tag_mask: u64) -> Self {
        Self {
            current_feature: feature,
            desired_trajectory_positions: feature.trajectory_positions,
            desired_trajectory_directions: feature.trajectory_directions,
            tag_mask,
        }
    }

    /// Combines the desired trajectory with the current foot pose/velocity into a 24-D query vector.
    #[must_use]
    pub const fn effective_feature(&self) -> MotionFeatureVector {
        MotionFeatureVector {
            trajectory_positions: self.desired_trajectory_positions,
            trajectory_directions: self.desired_trajectory_directions,
            left_foot_pos: self.current_feature.left_foot_pos,
            right_foot_pos: self.current_feature.right_foot_pos,
            left_foot_vel: self.current_feature.left_foot_vel,
            right_foot_vel: self.current_feature.right_foot_vel,
        }
    }
}

/// Output of a deterministic Motion Matching query.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct MotionMatchResult {
    pub selected: MotionFrameKey,
    pub total_cost: f32,
    pub switched: bool,
    pub trigger_inertialize: bool,
}

/// Explicit error variants for Motion Matching database construction and queries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MotionMatchError {
    EmptyDatabase,
    MaxClipsExceeded { clip_count: usize, max_clips: usize },
    DuplicateFrameKey(MotionFrameKey),
    NonFiniteFeature { dim: usize },
    NonFiniteWeight { field: &'static str },
    NegativeWeight { field: &'static str },
    NoMatchingFrames { tag_mask: u64 },
}

impl fmt::Display for MotionMatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyDatabase => write!(f, "motion matching database is empty"),
            Self::MaxClipsExceeded {
                clip_count,
                max_clips,
            } => write!(
                f,
                "motion matching clip count {clip_count} exceeds max_clips limit {max_clips}"
            ),
            Self::DuplicateFrameKey(key) => write!(
                f,
                "duplicate motion matching frame key (clip_id={}, frame_index={})",
                key.clip_id, key.frame_index
            ),
            Self::NonFiniteFeature { dim } => {
                write!(f, "non-finite feature value at dimension {dim}")
            }
            Self::NonFiniteWeight { field } => {
                write!(f, "non-finite feature weight in field `{field}`")
            }
            Self::NegativeWeight { field } => {
                write!(f, "negative feature weight in field `{field}`")
            }
            Self::NoMatchingFrames { tag_mask } => {
                write!(f, "no motion frames match tag_mask 0x{tag_mask:016x}")
            }
        }
    }
}

impl std::error::Error for MotionMatchError {}

#[derive(Debug, Clone, Copy, PartialEq)]
struct FrozenFrameEntry {
    key: MotionFrameKey,
    tags: u64,
    normalized: [f32; MOTION_FEATURE_DIM],
}

/// Frozen, Z-score normalized Motion Matching feature database.
///
/// Entries are stored in strict `(clip_id ASC, frame_index ASC)` order.
#[derive(Debug, Clone, PartialEq)]
pub struct MotionMatchingDatabase {
    config: MotionDatabaseConfig,
    entries: Vec<FrozenFrameEntry>,
    index_by_key: BTreeMap<MotionFrameKey, usize>,
    clip_count: usize,
    mean: [f32; MOTION_FEATURE_DIM],
    std_dev: [f32; MOTION_FEATURE_DIM],
    database_hash: [u8; 32],
}

impl MotionMatchingDatabase {
    /// Builds and freezes a normalized database from an arbitrary slice of frame samples.
    pub fn build(
        config: MotionDatabaseConfig,
        samples: &[MotionFrameSample],
    ) -> Result<Self, MotionMatchError> {
        if samples.is_empty() {
            return Err(MotionMatchError::EmptyDatabase);
        }

        let mut ordered: BTreeMap<MotionFrameKey, MotionFrameSample> = BTreeMap::new();
        let mut clip_ids: BTreeSet<u32> = BTreeSet::new();

        for &sample in samples {
            sample.feature.validate()?;
            if ordered.contains_key(&sample.key) {
                return Err(MotionMatchError::DuplicateFrameKey(sample.key));
            }
            clip_ids.insert(sample.key.clip_id);
            if clip_ids.len() > config.max_clips {
                return Err(MotionMatchError::MaxClipsExceeded {
                    clip_count: clip_ids.len(),
                    max_clips: config.max_clips,
                });
            }
            ordered.insert(sample.key, sample);
        }

        let count_f64 = ordered.len() as f64;
        let mut sum = [0.0_f64; MOTION_FEATURE_DIM];
        for sample in ordered.values() {
            let arr = sample.feature.to_array();
            for (d, &v) in arr.iter().enumerate() {
                sum[d] += f64::from(v);
            }
        }

        let mut mean_f64 = [0.0_f64; MOTION_FEATURE_DIM];
        let mut mean = [0.0_f32; MOTION_FEATURE_DIM];
        for d in 0..MOTION_FEATURE_DIM {
            mean_f64[d] = sum[d] / count_f64;
            mean[d] = canonical_f32(mean_f64[d] as f32);
        }

        let mut sq_diff_sum = [0.0_f64; MOTION_FEATURE_DIM];
        for sample in ordered.values() {
            let arr = sample.feature.to_array();
            for (d, &v) in arr.iter().enumerate() {
                let diff = f64::from(v) - mean_f64[d];
                sq_diff_sum[d] += diff * diff;
            }
        }

        let floor_f64 = f64::from(MIN_FEATURE_STD_DEV);
        let mut std_dev_f64 = [1.0_f64; MOTION_FEATURE_DIM];
        let mut std_dev = [1.0_f32; MOTION_FEATURE_DIM];
        for d in 0..MOTION_FEATURE_DIM {
            let variance = sq_diff_sum[d] / count_f64;
            let sd = variance.sqrt();
            if sd.is_finite() && sd >= floor_f64 {
                std_dev_f64[d] = sd;
                std_dev[d] = canonical_f32(sd as f32);
            } else {
                std_dev_f64[d] = 1.0;
                std_dev[d] = 1.0;
            }
        }

        let mut entries = Vec::with_capacity(ordered.len());
        let mut index_by_key = BTreeMap::new();
        for (idx, (key, sample)) in ordered.into_iter().enumerate() {
            let raw = sample.feature.to_array();
            let mut normalized = [0.0_f32; MOTION_FEATURE_DIM];
            for d in 0..MOTION_FEATURE_DIM {
                let z = (f64::from(raw[d]) - mean_f64[d]) / std_dev_f64[d];
                normalized[d] = if z.is_finite() {
                    canonical_f32(z as f32)
                } else {
                    0.0
                };
            }
            entries.push(FrozenFrameEntry {
                key,
                tags: sample.tags,
                normalized,
            });
            index_by_key.insert(key, idx);
        }

        let database_hash = compute_database_hash(&config, &mean, &std_dev, &entries);

        Ok(Self {
            config,
            entries,
            index_by_key,
            clip_count: clip_ids.len(),
            mean,
            std_dev,
            database_hash,
        })
    }

    /// Creates an empty database handle for defensive boundary testing.
    #[must_use]
    pub fn empty(config: MotionDatabaseConfig) -> Self {
        let mean = [0.0_f32; MOTION_FEATURE_DIM];
        let std_dev = [1.0_f32; MOTION_FEATURE_DIM];
        let entries = Vec::new();
        let database_hash = compute_database_hash(&config, &mean, &std_dev, &entries);
        Self {
            config,
            entries,
            index_by_key: BTreeMap::new(),
            clip_count: 0,
            mean,
            std_dev,
            database_hash,
        }
    }

    #[must_use]
    pub const fn config(&self) -> MotionDatabaseConfig {
        self.config
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    #[must_use]
    pub const fn clip_count(&self) -> usize {
        self.clip_count
    }

    #[must_use]
    pub const fn mean(&self) -> &[f32; MOTION_FEATURE_DIM] {
        &self.mean
    }

    #[must_use]
    pub const fn std_dev(&self) -> &[f32; MOTION_FEATURE_DIM] {
        &self.std_dev
    }

    #[must_use]
    pub const fn database_hash(&self) -> [u8; 32] {
        self.database_hash
    }

    /// Returns the Z-score normalized feature array for `key` if present.
    #[must_use]
    pub fn normalized_feature(&self, key: MotionFrameKey) -> Option<[f32; MOTION_FEATURE_DIM]> {
        let &idx = self.index_by_key.get(&key)?;
        self.entries.get(idx).map(|entry| entry.normalized)
    }

    /// Normalizes a raw feature vector using this database's frozen mean and standard deviation.
    pub fn normalize_feature(
        &self,
        feature: &MotionFeatureVector,
    ) -> Result<[f32; MOTION_FEATURE_DIM], MotionMatchError> {
        feature.validate()?;
        let raw = feature.to_array();
        let mut out = [0.0_f32; MOTION_FEATURE_DIM];
        for d in 0..MOTION_FEATURE_DIM {
            let sd = f64::from(self.std_dev[d]);
            let denom = if sd.is_finite() && sd >= f64::from(MIN_FEATURE_STD_DEV) {
                sd
            } else {
                1.0
            };
            let z = (f64::from(raw[d]) - f64::from(self.mean[d])) / denom;
            out[d] = if z.is_finite() {
                canonical_f32(z as f32)
            } else {
                0.0
            };
        }
        Ok(out)
    }

    #[inline]
    fn matches_tag(frame_tags: u64, tag_mask: u64) -> bool {
        tag_mask == 0 || (frame_tags & tag_mask) != 0
    }

    fn get_entry(&self, key: MotionFrameKey) -> Option<&FrozenFrameEntry> {
        let &idx = self.index_by_key.get(&key)?;
        self.entries.get(idx)
    }
}

fn compute_database_hash(
    config: &MotionDatabaseConfig,
    mean: &[f32; MOTION_FEATURE_DIM],
    std_dev: &[f32; MOTION_FEATURE_DIM],
    entries: &[FrozenFrameEntry],
) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(MOTION_MATCHING_HASH_DOMAIN);
    hasher.write_bytes(b"::database");
    hasher.write_u32(config.min_switch_interval_ticks);
    hasher.write_u32(config.same_clip_skip_window_frames);
    hasher.write_u64(config.max_clips as u64);
    for &m in mean {
        hasher.write_f32(m);
    }
    for &sd in std_dev {
        hasher.write_f32(sd);
    }
    hasher.write_u64(entries.len() as u64);
    for entry in entries {
        hasher.write_u32(entry.key.clip_id);
        hasher.write_u32(entry.key.frame_index);
        hasher.write_u64(entry.tags);
        for &v in &entry.normalized {
            hasher.write_f32(v);
        }
    }
    hasher.finalize()
}

#[derive(Debug, Default, Clone, Copy, PartialEq)]
struct MotionMatcherRuntimeState {
    current_frame: Option<MotionFrameKey>,
    cooldown_remaining_ticks: u32,
    total_switches: u64,
    tick_count: u64,
    last_result: Option<MotionMatchResult>,
}

#[derive(Debug, Clone, Copy, PartialEq)]
struct MotionMatcherPieSnapshot {
    weights: FeatureWeights,
    runtime: MotionMatcherRuntimeState,
}

/// Deterministic Motion Matching retriever with cooldown, same-clip jitter suppression,
/// inertialization trigger signaling, BLAKE3 state hashing, and PIE zero-residue reset.
#[derive(Debug, Clone, PartialEq)]
pub struct MotionMatcher {
    database: MotionMatchingDatabase,
    weights: FeatureWeights,
    runtime: MotionMatcherRuntimeState,
    pie_snapshot: Option<MotionMatcherPieSnapshot>,
}

impl MotionMatcher {
    /// Creates a new matcher bound to a frozen database and validated feature weights.
    pub fn new(
        database: MotionMatchingDatabase,
        weights: FeatureWeights,
    ) -> Result<Self, MotionMatchError> {
        weights.validate()?;
        Ok(Self {
            database,
            weights,
            runtime: MotionMatcherRuntimeState::default(),
            pie_snapshot: None,
        })
    }

    #[must_use]
    pub const fn database(&self) -> &MotionMatchingDatabase {
        &self.database
    }

    #[must_use]
    pub const fn weights(&self) -> FeatureWeights {
        self.weights
    }

    /// Updates feature weights after validating finiteness and non-negativity.
    pub fn set_weights(&mut self, weights: FeatureWeights) -> Result<(), MotionMatchError> {
        weights.validate()?;
        self.weights = weights;
        Ok(())
    }

    #[must_use]
    pub const fn current_frame(&self) -> Option<MotionFrameKey> {
        self.runtime.current_frame
    }

    #[must_use]
    pub const fn cooldown_remaining_ticks(&self) -> u32 {
        self.runtime.cooldown_remaining_ticks
    }

    #[must_use]
    pub const fn total_switches(&self) -> u64 {
        self.runtime.total_switches
    }

    #[must_use]
    pub const fn tick_count(&self) -> u64 {
        self.runtime.tick_count
    }

    #[must_use]
    pub const fn last_result(&self) -> Option<MotionMatchResult> {
        self.runtime.last_result
    }

    /// Resets runtime cursor, cooldown, switch counter, and last match result while preserving the database.
    pub fn reset_runtime_state(&mut self) {
        self.runtime = MotionMatcherRuntimeState::default();
    }

    /// Performs a read-only deterministic match preview without mutating runtime state.
    pub fn preview_query(
        &self,
        query: &MotionQuery,
    ) -> Result<MotionMatchResult, MotionMatchError> {
        let mut scratch = Self {
            database: self.database.clone(),
            weights: self.weights,
            runtime: self.runtime,
            pie_snapshot: None,
        };
        scratch.query(query)
    }

    /// Executes one deterministic Motion Matching search step, updating cursor, cooldown, and switch counters.
    pub fn query(&mut self, query: &MotionQuery) -> Result<MotionMatchResult, MotionMatchError> {
        if self.database.is_empty() {
            return Err(MotionMatchError::EmptyDatabase);
        }
        self.weights.validate()?;

        let effective_feature = query.effective_feature();
        let query_norm = self.database.normalize_feature(&effective_feature)?;

        let current = self.runtime.current_frame;
        let skip_window = self.database.config.same_clip_skip_window_frames;

        let natural_continuation = current.and_then(|curr| {
            let next_key = MotionFrameKey::new(curr.clip_id, curr.frame_index.saturating_add(1));
            if let Some(entry) = self.database.get_entry(next_key)
                && MotionMatchingDatabase::matches_tag(entry.tags, query.tag_mask)
            {
                return Some(next_key);
            }
            if let Some(entry) = self.database.get_entry(curr)
                && MotionMatchingDatabase::matches_tag(entry.tags, query.tag_mask)
            {
                return Some(curr);
            }
            None
        });

        let mut best_entry: Option<(MotionFrameKey, f64)> = None;
        let mut fallback_in_window: Option<(MotionFrameKey, f64)> = None;

        // Entries are stored in strict (clip_id ASC, frame_index ASC) order.
        // Strictly `<` comparison guarantees deterministic (clip_id ASC, frame_index ASC) tie-breaking.
        for entry in &self.database.entries {
            if !MotionMatchingDatabase::matches_tag(entry.tags, query.tag_mask) {
                continue;
            }

            let cost = self.evaluate_entry_cost(entry, &query_norm, current);

            let in_same_clip_skip_window = match current {
                Some(curr) if entry.key.clip_id == curr.clip_id => {
                    let is_natural = Some(entry.key) == natural_continuation || entry.key == curr;
                    let dist = entry.key.frame_index.abs_diff(curr.frame_index);
                    !is_natural && dist <= skip_window
                }
                _ => false,
            };

            if in_same_clip_skip_window {
                if fallback_in_window.is_none_or(|(_, best_c)| cost < best_c) {
                    fallback_in_window = Some((entry.key, cost));
                }
                continue;
            }

            if best_entry.is_none_or(|(_, best_c)| cost < best_c) {
                best_entry = Some((entry.key, cost));
            }
        }

        let (candidate_key, candidate_cost) =
            best_entry
                .or(fallback_in_window)
                .ok_or(MotionMatchError::NoMatchingFrames {
                    tag_mask: query.tag_mask,
                })?;

        let result = match current {
            None => {
                self.runtime.current_frame = Some(candidate_key);
                MotionMatchResult {
                    selected: candidate_key,
                    total_cost: canonical_f32(candidate_cost as f32),
                    switched: false,
                    trigger_inertialize: false,
                }
            }
            Some(curr) => {
                let is_natural_advance = candidate_key == curr
                    || (candidate_key.clip_id == curr.clip_id
                        && candidate_key.frame_index == curr.frame_index.saturating_add(1));

                if is_natural_advance {
                    self.runtime.current_frame = Some(candidate_key);
                    self.runtime.cooldown_remaining_ticks =
                        self.runtime.cooldown_remaining_ticks.saturating_sub(1);
                    MotionMatchResult {
                        selected: candidate_key,
                        total_cost: canonical_f32(candidate_cost as f32),
                        switched: false,
                        trigger_inertialize: false,
                    }
                } else if self.runtime.cooldown_remaining_ticks > 0 {
                    if let Some(stay_key) = natural_continuation {
                        let stay_cost = self
                            .database
                            .get_entry(stay_key)
                            .map_or(candidate_cost, |entry| {
                                self.evaluate_entry_cost(entry, &query_norm, current)
                            });
                        self.runtime.current_frame = Some(stay_key);
                        self.runtime.cooldown_remaining_ticks =
                            self.runtime.cooldown_remaining_ticks.saturating_sub(1);
                        MotionMatchResult {
                            selected: stay_key,
                            total_cost: canonical_f32(stay_cost as f32),
                            switched: false,
                            trigger_inertialize: false,
                        }
                    } else {
                        // Current clip no longer matches tag_mask; allow switching immediately.
                        self.runtime.current_frame = Some(candidate_key);
                        self.runtime.total_switches = self.runtime.total_switches.saturating_add(1);
                        self.runtime.cooldown_remaining_ticks =
                            self.database.config.min_switch_interval_ticks;
                        MotionMatchResult {
                            selected: candidate_key,
                            total_cost: canonical_f32(candidate_cost as f32),
                            switched: true,
                            trigger_inertialize: true,
                        }
                    }
                } else {
                    self.runtime.current_frame = Some(candidate_key);
                    self.runtime.total_switches = self.runtime.total_switches.saturating_add(1);
                    self.runtime.cooldown_remaining_ticks =
                        self.database.config.min_switch_interval_ticks;
                    MotionMatchResult {
                        selected: candidate_key,
                        total_cost: canonical_f32(candidate_cost as f32),
                        switched: true,
                        trigger_inertialize: true,
                    }
                }
            }
        };

        self.runtime.tick_count = self.runtime.tick_count.saturating_add(1);
        self.runtime.last_result = Some(result);
        Ok(result)
    }

    fn evaluate_entry_cost(
        &self,
        entry: &FrozenFrameEntry,
        query_norm: &[f32; MOTION_FEATURE_DIM],
        current_frame: Option<MotionFrameKey>,
    ) -> f64 {
        let mut weighted_sq_sum = 0.0_f64;
        for (d, (&q_val, &e_val)) in query_norm.iter().zip(entry.normalized.iter()).enumerate() {
            let diff = f64::from(q_val) - f64::from(e_val);
            weighted_sq_sum += self.weights.dimension_weight(d) * diff * diff;
        }
        let base_cost = weighted_sq_sum.max(0.0).sqrt();
        let bias = match current_frame {
            Some(curr) if entry.key.clip_id != curr.clip_id => {
                f64::from(self.weights.responsiveness_bias)
            }
            _ => 0.0,
        };
        let total = base_cost + bias;
        if total.is_finite() { total } else { f64::MAX }
    }

    /// Computes a domain-isolated BLAKE3 hash covering current frame key, cooldown state,
    /// cumulative switch count, last match result, weights, and normalized database digest.
    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(MOTION_MATCHING_HASH_DOMAIN);
        hasher.write_bytes(&self.database.database_hash);

        hasher.write_f32(self.weights.trajectory_position);
        hasher.write_f32(self.weights.trajectory_direction);
        hasher.write_f32(self.weights.foot_position);
        hasher.write_f32(self.weights.foot_velocity);
        hasher.write_f32(self.weights.responsiveness_bias);

        match self.runtime.current_frame {
            Some(key) => {
                hasher.write_bool(true);
                hasher.write_u32(key.clip_id);
                hasher.write_u32(key.frame_index);
            }
            None => {
                hasher.write_bool(false);
            }
        }
        hasher.write_u32(self.runtime.cooldown_remaining_ticks);
        hasher.write_u64(self.runtime.total_switches);
        hasher.write_u64(self.runtime.tick_count);

        match self.runtime.last_result {
            Some(res) => {
                hasher.write_bool(true);
                hasher.write_u32(res.selected.clip_id);
                hasher.write_u32(res.selected.frame_index);
                hasher.write_f32(res.total_cost);
                hasher.write_bool(res.switched);
                hasher.write_bool(res.trigger_inertialize);
            }
            None => {
                hasher.write_bool(false);
            }
        }

        hasher.finalize()
    }
}

impl PieParticipant for MotionMatcher {
    fn participant_name(&self) -> &'static str {
        "motion_matcher"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(MotionMatcherPieSnapshot {
            weights: self.weights,
            runtime: self.runtime,
        });
    }

    fn reset_pie_state(&mut self) {
        self.reset_runtime_state();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.weights = snapshot.weights;
            self.runtime = snapshot.runtime;
        } else {
            self.reset_runtime_state();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        FeatureWeights, MOTION_FEATURE_DIM, MotionDatabaseConfig, MotionFeatureVector,
        MotionFrameKey, MotionFrameSample, MotionMatchError, MotionMatcher, MotionMatchingDatabase,
        MotionQuery,
    };

    #[test]
    fn z_score_normalization_falls_back_to_one_on_zero_variance() {
        let f0 = MotionFeatureVector::new(
            [[0.0, 1.0], [0.0, 2.0], [0.0, 3.0]],
            [[0.0, 1.0], [0.0, 1.0], [0.0, 1.0]],
            [-0.1, 0.0, 0.0],
            [0.1, 0.0, 0.0],
            [0.0, 0.0, 1.0],
            [0.0, 0.0, 1.0],
        );
        let f1 = MotionFeatureVector::new(
            [[0.0, 3.0], [0.0, 6.0], [0.0, 9.0]],
            [[0.0, 1.0], [0.0, 1.0], [0.0, 1.0]],
            [-0.1, 0.0, 0.0],
            [0.1, 0.0, 0.0],
            [0.0, 0.0, 3.0],
            [0.0, 0.0, 3.0],
        );

        let db = MotionMatchingDatabase::build(
            MotionDatabaseConfig::default(),
            &[
                MotionFrameSample::new(MotionFrameKey::new(1, 0), f0, 0),
                MotionFrameSample::new(MotionFrameKey::new(1, 1), f1, 0),
            ],
        )
        .expect("build db");

        // Constant dimensions fall back to std_dev == 1.0
        assert_eq!(db.std_dev()[0], 1.0);
        // Varying dimension (z at +0.2s: 1.0 vs 3.0 -> mean 2.0, std_dev 1.0)
        assert!((db.mean()[1] - 2.0).abs() <= 1e-6);
        assert!((db.std_dev()[1] - 1.0).abs() <= 1e-6);
        // Varying dimension (z at +0.4s: 2.0 vs 6.0 -> mean 4.0, std_dev 2.0)
        assert!((db.mean()[3] - 4.0).abs() <= 1e-6);
        assert!((db.std_dev()[3] - 2.0).abs() <= 1e-6);

        let norm0 = db
            .normalized_feature(MotionFrameKey::new(1, 0))
            .expect("norm0");
        let norm1 = db
            .normalized_feature(MotionFrameKey::new(1, 1))
            .expect("norm1");
        assert_eq!(norm0.len(), MOTION_FEATURE_DIM);
        assert!((norm0[1] - (-1.0)).abs() <= 1e-6);
        assert!((norm1[1] - 1.0).abs() <= 1e-6);
    }

    #[test]
    fn validates_weights_and_features() {
        let bad_weights = FeatureWeights {
            trajectory_position: -0.5,
            ..FeatureWeights::default()
        };
        assert_eq!(
            bad_weights.validate(),
            Err(MotionMatchError::NegativeWeight {
                field: "trajectory_position"
            })
        );

        let nan_weights = FeatureWeights {
            foot_velocity: f32::NAN,
            ..FeatureWeights::default()
        };
        assert_eq!(
            nan_weights.validate(),
            Err(MotionMatchError::NonFiniteWeight {
                field: "foot_velocity"
            })
        );

        let db = MotionMatchingDatabase::empty(MotionDatabaseConfig::default());
        let mut matcher = MotionMatcher::new(db, FeatureWeights::default()).expect("matcher");
        let query = MotionQuery::from_feature(MotionFeatureVector::ZERO, 0);
        assert_eq!(matcher.query(&query), Err(MotionMatchError::EmptyDatabase));
    }
}
