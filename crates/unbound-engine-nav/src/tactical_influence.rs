use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use unbound_engine_core::PieParticipant;
use unbound_engine_core::math::Vec2;

use crate::flow_field::GridCoord;

pub const INFLUENCE_SCALE: i64 = 10_000;

pub const MAX_INFLUENCE_GRID_CELLS: usize = 1_048_576;

pub const MAX_INFLUENCE_RADIUS_CELLS: u32 = 128;

pub const MAX_INFLUENCE_CHANNELS: usize = 64;

pub const MAX_INFLUENCE_EMITTERS: usize = 16_384;

pub const MIN_INFLUENCE_VALUE: i64 = -1_000_000_000_000;

pub const MAX_INFLUENCE_VALUE: i64 = 1_000_000_000_000;

pub const MIN_QUERY_WEIGHT: i64 = -1_000_000_000;

pub const MAX_QUERY_WEIGHT: i64 = 1_000_000_000;

const ORTHOGONAL_KERNEL_WEIGHT: i128 = 10_000;
const DIAGONAL_KERNEL_WEIGHT: i128 = 7_071;
const STATE_HASH_DOMAIN: &[u8] = b"unbound_engine_nav::tactical_influence::state::v1";
const QUERY_HASH_DOMAIN: &[u8] = b"unbound_engine_nav::tactical_influence::query::v1";

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum TacticalInfluenceError {
    InvalidDimensions {
        width: u32,
        height: u32,
    },
    GridTooLarge {
        width: u32,
        height: u32,
        max_cells: usize,
    },
    OutOfBounds {
        coord: GridCoord,
        width: u32,
        height: u32,
    },
    InvalidRegion {
        min: GridCoord,
        max_inclusive: GridCoord,
    },
    InvalidRate {
        field: &'static str,
        value: u32,
        max: u32,
    },
    InvalidClampRange {
        min: i64,
        max: i64,
    },
    InvalidRadius {
        radius_cells: u32,
        max_radius_cells: u32,
    },
    InvalidDirection {
        dx: i32,
        dy: i32,
    },
    InvalidConeCosine(i32),
    NonFiniteWeight(f32),
    WeightOutOfRange(i64),
    NonFiniteStrength(f32),
    StrengthOutOfRange(i64),
    ChannelNotFound(InfluenceChannelId),
    ChannelLimitExceeded {
        max_channels: usize,
    },
    EmitterLimitExceeded {
        max_emitters: usize,
    },
}

impl fmt::Display for TacticalInfluenceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::InvalidDimensions { width, height } => {
                write!(
                    f,
                    "invalid tactical influence grid dimensions: {width}x{height}"
                )
            }
            Self::GridTooLarge {
                width,
                height,
                max_cells,
            } => {
                write!(
                    f,
                    "tactical influence grid {width}x{height} exceeds maximum {max_cells} cells"
                )
            }
            Self::OutOfBounds {
                coord,
                width,
                height,
            } => {
                write!(
                    f,
                    "grid coordinate ({}, {}) out of bounds for {width}x{height}",
                    coord.x, coord.y
                )
            }
            Self::InvalidRegion { min, max_inclusive } => {
                write!(
                    f,
                    "invalid grid region ({}, {})..=({}, {})",
                    min.x, min.y, max_inclusive.x, max_inclusive.y
                )
            }
            Self::InvalidRate { field, value, max } => {
                write!(f, "invalid {field} {value}; expected 0..={max}")
            }
            Self::InvalidClampRange { min, max } => {
                write!(f, "invalid influence clamp range [{min}, {max}]")
            }
            Self::InvalidRadius {
                radius_cells,
                max_radius_cells,
            } => {
                write!(
                    f,
                    "emitter radius {radius_cells} exceeds limit {max_radius_cells}"
                )
            }
            Self::InvalidDirection { dx, dy } => {
                write!(f, "invalid cone direction ({dx}, {dy})")
            }
            Self::InvalidConeCosine(cos_scaled) => {
                write!(
                    f,
                    "invalid cone cosine {cos_scaled}; expected -{}..={}",
                    INFLUENCE_SCALE, INFLUENCE_SCALE
                )
            }
            Self::NonFiniteWeight(weight) => {
                write!(f, "non-finite tactical query weight: {weight}")
            }
            Self::WeightOutOfRange(weight) => {
                write!(
                    f,
                    "tactical query weight {weight} out of range [{MIN_QUERY_WEIGHT}, {MAX_QUERY_WEIGHT}]"
                )
            }
            Self::NonFiniteStrength(strength) => {
                write!(f, "non-finite emitter strength: {strength}")
            }
            Self::StrengthOutOfRange(strength) => {
                write!(
                    f,
                    "emitter strength {strength} out of range [{MIN_INFLUENCE_VALUE}, {MAX_INFLUENCE_VALUE}]"
                )
            }
            Self::ChannelNotFound(channel) => {
                write!(f, "influence channel {channel} is not registered")
            }
            Self::ChannelLimitExceeded { max_channels } => {
                write!(f, "registered channel count exceeds maximum {max_channels}")
            }
            Self::EmitterLimitExceeded { max_emitters } => {
                write!(f, "registered emitter count exceeds maximum {max_emitters}")
            }
        }
    }
}

impl std::error::Error for TacticalInfluenceError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InfluenceChannelId(u16);

impl InfluenceChannelId {
    pub const THREAT: Self = Self(0);
    pub const FIRE_COVERAGE: Self = Self(1);
    pub const COVER: Self = Self(2);
    pub const ALLY_PRESENCE: Self = Self(3);

    #[must_use]
    pub const fn new(raw: u16) -> Self {
        Self(raw)
    }

    #[must_use]
    pub const fn raw(self) -> u16 {
        self.0
    }
}

impl From<u16> for InfluenceChannelId {
    fn from(value: u16) -> Self {
        Self(value)
    }
}

impl From<InfluenceChannelId> for u16 {
    fn from(value: InfluenceChannelId) -> Self {
        value.0
    }
}

impl fmt::Display for InfluenceChannelId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "InfluenceChannelId({})", self.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InfluenceEmitterId(u64);

impl InfluenceEmitterId {
    #[must_use]
    pub const fn new(raw: u64) -> Self {
        Self(raw)
    }

    #[must_use]
    pub const fn raw(self) -> u64 {
        self.0
    }
}

impl From<u64> for InfluenceEmitterId {
    fn from(value: u64) -> Self {
        Self(value)
    }
}

impl From<InfluenceEmitterId> for u64 {
    fn from(value: InfluenceEmitterId) -> Self {
        value.0
    }
}

impl fmt::Display for InfluenceEmitterId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "InfluenceEmitterId({})", self.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GridRect {
    pub min: GridCoord,
    pub max_inclusive: GridCoord,
}

impl GridRect {
    pub fn new(min: GridCoord, max_inclusive: GridCoord) -> Result<Self, TacticalInfluenceError> {
        if min.x > max_inclusive.x || min.y > max_inclusive.y {
            return Err(TacticalInfluenceError::InvalidRegion { min, max_inclusive });
        }
        Ok(Self { min, max_inclusive })
    }

    #[must_use]
    pub const fn single(coord: GridCoord) -> Self {
        Self {
            min: coord,
            max_inclusive: coord,
        }
    }

    #[must_use]
    pub const fn contains(self, coord: GridCoord) -> bool {
        coord.x >= self.min.x
            && coord.x <= self.max_inclusive.x
            && coord.y >= self.min.y
            && coord.y <= self.max_inclusive.y
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DiffusionNeighborhood {
    FourWay,
    EightWay,
}

impl DiffusionNeighborhood {
    const fn tag(self) -> u8 {
        match self {
            Self::FourWay => 0,
            Self::EightWay => 1,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct InfluenceChannelConfig {
    pub neighborhood: DiffusionNeighborhood,
    pub diffusion_rate_scaled: u32,
    pub decay_rate_scaled: u32,
    pub min_value: i64,
    pub max_value: i64,
}

impl InfluenceChannelConfig {
    pub fn new(
        neighborhood: DiffusionNeighborhood,
        diffusion_rate_scaled: u32,
        decay_rate_scaled: u32,
    ) -> Result<Self, TacticalInfluenceError> {
        let config = Self {
            neighborhood,
            diffusion_rate_scaled,
            decay_rate_scaled,
            min_value: MIN_INFLUENCE_VALUE,
            max_value: MAX_INFLUENCE_VALUE,
        };
        config.validate()?;
        Ok(config)
    }

    pub fn with_clamp_range(
        mut self,
        min_value: i64,
        max_value: i64,
    ) -> Result<Self, TacticalInfluenceError> {
        self.min_value = min_value;
        self.max_value = max_value;
        self.validate()?;
        Ok(self)
    }

    pub fn validate(&self) -> Result<(), TacticalInfluenceError> {
        let max_rate = INFLUENCE_SCALE as u32;
        if self.diffusion_rate_scaled > max_rate {
            return Err(TacticalInfluenceError::InvalidRate {
                field: "diffusion_rate_scaled",
                value: self.diffusion_rate_scaled,
                max: max_rate,
            });
        }
        if self.decay_rate_scaled > max_rate {
            return Err(TacticalInfluenceError::InvalidRate {
                field: "decay_rate_scaled",
                value: self.decay_rate_scaled,
                max: max_rate,
            });
        }
        if self.min_value > self.max_value
            || self.min_value < MIN_INFLUENCE_VALUE
            || self.max_value > MAX_INFLUENCE_VALUE
        {
            return Err(TacticalInfluenceError::InvalidClampRange {
                min: self.min_value,
                max: self.max_value,
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum InfluenceEmitterShape {
    Point,
    Circle {
        radius_cells: u32,
    },
    Cone {
        radius_cells: u32,
        dir_x_scaled: i32,
        dir_y_scaled: i32,
        cos_half_angle_scaled: i32,
    },
}

impl InfluenceEmitterShape {
    #[must_use]
    pub const fn point() -> Self {
        Self::Point
    }

    pub fn circle(radius_cells: u32) -> Result<Self, TacticalInfluenceError> {
        let shape = Self::Circle { radius_cells };
        shape.validate()?;
        Ok(shape)
    }

    pub fn cone(
        radius_cells: u32,
        dir_x_scaled: i32,
        dir_y_scaled: i32,
        cos_half_angle_scaled: i32,
    ) -> Result<Self, TacticalInfluenceError> {
        let shape = Self::Cone {
            radius_cells,
            dir_x_scaled,
            dir_y_scaled,
            cos_half_angle_scaled,
        };
        shape.validate()?;
        Ok(shape)
    }

    pub fn cone_from_vec2(
        radius_cells: u32,
        dir: Vec2,
        cos_half_angle: f32,
    ) -> Result<Self, TacticalInfluenceError> {
        if !dir.is_finite() {
            return Err(TacticalInfluenceError::InvalidDirection { dx: 0, dy: 0 });
        }
        if !cos_half_angle.is_finite() || !(-1.0..=1.0).contains(&cos_half_angle) {
            return Err(TacticalInfluenceError::InvalidConeCosine(i32::MAX));
        }
        let dx_raw = (f64::from(dir.x) * INFLUENCE_SCALE as f64).round();
        let dy_raw = (f64::from(dir.y) * INFLUENCE_SCALE as f64).round();
        if !dx_raw.is_finite() || !dy_raw.is_finite() {
            return Err(TacticalInfluenceError::InvalidDirection { dx: 0, dy: 0 });
        }
        let dx = dx_raw.clamp(f64::from(i32::MIN + 1), f64::from(i32::MAX)) as i32;
        let dy = dy_raw.clamp(f64::from(i32::MIN + 1), f64::from(i32::MAX)) as i32;
        let cos_scaled = (f64::from(cos_half_angle) * INFLUENCE_SCALE as f64)
            .round()
            .clamp(-(INFLUENCE_SCALE as f64), INFLUENCE_SCALE as f64)
            as i32;
        Self::cone(radius_cells, dx, dy, cos_scaled)
    }

    pub fn validate(&self) -> Result<(), TacticalInfluenceError> {
        match *self {
            Self::Point => Ok(()),
            Self::Circle { radius_cells } => {
                if radius_cells > MAX_INFLUENCE_RADIUS_CELLS {
                    return Err(TacticalInfluenceError::InvalidRadius {
                        radius_cells,
                        max_radius_cells: MAX_INFLUENCE_RADIUS_CELLS,
                    });
                }
                Ok(())
            }
            Self::Cone {
                radius_cells,
                dir_x_scaled,
                dir_y_scaled,
                cos_half_angle_scaled,
            } => {
                if radius_cells > MAX_INFLUENCE_RADIUS_CELLS {
                    return Err(TacticalInfluenceError::InvalidRadius {
                        radius_cells,
                        max_radius_cells: MAX_INFLUENCE_RADIUS_CELLS,
                    });
                }
                if dir_x_scaled == 0 && dir_y_scaled == 0 {
                    return Err(TacticalInfluenceError::InvalidDirection {
                        dx: dir_x_scaled,
                        dy: dir_y_scaled,
                    });
                }
                let scale_i32 = INFLUENCE_SCALE as i32;
                if cos_half_angle_scaled < -scale_i32 || cos_half_angle_scaled > scale_i32 {
                    return Err(TacticalInfluenceError::InvalidConeCosine(
                        cos_half_angle_scaled,
                    ));
                }
                Ok(())
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct InfluenceEmitter {
    pub id: InfluenceEmitterId,
    pub channel: InfluenceChannelId,
    pub origin: GridCoord,
    pub strength: i64,
    pub shape: InfluenceEmitterShape,
    pub occluded_by_walls: bool,
    pub active: bool,
}

impl InfluenceEmitter {
    pub fn new(
        id: InfluenceEmitterId,
        channel: InfluenceChannelId,
        origin: GridCoord,
        strength: i64,
        shape: InfluenceEmitterShape,
    ) -> Result<Self, TacticalInfluenceError> {
        let emitter = Self {
            id,
            channel,
            origin,
            strength,
            shape,
            occluded_by_walls: true,
            active: true,
        };
        emitter.validate()?;
        Ok(emitter)
    }

    pub fn from_f32_strength(
        id: InfluenceEmitterId,
        channel: InfluenceChannelId,
        origin: GridCoord,
        strength: f32,
        shape: InfluenceEmitterShape,
    ) -> Result<Self, TacticalInfluenceError> {
        let strength_scaled = scale_f32_strength(strength)?;
        Self::new(id, channel, origin, strength_scaled, shape)
    }

    #[must_use]
    pub const fn with_occluded_by_walls(mut self, occluded_by_walls: bool) -> Self {
        self.occluded_by_walls = occluded_by_walls;
        self
    }

    #[must_use]
    pub const fn with_active(mut self, active: bool) -> Self {
        self.active = active;
        self
    }

    pub fn validate(&self) -> Result<(), TacticalInfluenceError> {
        if self.strength < MIN_INFLUENCE_VALUE || self.strength > MAX_INFLUENCE_VALUE {
            return Err(TacticalInfluenceError::StrengthOutOfRange(self.strength));
        }
        self.shape.validate()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ChannelValueRange {
    pub min_inclusive: Option<i64>,
    pub max_inclusive: Option<i64>,
}

impl ChannelValueRange {
    #[must_use]
    pub const fn unbounded() -> Self {
        Self {
            min_inclusive: None,
            max_inclusive: None,
        }
    }

    #[must_use]
    pub const fn at_least(min_inclusive: i64) -> Self {
        Self {
            min_inclusive: Some(min_inclusive),
            max_inclusive: None,
        }
    }

    #[must_use]
    pub const fn at_most(max_inclusive: i64) -> Self {
        Self {
            min_inclusive: None,
            max_inclusive: Some(max_inclusive),
        }
    }

    #[must_use]
    pub const fn between(min_inclusive: i64, max_inclusive: i64) -> Self {
        Self {
            min_inclusive: Some(min_inclusive),
            max_inclusive: Some(max_inclusive),
        }
    }

    #[must_use]
    pub const fn contains(self, value: i64) -> bool {
        if let Some(min_v) = self.min_inclusive
            && value < min_v
        {
            return false;
        }
        if let Some(max_v) = self.max_inclusive
            && value > max_v
        {
            return false;
        }
        true
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TacticalCellFilter {
    pub exclude_blocked: bool,
    pub min_score: Option<i64>,
    pub max_score: Option<i64>,
    pub channel_bounds: BTreeMap<InfluenceChannelId, ChannelValueRange>,
    pub region: Option<GridRect>,
}

impl Default for TacticalCellFilter {
    fn default() -> Self {
        Self {
            exclude_blocked: true,
            min_score: None,
            max_score: None,
            channel_bounds: BTreeMap::new(),
            region: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TacticalQuerySpec {
    channel_weights: BTreeMap<InfluenceChannelId, i64>,
    filter: TacticalCellFilter,
    top_k: usize,
}

impl TacticalQuerySpec {
    #[must_use]
    pub fn new(top_k: usize) -> Self {
        Self {
            channel_weights: BTreeMap::new(),
            filter: TacticalCellFilter::default(),
            top_k,
        }
    }

    pub fn with_weight(
        mut self,
        channel: InfluenceChannelId,
        weight_scaled: i64,
    ) -> Result<Self, TacticalInfluenceError> {
        if !(MIN_QUERY_WEIGHT..=MAX_QUERY_WEIGHT).contains(&weight_scaled) {
            return Err(TacticalInfluenceError::WeightOutOfRange(weight_scaled));
        }
        self.channel_weights.insert(channel, weight_scaled);
        Ok(self)
    }

    pub fn with_weight_f32(
        self,
        channel: InfluenceChannelId,
        weight: f32,
    ) -> Result<Self, TacticalInfluenceError> {
        let scaled = scale_f32_weight(weight)?;
        self.with_weight(channel, scaled)
    }

    #[must_use]
    pub const fn with_exclude_blocked(mut self, exclude_blocked: bool) -> Self {
        self.filter.exclude_blocked = exclude_blocked;
        self
    }

    #[must_use]
    pub const fn with_score_bounds(
        mut self,
        min_score: Option<i64>,
        max_score: Option<i64>,
    ) -> Self {
        self.filter.min_score = min_score;
        self.filter.max_score = max_score;
        self
    }

    #[must_use]
    pub fn with_channel_bound(
        mut self,
        channel: InfluenceChannelId,
        range: ChannelValueRange,
    ) -> Self {
        self.filter.channel_bounds.insert(channel, range);
        self
    }

    #[must_use]
    pub const fn with_region(mut self, region: GridRect) -> Self {
        self.filter.region = Some(region);
        self
    }

    #[must_use]
    pub const fn channel_weights(&self) -> &BTreeMap<InfluenceChannelId, i64> {
        &self.channel_weights
    }

    #[must_use]
    pub const fn filter(&self) -> &TacticalCellFilter {
        &self.filter
    }

    #[must_use]
    pub const fn top_k(&self) -> usize {
        self.top_k
    }

    pub fn validate(&self) -> Result<(), TacticalInfluenceError> {
        for &weight in self.channel_weights.values() {
            if !(MIN_QUERY_WEIGHT..=MAX_QUERY_WEIGHT).contains(&weight) {
                return Err(TacticalInfluenceError::WeightOutOfRange(weight));
            }
        }
        if let Some(region) = self.filter.region
            && (region.min.x > region.max_inclusive.x || region.min.y > region.max_inclusive.y)
        {
            return Err(TacticalInfluenceError::InvalidRegion {
                min: region.min,
                max_inclusive: region.max_inclusive,
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TacticalScoredCell {
    pub coord: GridCoord,
    pub score: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TacticalQueryResult {
    pub candidates: Vec<TacticalScoredCell>,
    pub evaluated_cells: usize,
    pub query_hash: [u8; 32],
}

impl TacticalQueryResult {
    #[must_use]
    pub const fn query_hash(&self) -> [u8; 32] {
        self.query_hash
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RegionInfluenceStats {
    pub sample_count: usize,
    pub sum: i128,
    pub mean: i64,
    pub min_value: Option<i64>,
    pub min_coord: Option<GridCoord>,
    pub max_value: Option<i64>,
    pub max_coord: Option<GridCoord>,
}

#[derive(Debug, Clone)]
struct ChannelState {
    config: InfluenceChannelConfig,
    values: Vec<i64>,
    scratch: Vec<i64>,
}

#[derive(Debug, Clone)]
struct TacticalInfluencePieSnapshot {
    blocked: Vec<bool>,
    channels: BTreeMap<InfluenceChannelId, ChannelState>,
    emitters: BTreeMap<InfluenceEmitterId, InfluenceEmitter>,
    tick_count: u64,
    decay_step_count: u64,
}

#[derive(Debug, Clone)]
pub struct TacticalInfluenceGrid {
    width: u32,
    height: u32,
    blocked: Vec<bool>,
    channels: BTreeMap<InfluenceChannelId, ChannelState>,
    emitters: BTreeMap<InfluenceEmitterId, InfluenceEmitter>,
    tick_count: u64,
    decay_step_count: u64,
    pie_snapshot: Option<TacticalInfluencePieSnapshot>,
}

impl TacticalInfluenceGrid {
    pub fn new(width: u32, height: u32) -> Result<Self, TacticalInfluenceError> {
        if width == 0 || height == 0 {
            return Err(TacticalInfluenceError::InvalidDimensions { width, height });
        }
        let cell_count = (width as usize).checked_mul(height as usize).ok_or(
            TacticalInfluenceError::GridTooLarge {
                width,
                height,
                max_cells: MAX_INFLUENCE_GRID_CELLS,
            },
        )?;
        if cell_count > MAX_INFLUENCE_GRID_CELLS {
            return Err(TacticalInfluenceError::GridTooLarge {
                width,
                height,
                max_cells: MAX_INFLUENCE_GRID_CELLS,
            });
        }
        Ok(Self {
            width,
            height,
            blocked: vec![false; cell_count],
            channels: BTreeMap::new(),
            emitters: BTreeMap::new(),
            tick_count: 0,
            decay_step_count: 0,
            pie_snapshot: None,
        })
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
    pub fn cell_count(&self) -> usize {
        self.blocked.len()
    }

    #[must_use]
    pub const fn tick_count(&self) -> u64 {
        self.tick_count
    }

    #[must_use]
    pub const fn decay_step_count(&self) -> u64 {
        self.decay_step_count
    }

    #[must_use]
    pub const fn in_bounds(&self, coord: GridCoord) -> bool {
        coord.x < self.width && coord.y < self.height
    }

    #[must_use]
    pub fn is_blocked(&self, coord: GridCoord) -> Option<bool> {
        self.cell_index(coord).map(|idx| self.blocked[idx])
    }

    pub fn set_blocked(
        &mut self,
        coord: GridCoord,
        blocked: bool,
    ) -> Result<bool, TacticalInfluenceError> {
        let idx = self.require_cell_index(coord)?;
        let changed = self.blocked[idx] != blocked;
        self.blocked[idx] = blocked;
        if blocked {
            for state in self.channels.values_mut() {
                state.values[idx] = 0;
            }
        }
        Ok(changed)
    }

    pub fn fill_blocked_rect(
        &mut self,
        region: GridRect,
        blocked: bool,
    ) -> Result<usize, TacticalInfluenceError> {
        self.validate_region(region)?;
        let w = self.width as usize;
        let mut changed = 0_usize;
        for y in region.min.y..=region.max_inclusive.y {
            let row = y as usize * w;
            for x in region.min.x..=region.max_inclusive.x {
                let idx = row + x as usize;
                if self.blocked[idx] != blocked {
                    self.blocked[idx] = blocked;
                    changed += 1;
                }
                if blocked {
                    for state in self.channels.values_mut() {
                        state.values[idx] = 0;
                    }
                }
            }
        }
        Ok(changed)
    }

    pub fn register_channel(
        &mut self,
        channel: InfluenceChannelId,
        config: InfluenceChannelConfig,
    ) -> Result<(), TacticalInfluenceError> {
        config.validate()?;
        if let Some(existing) = self.channels.get_mut(&channel) {
            existing.config = config;
            for value in &mut existing.values {
                *value = (*value).clamp(config.min_value, config.max_value);
            }
            return Ok(());
        }
        if self.channels.len() >= MAX_INFLUENCE_CHANNELS {
            return Err(TacticalInfluenceError::ChannelLimitExceeded {
                max_channels: MAX_INFLUENCE_CHANNELS,
            });
        }
        let cell_count = self.blocked.len();
        self.channels.insert(
            channel,
            ChannelState {
                config,
                values: vec![0; cell_count],
                scratch: vec![0; cell_count],
            },
        );
        Ok(())
    }

    pub fn unregister_channel(&mut self, channel: InfluenceChannelId) -> bool {
        self.channels.remove(&channel).is_some()
    }

    #[must_use]
    pub fn channel_config(&self, channel: InfluenceChannelId) -> Option<InfluenceChannelConfig> {
        self.channels.get(&channel).map(|state| state.config)
    }

    #[must_use]
    pub fn channel_ids(&self) -> Vec<InfluenceChannelId> {
        self.channels.keys().copied().collect()
    }

    #[must_use]
    pub fn channel_count(&self) -> usize {
        self.channels.len()
    }

    #[must_use]
    pub fn cell_value(&self, channel: InfluenceChannelId, coord: GridCoord) -> Option<i64> {
        let idx = self.cell_index(coord)?;
        self.channels.get(&channel).map(|state| state.values[idx])
    }

    pub fn set_cell_value(
        &mut self,
        channel: InfluenceChannelId,
        coord: GridCoord,
        value: i64,
    ) -> Result<(), TacticalInfluenceError> {
        let idx = self.require_cell_index(coord)?;
        let is_blocked = self.blocked[idx];
        let state = self
            .channels
            .get_mut(&channel)
            .ok_or(TacticalInfluenceError::ChannelNotFound(channel))?;
        if is_blocked {
            state.values[idx] = 0;
        } else {
            state.values[idx] = value.clamp(state.config.min_value, state.config.max_value);
        }
        Ok(())
    }

    pub fn add_cell_value(
        &mut self,
        channel: InfluenceChannelId,
        coord: GridCoord,
        delta: i64,
    ) -> Result<i64, TacticalInfluenceError> {
        let idx = self.require_cell_index(coord)?;
        let is_blocked = self.blocked[idx];
        let state = self
            .channels
            .get_mut(&channel)
            .ok_or(TacticalInfluenceError::ChannelNotFound(channel))?;
        if is_blocked {
            state.values[idx] = 0;
            return Ok(0);
        }
        let next = state.values[idx]
            .saturating_add(delta)
            .clamp(state.config.min_value, state.config.max_value);
        state.values[idx] = next;
        Ok(next)
    }

    pub fn clear_channel_values(
        &mut self,
        channel: InfluenceChannelId,
    ) -> Result<(), TacticalInfluenceError> {
        let state = self
            .channels
            .get_mut(&channel)
            .ok_or(TacticalInfluenceError::ChannelNotFound(channel))?;
        state.values.fill(0);
        state.scratch.fill(0);
        Ok(())
    }

    pub fn upsert_emitter(
        &mut self,
        emitter: InfluenceEmitter,
    ) -> Result<Option<InfluenceEmitter>, TacticalInfluenceError> {
        emitter.validate()?;
        if !self.in_bounds(emitter.origin) {
            return Err(TacticalInfluenceError::OutOfBounds {
                coord: emitter.origin,
                width: self.width,
                height: self.height,
            });
        }
        if !self.channels.contains_key(&emitter.channel) {
            return Err(TacticalInfluenceError::ChannelNotFound(emitter.channel));
        }
        if !self.emitters.contains_key(&emitter.id) && self.emitters.len() >= MAX_INFLUENCE_EMITTERS
        {
            return Err(TacticalInfluenceError::EmitterLimitExceeded {
                max_emitters: MAX_INFLUENCE_EMITTERS,
            });
        }
        Ok(self.emitters.insert(emitter.id, emitter))
    }

    pub fn remove_emitter(&mut self, id: InfluenceEmitterId) -> Option<InfluenceEmitter> {
        self.emitters.remove(&id)
    }

    pub fn set_emitter_active(&mut self, id: InfluenceEmitterId, active: bool) -> bool {
        if let Some(emitter) = self.emitters.get_mut(&id) {
            emitter.active = active;
            true
        } else {
            false
        }
    }

    #[must_use]
    pub fn emitter(&self, id: InfluenceEmitterId) -> Option<&InfluenceEmitter> {
        self.emitters.get(&id)
    }

    #[must_use]
    pub fn emitter_count(&self) -> usize {
        self.emitters.len()
    }

    #[must_use]
    pub fn emitter_ids(&self) -> Vec<InfluenceEmitterId> {
        self.emitters.keys().copied().collect()
    }

    pub fn clear_emitters(&mut self) {
        self.emitters.clear();
    }

    pub fn step_ticks(&mut self, ticks: u32) {
        for _ in 0..ticks {
            self.step_tick();
        }
    }

    pub fn step_tick(&mut self) {
        let active_emitters: Vec<InfluenceEmitter> = self
            .emitters
            .values()
            .copied()
            .filter(|emitter| emitter.active)
            .collect();

        for emitter in active_emitters {
            self.apply_emitter(emitter);
        }

        let width = self.width;
        let height = self.height;
        let blocked = &self.blocked;

        for state in self.channels.values_mut() {
            diffuse_and_decay_channel(width, height, blocked, state);
        }

        self.tick_count = self.tick_count.saturating_add(1);
        self.decay_step_count = self.decay_step_count.saturating_add(1);
    }

    pub fn evaluate_cell(
        &self,
        spec: &TacticalQuerySpec,
        coord: GridCoord,
    ) -> Result<Option<i64>, TacticalInfluenceError> {
        spec.validate()?;
        let idx = self.require_cell_index(coord)?;
        if spec.filter.exclude_blocked && self.blocked[idx] {
            return Ok(None);
        }
        if let Some(region) = spec.filter.region
            && !region.contains(coord)
        {
            return Ok(None);
        }
        if !self.passes_channel_bounds(idx, &spec.filter.channel_bounds) {
            return Ok(None);
        }
        let score = self.compute_cell_score(idx, &spec.channel_weights);
        if let Some(min_score) = spec.filter.min_score
            && score < min_score
        {
            return Ok(None);
        }
        if let Some(max_score) = spec.filter.max_score
            && score > max_score
        {
            return Ok(None);
        }
        Ok(Some(score))
    }

    pub fn query_top_k(
        &self,
        spec: &TacticalQuerySpec,
    ) -> Result<TacticalQueryResult, TacticalInfluenceError> {
        spec.validate()?;
        let bounds = match spec.filter.region {
            Some(region) => {
                self.validate_region(region)?;
                region
            }
            None => GridRect {
                min: GridCoord::new(0, 0),
                max_inclusive: GridCoord::new(
                    self.width.saturating_sub(1),
                    self.height.saturating_sub(1),
                ),
            },
        };

        let mut scored = Vec::new();
        let mut evaluated_cells = 0_usize;
        let w = self.width as usize;

        for y in bounds.min.y..=bounds.max_inclusive.y {
            let row = y as usize * w;
            for x in bounds.min.x..=bounds.max_inclusive.x {
                let idx = row + x as usize;
                if spec.filter.exclude_blocked && self.blocked[idx] {
                    continue;
                }
                if !self.passes_channel_bounds(idx, &spec.filter.channel_bounds) {
                    continue;
                }
                evaluated_cells += 1;
                let score = self.compute_cell_score(idx, &spec.channel_weights);
                if let Some(min_score) = spec.filter.min_score
                    && score < min_score
                {
                    continue;
                }
                if let Some(max_score) = spec.filter.max_score
                    && score > max_score
                {
                    continue;
                }
                scored.push(TacticalScoredCell {
                    coord: GridCoord::new(x, y),
                    score,
                });
            }
        }

        scored.sort_by(|a, b| {
            b.score
                .cmp(&a.score)
                .then_with(|| a.coord.y.cmp(&b.coord.y))
                .then_with(|| a.coord.x.cmp(&b.coord.x))
        });
        if scored.len() > spec.top_k {
            scored.truncate(spec.top_k);
        }

        let query_hash = self.compute_query_hash(spec, evaluated_cells, &scored);
        Ok(TacticalQueryResult {
            candidates: scored,
            evaluated_cells,
            query_hash,
        })
    }

    pub fn query_hash(&self, spec: &TacticalQuerySpec) -> Result<[u8; 32], TacticalInfluenceError> {
        Ok(self.query_top_k(spec)?.query_hash)
    }

    pub fn query_region_stats(
        &self,
        channel: InfluenceChannelId,
        region: GridRect,
        exclude_blocked: bool,
    ) -> Result<RegionInfluenceStats, TacticalInfluenceError> {
        self.validate_region(region)?;
        let state = self
            .channels
            .get(&channel)
            .ok_or(TacticalInfluenceError::ChannelNotFound(channel))?;

        let mut sample_count = 0_usize;
        let mut sum = 0_i128;
        let mut min_value: Option<i64> = None;
        let mut min_coord: Option<GridCoord> = None;
        let mut max_value: Option<i64> = None;
        let mut max_coord: Option<GridCoord> = None;
        let w = self.width as usize;

        for y in region.min.y..=region.max_inclusive.y {
            let row = y as usize * w;
            for x in region.min.x..=region.max_inclusive.x {
                let idx = row + x as usize;
                if exclude_blocked && self.blocked[idx] {
                    continue;
                }
                let value = state.values[idx];
                let coord = GridCoord::new(x, y);
                sample_count += 1;
                sum += i128::from(value);
                if min_value.is_none_or(|cur| value < cur) {
                    min_value = Some(value);
                    min_coord = Some(coord);
                }
                if max_value.is_none_or(|cur| value > cur) {
                    max_value = Some(value);
                    max_coord = Some(coord);
                }
            }
        }

        let mean = if sample_count == 0 {
            0
        } else {
            clamp_i128_to_i64(sum / sample_count as i128)
        };

        Ok(RegionInfluenceStats {
            sample_count,
            sum,
            mean,
            min_value,
            min_coord,
            max_value,
            max_coord,
        })
    }

    pub fn query_weighted_region_stats(
        &self,
        spec: &TacticalQuerySpec,
        region: GridRect,
    ) -> Result<RegionInfluenceStats, TacticalInfluenceError> {
        spec.validate()?;
        self.validate_region(region)?;

        let mut sample_count = 0_usize;
        let mut sum = 0_i128;
        let mut min_value: Option<i64> = None;
        let mut min_coord: Option<GridCoord> = None;
        let mut max_value: Option<i64> = None;
        let mut max_coord: Option<GridCoord> = None;
        let w = self.width as usize;

        for y in region.min.y..=region.max_inclusive.y {
            let row = y as usize * w;
            for x in region.min.x..=region.max_inclusive.x {
                let idx = row + x as usize;
                if spec.filter.exclude_blocked && self.blocked[idx] {
                    continue;
                }
                if !self.passes_channel_bounds(idx, &spec.filter.channel_bounds) {
                    continue;
                }
                let score = self.compute_cell_score(idx, &spec.channel_weights);
                if let Some(min_score) = spec.filter.min_score
                    && score < min_score
                {
                    continue;
                }
                if let Some(max_score) = spec.filter.max_score
                    && score > max_score
                {
                    continue;
                }
                let coord = GridCoord::new(x, y);
                sample_count += 1;
                sum += i128::from(score);
                if min_value.is_none_or(|cur| score < cur) {
                    min_value = Some(score);
                    min_coord = Some(coord);
                }
                if max_value.is_none_or(|cur| score > cur) {
                    max_value = Some(score);
                    max_coord = Some(coord);
                }
            }
        }

        let mean = if sample_count == 0 {
            0
        } else {
            clamp_i128_to_i64(sum / sample_count as i128)
        };

        Ok(RegionInfluenceStats {
            sample_count,
            sum,
            mean,
            min_value,
            min_coord,
            max_value,
            max_coord,
        })
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(STATE_HASH_DOMAIN);
        hasher.update(&self.width.to_le_bytes());
        hasher.update(&self.height.to_le_bytes());
        hasher.update(&self.tick_count.to_le_bytes());
        hasher.update(&self.decay_step_count.to_le_bytes());

        hasher.update(&(self.blocked.len() as u64).to_le_bytes());
        for &is_blocked in &self.blocked {
            hasher.update(&[u8::from(is_blocked)]);
        }

        hasher.update(&(self.channels.len() as u64).to_le_bytes());
        for (&channel_id, state) in &self.channels {
            hasher.update(&channel_id.raw().to_le_bytes());
            hasher.update(&[state.config.neighborhood.tag()]);
            hasher.update(&state.config.diffusion_rate_scaled.to_le_bytes());
            hasher.update(&state.config.decay_rate_scaled.to_le_bytes());
            hasher.update(&state.config.min_value.to_le_bytes());
            hasher.update(&state.config.max_value.to_le_bytes());
            for &value in &state.values {
                hasher.update(&value.to_le_bytes());
            }
        }

        hasher.update(&(self.emitters.len() as u64).to_le_bytes());
        for (&emitter_id, emitter) in &self.emitters {
            hasher.update(&emitter_id.raw().to_le_bytes());
            hasher.update(&emitter.channel.raw().to_le_bytes());
            hasher.update(&emitter.origin.x.to_le_bytes());
            hasher.update(&emitter.origin.y.to_le_bytes());
            hasher.update(&emitter.strength.to_le_bytes());
            hash_emitter_shape(&mut hasher, emitter.shape);
            hasher.update(&[u8::from(emitter.occluded_by_walls)]);
            hasher.update(&[u8::from(emitter.active)]);
        }

        *hasher.finalize().as_bytes()
    }

    #[must_use]
    pub fn active_channel_set(&self) -> BTreeSet<InfluenceChannelId> {
        self.channels.keys().copied().collect()
    }

    fn cell_index(&self, coord: GridCoord) -> Option<usize> {
        if self.in_bounds(coord) {
            Some(coord.y as usize * self.width as usize + coord.x as usize)
        } else {
            None
        }
    }

    fn require_cell_index(&self, coord: GridCoord) -> Result<usize, TacticalInfluenceError> {
        self.cell_index(coord)
            .ok_or(TacticalInfluenceError::OutOfBounds {
                coord,
                width: self.width,
                height: self.height,
            })
    }

    fn validate_region(&self, region: GridRect) -> Result<(), TacticalInfluenceError> {
        if region.min.x > region.max_inclusive.x || region.min.y > region.max_inclusive.y {
            return Err(TacticalInfluenceError::InvalidRegion {
                min: region.min,
                max_inclusive: region.max_inclusive,
            });
        }
        if !self.in_bounds(region.min) {
            return Err(TacticalInfluenceError::OutOfBounds {
                coord: region.min,
                width: self.width,
                height: self.height,
            });
        }
        if !self.in_bounds(region.max_inclusive) {
            return Err(TacticalInfluenceError::OutOfBounds {
                coord: region.max_inclusive,
                width: self.width,
                height: self.height,
            });
        }
        Ok(())
    }

    fn apply_emitter(&mut self, emitter: InfluenceEmitter) {
        if !self.in_bounds(emitter.origin) || emitter.strength == 0 {
            return;
        }
        let Some(origin_idx) = self.cell_index(emitter.origin) else {
            return;
        };
        if self.blocked[origin_idx] {
            return;
        }

        let width = self.width;
        let height = self.height;
        let blocked = &self.blocked;

        let Some(state) = self.channels.get_mut(&emitter.channel) else {
            return;
        };

        match emitter.shape {
            InfluenceEmitterShape::Point => {
                state.values[origin_idx] = state.values[origin_idx]
                    .saturating_add(emitter.strength)
                    .clamp(state.config.min_value, state.config.max_value);
            }
            InfluenceEmitterShape::Circle { radius_cells } => {
                apply_radial_emitter(
                    width,
                    height,
                    blocked,
                    state,
                    RadialEmitParams {
                        origin: emitter.origin,
                        strength: emitter.strength,
                        radius_cells,
                        cone: None,
                        occluded_by_walls: emitter.occluded_by_walls,
                    },
                );
            }
            InfluenceEmitterShape::Cone {
                radius_cells,
                dir_x_scaled,
                dir_y_scaled,
                cos_half_angle_scaled,
            } => {
                apply_radial_emitter(
                    width,
                    height,
                    blocked,
                    state,
                    RadialEmitParams {
                        origin: emitter.origin,
                        strength: emitter.strength,
                        radius_cells,
                        cone: Some((dir_x_scaled, dir_y_scaled, cos_half_angle_scaled)),
                        occluded_by_walls: emitter.occluded_by_walls,
                    },
                );
            }
        }
    }

    fn passes_channel_bounds(
        &self,
        cell_idx: usize,
        bounds: &BTreeMap<InfluenceChannelId, ChannelValueRange>,
    ) -> bool {
        for (&channel_id, &range) in bounds {
            let value = self
                .channels
                .get(&channel_id)
                .map_or(0, |state| state.values[cell_idx]);
            if !range.contains(value) {
                return false;
            }
        }
        true
    }

    fn compute_cell_score(
        &self,
        cell_idx: usize,
        weights: &BTreeMap<InfluenceChannelId, i64>,
    ) -> i64 {
        let mut weighted_sum = 0_i128;
        for (&channel_id, &weight) in weights {
            if weight == 0 {
                continue;
            }
            if let Some(state) = self.channels.get(&channel_id) {
                weighted_sum += i128::from(state.values[cell_idx]) * i128::from(weight);
            }
        }
        clamp_i128_to_i64(weighted_sum / i128::from(INFLUENCE_SCALE))
    }

    fn compute_query_hash(
        &self,
        spec: &TacticalQuerySpec,
        evaluated_cells: usize,
        candidates: &[TacticalScoredCell],
    ) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(QUERY_HASH_DOMAIN);
        hasher.update(&self.width.to_le_bytes());
        hasher.update(&self.height.to_le_bytes());
        hasher.update(&self.tick_count.to_le_bytes());
        hasher.update(&(spec.top_k as u64).to_le_bytes());
        hasher.update(&[u8::from(spec.filter.exclude_blocked)]);
        hash_option_i64(&mut hasher, spec.filter.min_score);
        hash_option_i64(&mut hasher, spec.filter.max_score);
        match spec.filter.region {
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
        hasher.update(&(spec.channel_weights.len() as u64).to_le_bytes());
        for (&channel_id, &weight) in &spec.channel_weights {
            hasher.update(&channel_id.raw().to_le_bytes());
            hasher.update(&weight.to_le_bytes());
        }
        hasher.update(&(spec.filter.channel_bounds.len() as u64).to_le_bytes());
        for (&channel_id, &range) in &spec.filter.channel_bounds {
            hasher.update(&channel_id.raw().to_le_bytes());
            hash_option_i64(&mut hasher, range.min_inclusive);
            hash_option_i64(&mut hasher, range.max_inclusive);
        }
        hasher.update(&(evaluated_cells as u64).to_le_bytes());
        hasher.update(&(candidates.len() as u64).to_le_bytes());
        for candidate in candidates {
            hasher.update(&candidate.coord.x.to_le_bytes());
            hasher.update(&candidate.coord.y.to_le_bytes());
            hasher.update(&candidate.score.to_le_bytes());
        }
        *hasher.finalize().as_bytes()
    }
}

impl PieParticipant for TacticalInfluenceGrid {
    fn participant_name(&self) -> &'static str {
        "unbound_engine_nav::tactical_influence"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(TacticalInfluencePieSnapshot {
            blocked: self.blocked.clone(),
            channels: self.channels.clone(),
            emitters: self.emitters.clone(),
            tick_count: self.tick_count,
            decay_step_count: self.decay_step_count,
        });
    }

    fn reset_pie_state(&mut self) {
        self.blocked.fill(false);
        for state in self.channels.values_mut() {
            state.values.fill(0);
            state.scratch.fill(0);
        }
        self.emitters.clear();
        self.tick_count = 0;
        self.decay_step_count = 0;
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(saved) = self.pie_snapshot.take() {
            self.blocked = saved.blocked;
            self.channels = saved.channels;
            self.emitters = saved.emitters;
            self.tick_count = saved.tick_count;
            self.decay_step_count = saved.decay_step_count;
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

struct RadialEmitParams {
    origin: GridCoord,
    strength: i64,
    radius_cells: u32,
    cone: Option<(i32, i32, i32)>,
    occluded_by_walls: bool,
}

fn apply_radial_emitter(
    width: u32,
    height: u32,
    blocked: &[bool],
    state: &mut ChannelState,
    params: RadialEmitParams,
) {
    let origin = params.origin;
    let strength = params.strength;
    let radius_cells = params.radius_cells;
    let cone = params.cone;
    let occluded_by_walls = params.occluded_by_walls;
    let w = width as usize;
    if radius_cells == 0 {
        let idx = origin.y as usize * w + origin.x as usize;
        state.values[idx] = state.values[idx]
            .saturating_add(strength)
            .clamp(state.config.min_value, state.config.max_value);
        return;
    }

    let x0 = origin.x.saturating_sub(radius_cells);
    let x1 = origin
        .x
        .saturating_add(radius_cells)
        .min(width.saturating_sub(1));
    let y0 = origin.y.saturating_sub(radius_cells);
    let y1 = origin
        .y
        .saturating_add(radius_cells)
        .min(height.saturating_sub(1));

    let radius_i128 = i128::from(radius_cells);
    let radius_sq = radius_i128 * radius_i128;
    let scale = i128::from(INFLUENCE_SCALE);
    let scale_sq = scale * scale;

    for y in y0..=y1 {
        let dy = i128::from(y) - i128::from(origin.y);
        let row = y as usize * w;
        for x in x0..=x1 {
            let idx = row + x as usize;
            if blocked[idx] {
                continue;
            }
            let dx = i128::from(x) - i128::from(origin.x);
            let dist_sq = dx * dx + dy * dy;
            if dist_sq > radius_sq {
                continue;
            }
            if let Some((dir_x, dir_y, cos_half_angle)) = cone
                && dist_sq > 0
                && !inside_cone(dx, dy, dist_sq, dir_x, dir_y, cos_half_angle)
            {
                continue;
            }
            if occluded_by_walls
                && dist_sq > 0
                && !has_line_of_sight(width, blocked, origin, GridCoord::new(x, y))
            {
                continue;
            }

            let dist_scaled = isqrt_u128((dist_sq as u128) * (scale_sq as u128)) as i128;
            let falloff_num = radius_i128 * scale - dist_scaled;
            if falloff_num <= 0 {
                continue;
            }
            let falloff_scaled = falloff_num / radius_i128;
            let delta = clamp_i128_to_i64((i128::from(strength) * falloff_scaled) / scale);
            state.values[idx] = state.values[idx]
                .saturating_add(delta)
                .clamp(state.config.min_value, state.config.max_value);
        }
    }
}

fn inside_cone(
    dx: i128,
    dy: i128,
    dist_sq: i128,
    dir_x: i32,
    dir_y: i32,
    cos_half_angle: i32,
) -> bool {
    let dir_x_i = i128::from(dir_x);
    let dir_y_i = i128::from(dir_y);
    let dir_len_sq = dir_x_i * dir_x_i + dir_y_i * dir_y_i;
    let dot = dx * dir_x_i + dy * dir_y_i;
    let cos_i = i128::from(cos_half_angle);
    let scale_sq = i128::from(INFLUENCE_SCALE) * i128::from(INFLUENCE_SCALE);

    if cos_i >= 0 {
        if dot < 0 {
            return false;
        }
        let lhs = dot * dot * scale_sq;
        let rhs = cos_i * cos_i * dist_sq * dir_len_sq;
        lhs >= rhs
    } else {
        if dot >= 0 {
            return true;
        }
        let lhs = dot * dot * scale_sq;
        let rhs = cos_i * cos_i * dist_sq * dir_len_sq;
        lhs <= rhs
    }
}

fn has_line_of_sight(width: u32, blocked: &[bool], start: GridCoord, end: GridCoord) -> bool {
    let mut x0 = i64::from(start.x);
    let mut y0 = i64::from(start.y);
    let x1 = i64::from(end.x);
    let y1 = i64::from(end.y);

    let dx = (x1 - x0).abs();
    let dy = (y1 - y0).abs();
    let sx = if x0 < x1 { 1_i64 } else { -1_i64 };
    let sy = if y0 < y1 { 1_i64 } else { -1_i64 };
    let mut err = dx - dy;
    let w = width as usize;

    while x0 != x1 || y0 != y1 {
        let e2 = err * 2;
        let mut next_x = x0;
        let mut next_y = y0;
        let mut stepped_x = false;
        let mut stepped_y = false;

        if e2 > -dy {
            err -= dy;
            next_x += sx;
            stepped_x = true;
        }
        if e2 < dx {
            err += dx;
            next_y += sy;
            stepped_y = true;
        }

        if stepped_x && stepped_y {
            let side_a = y0 as usize * w + next_x as usize;
            let side_b = next_y as usize * w + x0 as usize;
            if blocked[side_a] && blocked[side_b] {
                return false;
            }
        }

        x0 = next_x;
        y0 = next_y;
        let idx = y0 as usize * w + x0 as usize;
        if blocked[idx] {
            return false;
        }
    }

    true
}

fn diffuse_and_decay_channel(width: u32, height: u32, blocked: &[bool], state: &mut ChannelState) {
    let w = width as usize;
    let h = height as usize;
    let scale = i128::from(INFLUENCE_SCALE);
    let diffusion = i128::from(state.config.diffusion_rate_scaled);
    let retention = scale - i128::from(state.config.decay_rate_scaled);
    let min_value = state.config.min_value;
    let max_value = state.config.max_value;
    let eight_way = matches!(state.config.neighborhood, DiffusionNeighborhood::EightWay);

    for y in 0..h {
        let row = y * w;
        for x in 0..w {
            let idx = row + x;
            if blocked[idx] {
                state.scratch[idx] = 0;
                continue;
            }

            let center_val = i128::from(state.values[idx]);
            let diffused = if diffusion == 0 {
                center_val
            } else {
                let mut weighted_sum = 0_i128;
                let mut total_weight = 0_i128;

                let left_open = x > 0 && !blocked[idx - 1];
                let right_open = x + 1 < w && !blocked[idx + 1];
                let up_open = y > 0 && !blocked[idx - w];
                let down_open = y + 1 < h && !blocked[idx + w];

                if left_open {
                    weighted_sum += i128::from(state.values[idx - 1]) * ORTHOGONAL_KERNEL_WEIGHT;
                    total_weight += ORTHOGONAL_KERNEL_WEIGHT;
                }
                if right_open {
                    weighted_sum += i128::from(state.values[idx + 1]) * ORTHOGONAL_KERNEL_WEIGHT;
                    total_weight += ORTHOGONAL_KERNEL_WEIGHT;
                }
                if up_open {
                    weighted_sum += i128::from(state.values[idx - w]) * ORTHOGONAL_KERNEL_WEIGHT;
                    total_weight += ORTHOGONAL_KERNEL_WEIGHT;
                }
                if down_open {
                    weighted_sum += i128::from(state.values[idx + w]) * ORTHOGONAL_KERNEL_WEIGHT;
                    total_weight += ORTHOGONAL_KERNEL_WEIGHT;
                }

                if eight_way {
                    if x > 0 && y > 0 && (left_open || up_open) && !blocked[idx - w - 1] {
                        weighted_sum +=
                            i128::from(state.values[idx - w - 1]) * DIAGONAL_KERNEL_WEIGHT;
                        total_weight += DIAGONAL_KERNEL_WEIGHT;
                    }
                    if x + 1 < w && y > 0 && (right_open || up_open) && !blocked[idx - w + 1] {
                        weighted_sum +=
                            i128::from(state.values[idx - w + 1]) * DIAGONAL_KERNEL_WEIGHT;
                        total_weight += DIAGONAL_KERNEL_WEIGHT;
                    }
                    if x > 0 && y + 1 < h && (left_open || down_open) && !blocked[idx + w - 1] {
                        weighted_sum +=
                            i128::from(state.values[idx + w - 1]) * DIAGONAL_KERNEL_WEIGHT;
                        total_weight += DIAGONAL_KERNEL_WEIGHT;
                    }
                    if x + 1 < w && y + 1 < h && (right_open || down_open) && !blocked[idx + w + 1]
                    {
                        weighted_sum +=
                            i128::from(state.values[idx + w + 1]) * DIAGONAL_KERNEL_WEIGHT;
                        total_weight += DIAGONAL_KERNEL_WEIGHT;
                    }
                }

                if total_weight == 0 {
                    center_val
                } else {
                    let neighbor_avg = weighted_sum / total_weight;
                    center_val + ((neighbor_avg - center_val) * diffusion) / scale
                }
            };

            let decayed = (diffused * retention) / scale;
            state.scratch[idx] = clamp_i128_to_i64(decayed).clamp(min_value, max_value);
        }
    }

    std::mem::swap(&mut state.values, &mut state.scratch);
}

fn scale_f32_weight(weight: f32) -> Result<i64, TacticalInfluenceError> {
    if !weight.is_finite() {
        return Err(TacticalInfluenceError::NonFiniteWeight(weight));
    }
    let scaled_f64 = (f64::from(weight) * INFLUENCE_SCALE as f64).round();
    if !scaled_f64.is_finite()
        || scaled_f64 < MIN_QUERY_WEIGHT as f64
        || scaled_f64 > MAX_QUERY_WEIGHT as f64
    {
        let clamped = scaled_f64.clamp(i64::MIN as f64, i64::MAX as f64) as i64;
        return Err(TacticalInfluenceError::WeightOutOfRange(clamped));
    }
    Ok(scaled_f64 as i64)
}

fn scale_f32_strength(strength: f32) -> Result<i64, TacticalInfluenceError> {
    if !strength.is_finite() {
        return Err(TacticalInfluenceError::NonFiniteStrength(strength));
    }
    let scaled_f64 = (f64::from(strength) * INFLUENCE_SCALE as f64).round();
    if !scaled_f64.is_finite()
        || scaled_f64 < MIN_INFLUENCE_VALUE as f64
        || scaled_f64 > MAX_INFLUENCE_VALUE as f64
    {
        let clamped = scaled_f64.clamp(i64::MIN as f64, i64::MAX as f64) as i64;
        return Err(TacticalInfluenceError::StrengthOutOfRange(clamped));
    }
    Ok(scaled_f64 as i64)
}

fn isqrt_u128(value: u128) -> u128 {
    if value < 2 {
        return value;
    }
    let shift = (128 - value.leading_zeros()).div_ceil(2);
    let mut x = 1_u128 << shift;
    loop {
        let next = (x + value / x) >> 1;
        if next >= x {
            return x;
        }
        x = next;
    }
}

fn clamp_i128_to_i64(value: i128) -> i64 {
    value.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64
}

fn hash_option_i64(hasher: &mut blake3::Hasher, value: Option<i64>) {
    match value {
        Some(v) => {
            hasher.update(&[1]);
            hasher.update(&v.to_le_bytes());
        }
        None => {
            hasher.update(&[0]);
        }
    }
}

fn hash_emitter_shape(hasher: &mut blake3::Hasher, shape: InfluenceEmitterShape) {
    match shape {
        InfluenceEmitterShape::Point => {
            hasher.update(&[0]);
        }
        InfluenceEmitterShape::Circle { radius_cells } => {
            hasher.update(&[1]);
            hasher.update(&radius_cells.to_le_bytes());
        }
        InfluenceEmitterShape::Cone {
            radius_cells,
            dir_x_scaled,
            dir_y_scaled,
            cos_half_angle_scaled,
        } => {
            hasher.update(&[2]);
            hasher.update(&radius_cells.to_le_bytes());
            hasher.update(&dir_x_scaled.to_le_bytes());
            hasher.update(&dir_y_scaled.to_le_bytes());
            hasher.update(&cos_half_angle_scaled.to_le_bytes());
        }
    }
}

#[cfg(test)]
mod tests {
    use unbound_engine_core::PieParticipant;
    use unbound_engine_core::math::Vec2;

    use crate::flow_field::GridCoord;
    use crate::tactical_influence::{
        ChannelValueRange, DiffusionNeighborhood, GridRect, INFLUENCE_SCALE,
        InfluenceChannelConfig, InfluenceChannelId, InfluenceEmitter, InfluenceEmitterId,
        InfluenceEmitterShape, MAX_INFLUENCE_RADIUS_CELLS, TacticalInfluenceError,
        TacticalInfluenceGrid, TacticalQuerySpec,
    };

    #[test]
    fn point_circle_cone_emission_and_wall_occlusion() {
        let mut grid = TacticalInfluenceGrid::new(9, 9)
            .unwrap_or_else(|err| panic!("failed to create grid: {err}"));
        let cfg = InfluenceChannelConfig::new(DiffusionNeighborhood::FourWay, 0, 0)
            .unwrap_or_else(|err| panic!("invalid config: {err}"));
        grid.register_channel(InfluenceChannelId::THREAT, cfg)
            .unwrap_or_else(|err| panic!("register failed: {err}"));
        grid.register_channel(InfluenceChannelId::FIRE_COVERAGE, cfg)
            .unwrap_or_else(|err| panic!("register failed: {err}"));

        grid.set_blocked(GridCoord::new(5, 4), true)
            .unwrap_or_else(|err| panic!("set blocked failed: {err}"));

        let circle = InfluenceEmitter::new(
            InfluenceEmitterId::new(1),
            InfluenceChannelId::THREAT,
            GridCoord::new(4, 4),
            INFLUENCE_SCALE,
            InfluenceEmitterShape::circle(3)
                .unwrap_or_else(|err| panic!("circle shape failed: {err}")),
        )
        .unwrap_or_else(|err| panic!("circle emitter failed: {err}"));
        grid.upsert_emitter(circle)
            .unwrap_or_else(|err| panic!("upsert failed: {err}"));

        let cone = InfluenceEmitter::new(
            InfluenceEmitterId::new(2),
            InfluenceChannelId::FIRE_COVERAGE,
            GridCoord::new(2, 4),
            INFLUENCE_SCALE,
            InfluenceEmitterShape::cone(4, 10_000, 0, 7_071)
                .unwrap_or_else(|err| panic!("cone shape failed: {err}")),
        )
        .unwrap_or_else(|err| panic!("cone emitter failed: {err}"));
        grid.upsert_emitter(cone)
            .unwrap_or_else(|err| panic!("upsert failed: {err}"));

        grid.step_tick();

        assert_eq!(
            grid.cell_value(InfluenceChannelId::THREAT, GridCoord::new(4, 4)),
            Some(INFLUENCE_SCALE)
        );
        assert_eq!(
            grid.cell_value(InfluenceChannelId::THREAT, GridCoord::new(5, 4)),
            Some(0)
        );
        assert_eq!(
            grid.cell_value(InfluenceChannelId::THREAT, GridCoord::new(6, 4)),
            Some(0)
        );
        let left_threat = grid
            .cell_value(InfluenceChannelId::THREAT, GridCoord::new(3, 4))
            .unwrap_or(0);
        assert!(left_threat > 0 && left_threat < INFLUENCE_SCALE);

        let forward_fire = grid
            .cell_value(InfluenceChannelId::FIRE_COVERAGE, GridCoord::new(4, 4))
            .unwrap_or(0);
        let backward_fire = grid
            .cell_value(InfluenceChannelId::FIRE_COVERAGE, GridCoord::new(1, 4))
            .unwrap_or(0);
        assert!(forward_fire > 0);
        assert_eq!(backward_fire, 0);
    }

    #[test]
    fn diffusion_respects_wall_barrier_and_decays_deterministically() {
        let mut grid = TacticalInfluenceGrid::new(7, 5)
            .unwrap_or_else(|err| panic!("failed to create grid: {err}"));
        let cfg = InfluenceChannelConfig::new(DiffusionNeighborhood::EightWay, 5_000, 1_000)
            .unwrap_or_else(|err| panic!("invalid config: {err}"));
        grid.register_channel(InfluenceChannelId::THREAT, cfg)
            .unwrap_or_else(|err| panic!("register failed: {err}"));
        let wall = GridRect::new(GridCoord::new(3, 0), GridCoord::new(3, 4))
            .unwrap_or_else(|err| panic!("invalid wall rect: {err}"));
        grid.fill_blocked_rect(wall, true)
            .unwrap_or_else(|err| panic!("fill wall failed: {err}"));
        grid.set_cell_value(InfluenceChannelId::THREAT, GridCoord::new(1, 2), 100_000)
            .unwrap_or_else(|err| panic!("set value failed: {err}"));

        grid.step_ticks(12);

        for y in 0..5 {
            for x in 4..7 {
                assert_eq!(
                    grid.cell_value(InfluenceChannelId::THREAT, GridCoord::new(x, y)),
                    Some(0)
                );
            }
        }
        let leaked_left = grid
            .cell_value(InfluenceChannelId::THREAT, GridCoord::new(2, 2))
            .unwrap_or(0);
        assert!(leaked_left > 0);
        assert_eq!(grid.tick_count(), 12);
        assert_eq!(grid.decay_step_count(), 12);
    }

    #[test]
    fn top_k_tie_breaking_and_boundary_defenses() {
        assert_eq!(
            TacticalInfluenceGrid::new(0, 4).err(),
            Some(TacticalInfluenceError::InvalidDimensions {
                width: 0,
                height: 4,
            })
        );
        assert!(matches!(
            InfluenceEmitterShape::circle(MAX_INFLUENCE_RADIUS_CELLS + 1),
            Err(TacticalInfluenceError::InvalidRadius { .. })
        ));
        assert!(matches!(
            TacticalQuerySpec::new(4).with_weight_f32(InfluenceChannelId::THREAT, f32::NAN),
            Err(TacticalInfluenceError::NonFiniteWeight(_))
        ));
        assert!(matches!(
            TacticalQuerySpec::new(4).with_weight_f32(InfluenceChannelId::THREAT, f32::INFINITY),
            Err(TacticalInfluenceError::NonFiniteWeight(_))
        ));
        assert!(matches!(
            InfluenceEmitterShape::cone_from_vec2(3, Vec2::new(f32::NAN, 1.0), 0.5),
            Err(TacticalInfluenceError::InvalidDirection { .. })
        ));

        let mut grid = TacticalInfluenceGrid::new(4, 4)
            .unwrap_or_else(|err| panic!("failed to create grid: {err}"));
        let cfg = InfluenceChannelConfig::new(DiffusionNeighborhood::FourWay, 0, 0)
            .unwrap_or_else(|err| panic!("invalid config: {err}"));
        grid.register_channel(InfluenceChannelId::COVER, cfg)
            .unwrap_or_else(|err| panic!("register failed: {err}"));

        for coord in [
            GridCoord::new(3, 2),
            GridCoord::new(1, 2),
            GridCoord::new(2, 1),
            GridCoord::new(0, 1),
        ] {
            grid.set_cell_value(InfluenceChannelId::COVER, coord, 5_000)
                .unwrap_or_else(|err| panic!("set cover failed: {err}"));
        }

        let spec = TacticalQuerySpec::new(4)
            .with_weight(InfluenceChannelId::COVER, INFLUENCE_SCALE)
            .unwrap_or_else(|err| panic!("weight failed: {err}"))
            .with_channel_bound(
                InfluenceChannelId::COVER,
                ChannelValueRange::at_least(5_000),
            );
        let res = grid
            .query_top_k(&spec)
            .unwrap_or_else(|err| panic!("query failed: {err}"));
        let coords: Vec<GridCoord> = res.candidates.iter().map(|c| c.coord).collect();
        assert_eq!(
            coords,
            vec![
                GridCoord::new(0, 1),
                GridCoord::new(2, 1),
                GridCoord::new(1, 2),
                GridCoord::new(3, 2),
            ]
        );
        assert_ne!(res.query_hash(), grid.state_hash());

        let pre_pie = grid.state_hash();
        grid.capture_pie_snapshot();
        grid.step_ticks(3);
        assert_ne!(grid.state_hash(), pre_pie);
        grid.reset_pie_state();
        assert_eq!(grid.tick_count(), 0);
        grid.restore_pie_snapshot();
        assert_eq!(grid.state_hash(), pre_pie);
    }
}
