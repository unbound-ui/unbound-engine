use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;

use unbound_engine_core::{Blake3Hasher, PieParticipant};

pub const ANALOG_DEADZONE_CALIBRATOR_HASH_DOMAIN: &str =
    "unbound.input.analog_deadzone_calibrator.v1";

pub const BPS_SCALE: u16 = 10_000;
pub const MAX_CURVE_KNOTS: usize = 16;
pub const MAX_DRIFT_SAMPLES: usize = 64;
pub const MAX_CALIBRATED_STICKS: usize = 128;
pub const DEFAULT_AXIS_FULL_SCALE: i32 = i16::MAX as i32;
pub const DEFAULT_DRIFT_MIN_SAMPLES: usize = 8;
pub const DEFAULT_DRIFT_STATIONARY_THRESHOLD: i32 = 2_048;

#[must_use]
pub const fn isqrt_u64(n: u64) -> u64 {
    if n < 2 {
        return n;
    }
    let mut bit: u64 = 1_u64 << 62;
    while bit > n {
        bit >>= 2;
    }
    let mut rem = n;
    let mut res = 0_u64;
    while bit != 0 {
        let candidate = res + bit;
        if rem >= candidate {
            rem -= candidate;
            res = (res >> 1) + bit;
        } else {
            res >>= 1;
        }
        bit >>= 2;
    }
    res
}

#[must_use]
const fn isqrt_u128(n: u128) -> u128 {
    if n < 2 {
        return n;
    }
    let mut bit: u128 = 1_u128 << 126;
    while bit > n {
        bit >>= 2;
    }
    let mut rem = n;
    let mut res = 0_u128;
    while bit != 0 {
        let candidate = res + bit;
        if rem >= candidate {
            rem -= candidate;
            res = (res >> 1) + bit;
        } else {
            res >>= 1;
        }
        bit >>= 2;
    }
    res
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StickCalibrationError {
    InvalidDeadzoneBounds {
        inner_bps: u16,
        outer_bps: u16,
    },
    AxialSnapOutOfRange {
        axial_snap_bps: u16,
    },
    EmptyCurveKnots,
    TooManyCurveKnots {
        count: usize,
        max: usize,
    },
    CurveKnotOutOfRange {
        index: usize,
        x_bps: u16,
        y_bps: u16,
    },
    NonMonotonicCurveKnots {
        index: usize,
        prev: (u16, u16),
        curr: (u16, u16),
    },
    StickCapacityExceeded {
        max: usize,
    },
    StickNotRegistered {
        device_id: u32,
        stick_id: u8,
    },
    InvalidFullScale {
        full_scale: i32,
    },
    InvalidDriftWindowConfig {
        capacity: usize,
        min_samples: usize,
        stationary_threshold: i32,
    },
}

impl fmt::Display for StickCalibrationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidDeadzoneBounds {
                inner_bps,
                outer_bps,
            } => write!(
                f,
                "invalid deadzone bounds: inner={inner_bps}, outer={outer_bps}, required inner < outer <= {BPS_SCALE}"
            ),
            Self::AxialSnapOutOfRange { axial_snap_bps } => {
                write!(f, "axial snap {axial_snap_bps} exceeds maximum {BPS_SCALE}")
            }
            Self::EmptyCurveKnots => {
                write!(f, "piecewise linear curve must have at least one knot")
            }
            Self::TooManyCurveKnots { count, max } => {
                write!(f, "piecewise linear curve has {count} knots, max is {max}")
            }
            Self::CurveKnotOutOfRange {
                index,
                x_bps,
                y_bps,
            } => write!(
                f,
                "curve knot {index} ({x_bps}, {y_bps}) exceeds maximum {BPS_SCALE}"
            ),
            Self::NonMonotonicCurveKnots { index, prev, curr } => write!(
                f,
                "curve knot {index} ({}, {}) is not strictly increasing in x or non-decreasing in y after ({}, {})",
                curr.0, curr.1, prev.0, prev.1
            ),
            Self::StickCapacityExceeded { max } => {
                write!(f, "calibrated stick capacity exceeded (max {max})")
            }
            Self::StickNotRegistered {
                device_id,
                stick_id,
            } => write!(
                f,
                "stick ({device_id}, {stick_id}) is not registered in calibrator"
            ),
            Self::InvalidFullScale { full_scale } => {
                write!(f, "axis full scale must be positive, got {full_scale}")
            }
            Self::InvalidDriftWindowConfig {
                capacity,
                min_samples,
                stationary_threshold,
            } => write!(
                f,
                "invalid drift window config: capacity={capacity}, min_samples={min_samples}, stationary_threshold={stationary_threshold}"
            ),
        }
    }
}

impl Error for StickCalibrationError {}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeadzoneShape {
    Radial,
    Axial,
    #[default]
    ScaledRadial,
}

impl DeadzoneShape {
    #[must_use]
    const fn tag(self) -> u8 {
        match self {
            Self::Radial => 0,
            Self::Axial => 1,
            Self::ScaledRadial => 2,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ResponseCurve {
    #[default]
    Linear,
    Quadratic,
    Cubic,
    PiecewiseLinear {
        knots: Vec<(u16, u16)>,
    },
}

impl ResponseCurve {
    pub fn validate(&self) -> Result<(), StickCalibrationError> {
        match self {
            Self::Linear | Self::Quadratic | Self::Cubic => Ok(()),
            Self::PiecewiseLinear { knots } => {
                if knots.is_empty() {
                    return Err(StickCalibrationError::EmptyCurveKnots);
                }
                if knots.len() > MAX_CURVE_KNOTS {
                    return Err(StickCalibrationError::TooManyCurveKnots {
                        count: knots.len(),
                        max: MAX_CURVE_KNOTS,
                    });
                }
                let mut prev: Option<(u16, u16)> = None;
                for (index, &(x_bps, y_bps)) in knots.iter().enumerate() {
                    if x_bps > BPS_SCALE || y_bps > BPS_SCALE {
                        return Err(StickCalibrationError::CurveKnotOutOfRange {
                            index,
                            x_bps,
                            y_bps,
                        });
                    }
                    if let Some(p) = prev
                        && (x_bps <= p.0 || y_bps < p.1)
                    {
                        return Err(StickCalibrationError::NonMonotonicCurveKnots {
                            index,
                            prev: p,
                            curr: (x_bps, y_bps),
                        });
                    }
                    prev = Some((x_bps, y_bps));
                }
                Ok(())
            }
        }
    }

    #[must_use]
    pub fn evaluate_bps(&self, input_bps: u16) -> u16 {
        let clamped = input_bps.min(BPS_SCALE);
        let t = u64::from(clamped);
        let scale = u64::from(BPS_SCALE);
        match self {
            Self::Linear => clamped,
            Self::Quadratic => ((t * t) / scale) as u16,
            Self::Cubic => ((t * t * t) / (scale * scale)) as u16,
            Self::PiecewiseLinear { knots } => evaluate_piecewise_linear(knots, clamped),
        }
    }

    fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        match self {
            Self::Linear => hasher.write_bytes(&[0]),
            Self::Quadratic => hasher.write_bytes(&[1]),
            Self::Cubic => hasher.write_bytes(&[2]),
            Self::PiecewiseLinear { knots } => {
                hasher.write_bytes(&[3]);
                hasher.write_u32(knots.len() as u32);
                for &(x, y) in knots {
                    hasher.write_u32(u32::from(x));
                    hasher.write_u32(u32::from(y));
                }
            }
        }
    }
}

#[must_use]
fn evaluate_piecewise_linear(knots: &[(u16, u16)], input_bps: u16) -> u16 {
    if knots.is_empty() {
        return input_bps.min(BPS_SCALE);
    }
    let first = (knots[0].0.min(BPS_SCALE), knots[0].1.min(BPS_SCALE));
    if input_bps <= first.0 {
        if first.0 == 0 {
            return first.1;
        }
        return interpolate_segment((0, 0), first, input_bps);
    }
    let mut prev = first;
    for &(raw_x, raw_y) in &knots[1..] {
        let curr = (raw_x.min(BPS_SCALE), raw_y.min(BPS_SCALE));
        if curr.0 <= prev.0 {
            continue;
        }
        if input_bps <= curr.0 {
            return interpolate_segment(prev, curr, input_bps);
        }
        prev = curr;
    }
    if prev.0 >= BPS_SCALE {
        return prev.1;
    }
    interpolate_segment(prev, (BPS_SCALE, BPS_SCALE), input_bps)
}

#[must_use]
fn interpolate_segment(p0: (u16, u16), p1: (u16, u16), x: u16) -> u16 {
    if p1.0 <= p0.0 {
        return p0.1.min(BPS_SCALE);
    }
    let dx = u64::from(p1.0 - p0.0);
    let dt = u64::from(x.saturating_sub(p0.0)).min(dx);
    if p1.1 >= p0.1 {
        let dy = u64::from(p1.1 - p0.1);
        let y = u64::from(p0.1) + (dt * dy) / dx;
        (y.min(u64::from(BPS_SCALE))) as u16
    } else {
        let dy = u64::from(p0.1 - p1.1);
        let y = u64::from(p0.1).saturating_sub((dt * dy) / dx);
        (y.min(u64::from(BPS_SCALE))) as u16
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StickCalibrationProfile {
    pub inner_deadzone_bps: u16,
    pub outer_deadzone_bps: u16,
    pub axial_snap_bps: u16,
    pub center_offset_x: i32,
    pub center_offset_y: i32,
    pub invert_x: bool,
    pub invert_y: bool,
    pub shape: DeadzoneShape,
    pub curve: ResponseCurve,
}

impl Default for StickCalibrationProfile {
    fn default() -> Self {
        Self {
            inner_deadzone_bps: 1_500,
            outer_deadzone_bps: 9_500,
            axial_snap_bps: 0,
            center_offset_x: 0,
            center_offset_y: 0,
            invert_x: false,
            invert_y: false,
            shape: DeadzoneShape::ScaledRadial,
            curve: ResponseCurve::Linear,
        }
    }
}

impl StickCalibrationProfile {
    pub fn validate(&self) -> Result<(), StickCalibrationError> {
        if self.inner_deadzone_bps >= self.outer_deadzone_bps || self.outer_deadzone_bps > BPS_SCALE
        {
            return Err(StickCalibrationError::InvalidDeadzoneBounds {
                inner_bps: self.inner_deadzone_bps,
                outer_bps: self.outer_deadzone_bps,
            });
        }
        if self.axial_snap_bps > BPS_SCALE {
            return Err(StickCalibrationError::AxialSnapOutOfRange {
                axial_snap_bps: self.axial_snap_bps,
            });
        }
        self.curve.validate()
    }

    fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u32(u32::from(self.inner_deadzone_bps));
        hasher.write_u32(u32::from(self.outer_deadzone_bps));
        hasher.write_u32(u32::from(self.axial_snap_bps));
        hasher.write_u32(self.center_offset_x as u32);
        hasher.write_u32(self.center_offset_y as u32);
        hasher.write_bytes(&[
            u8::from(self.invert_x),
            u8::from(self.invert_y),
            self.shape.tag(),
        ]);
        self.curve.write_blake3(hasher);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DriftWindow {
    samples: Vec<(i32, i32)>,
    capacity: usize,
    min_samples: usize,
    stationary_threshold: i32,
    estimated_offset_x: i32,
    estimated_offset_y: i32,
    total_accepted_samples: u64,
}

impl Default for DriftWindow {
    fn default() -> Self {
        Self {
            samples: Vec::new(),
            capacity: MAX_DRIFT_SAMPLES,
            min_samples: DEFAULT_DRIFT_MIN_SAMPLES,
            stationary_threshold: DEFAULT_DRIFT_STATIONARY_THRESHOLD,
            estimated_offset_x: 0,
            estimated_offset_y: 0,
            total_accepted_samples: 0,
        }
    }
}

impl DriftWindow {
    pub fn new(
        capacity: usize,
        min_samples: usize,
        stationary_threshold: i32,
    ) -> Result<Self, StickCalibrationError> {
        if capacity == 0
            || capacity > MAX_DRIFT_SAMPLES
            || min_samples == 0
            || min_samples > capacity
            || stationary_threshold < 0
        {
            return Err(StickCalibrationError::InvalidDriftWindowConfig {
                capacity,
                min_samples,
                stationary_threshold,
            });
        }
        Ok(Self {
            samples: Vec::with_capacity(capacity),
            capacity,
            min_samples,
            stationary_threshold,
            estimated_offset_x: 0,
            estimated_offset_y: 0,
            total_accepted_samples: 0,
        })
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.samples.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.samples.is_empty()
    }

    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.capacity
    }

    #[must_use]
    pub const fn min_samples(&self) -> usize {
        self.min_samples
    }

    #[must_use]
    pub const fn stationary_threshold(&self) -> i32 {
        self.stationary_threshold
    }

    #[must_use]
    pub fn is_ready(&self) -> bool {
        self.samples.len() >= self.min_samples
    }

    #[must_use]
    pub const fn estimated_offset(&self) -> (i32, i32) {
        (self.estimated_offset_x, self.estimated_offset_y)
    }

    #[must_use]
    pub const fn estimated_offset_x(&self) -> i32 {
        self.estimated_offset_x
    }

    #[must_use]
    pub const fn estimated_offset_y(&self) -> i32 {
        self.estimated_offset_y
    }

    #[must_use]
    pub const fn total_accepted_samples(&self) -> u64 {
        self.total_accepted_samples
    }

    #[must_use]
    pub fn samples(&self) -> &[(i32, i32)] {
        &self.samples
    }

    pub fn record_sample(
        &mut self,
        raw_x: i32,
        raw_y: i32,
        baseline_x: i32,
        baseline_y: i32,
    ) -> bool {
        let ref_x = if self.samples.is_empty() {
            i64::from(baseline_x)
        } else {
            i64::from(self.estimated_offset_x)
        };
        let ref_y = if self.samples.is_empty() {
            i64::from(baseline_y)
        } else {
            i64::from(self.estimated_offset_y)
        };
        let dx = (i64::from(raw_x) - ref_x).abs();
        let dy = (i64::from(raw_y) - ref_y).abs();
        let threshold = i64::from(self.stationary_threshold);
        if dx > threshold || dy > threshold {
            return false;
        }
        self.push_stationary_sample(raw_x, raw_y);
        true
    }

    pub fn push_stationary_sample(&mut self, raw_x: i32, raw_y: i32) {
        if self.samples.len() >= self.capacity {
            let excess = self.samples.len() - self.capacity + 1;
            self.samples.drain(0..excess);
        }
        self.samples.push((raw_x, raw_y));
        self.total_accepted_samples = self.total_accepted_samples.saturating_add(1);
        self.recompute_estimate();
    }

    pub fn clear(&mut self) {
        self.samples.clear();
        self.estimated_offset_x = 0;
        self.estimated_offset_y = 0;
        self.total_accepted_samples = 0;
    }

    fn recompute_estimate(&mut self) {
        if self.samples.is_empty() {
            self.estimated_offset_x = 0;
            self.estimated_offset_y = 0;
            return;
        }
        let mut xs: Vec<i32> = self.samples.iter().map(|&(x, _)| x).collect();
        let mut ys: Vec<i32> = self.samples.iter().map(|&(_, y)| y).collect();
        xs.sort_unstable();
        ys.sort_unstable();
        self.estimated_offset_x = integer_median_sorted(&xs);
        self.estimated_offset_y = integer_median_sorted(&ys);
    }

    fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u32(self.capacity as u32);
        hasher.write_u32(self.min_samples as u32);
        hasher.write_u32(self.stationary_threshold as u32);
        hasher.write_u32(self.estimated_offset_x as u32);
        hasher.write_u32(self.estimated_offset_y as u32);
        hasher.write_u64(self.total_accepted_samples);
        hasher.write_u32(self.samples.len() as u32);
        for &(x, y) in &self.samples {
            hasher.write_u32(x as u32);
            hasher.write_u32(y as u32);
        }
    }
}

#[must_use]
fn integer_median_sorted(sorted: &[i32]) -> i32 {
    let n = sorted.len();
    if n == 0 {
        return 0;
    }
    let mid = n / 2;
    if n % 2 == 1 {
        sorted[mid]
    } else {
        let sum = i64::from(sorted[mid - 1]) + i64::from(sorted[mid]);
        (sum / 2) as i32
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CalibratedStickOutput {
    pub x_bps: i32,
    pub y_bps: i32,
    pub magnitude_bps: u16,
    pub in_deadzone: bool,
    pub drift_corrected: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct StickSlot {
    profile: StickCalibrationProfile,
    drift: DriftWindow,
    drift_compensation_enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CalibratorPieSnapshot {
    slots: BTreeMap<(u32, u8), StickSlot>,
}

#[derive(Debug, Clone, Default)]
pub struct AnalogDeadzoneCalibrator {
    slots: BTreeMap<(u32, u8), StickSlot>,
    pie_snapshot: Option<CalibratorPieSnapshot>,
}

impl AnalogDeadzoneCalibrator {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn stick_count(&self) -> usize {
        self.slots.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }

    #[must_use]
    pub fn contains_stick(&self, device_id: u32, stick_id: u8) -> bool {
        self.slots.contains_key(&(device_id, stick_id))
    }

    pub fn register_stick(
        &mut self,
        device_id: u32,
        stick_id: u8,
        profile: StickCalibrationProfile,
    ) -> Result<(), StickCalibrationError> {
        profile.validate()?;
        let key = (device_id, stick_id);
        if !self.slots.contains_key(&key) && self.slots.len() >= MAX_CALIBRATED_STICKS {
            return Err(StickCalibrationError::StickCapacityExceeded {
                max: MAX_CALIBRATED_STICKS,
            });
        }
        self.slots.insert(
            key,
            StickSlot {
                profile,
                drift: DriftWindow::default(),
                drift_compensation_enabled: true,
            },
        );
        Ok(())
    }

    pub fn update_profile(
        &mut self,
        device_id: u32,
        stick_id: u8,
        profile: StickCalibrationProfile,
    ) -> Result<(), StickCalibrationError> {
        profile.validate()?;
        let slot = self.slots.get_mut(&(device_id, stick_id)).ok_or(
            StickCalibrationError::StickNotRegistered {
                device_id,
                stick_id,
            },
        )?;
        slot.profile = profile;
        Ok(())
    }

    pub fn configure_drift_window(
        &mut self,
        device_id: u32,
        stick_id: u8,
        drift_window: DriftWindow,
        enabled: bool,
    ) -> Result<(), StickCalibrationError> {
        let slot = self.slots.get_mut(&(device_id, stick_id)).ok_or(
            StickCalibrationError::StickNotRegistered {
                device_id,
                stick_id,
            },
        )?;
        slot.drift = drift_window;
        slot.drift_compensation_enabled = enabled;
        Ok(())
    }

    pub fn set_drift_compensation_enabled(
        &mut self,
        device_id: u32,
        stick_id: u8,
        enabled: bool,
    ) -> Result<(), StickCalibrationError> {
        let slot = self.slots.get_mut(&(device_id, stick_id)).ok_or(
            StickCalibrationError::StickNotRegistered {
                device_id,
                stick_id,
            },
        )?;
        slot.drift_compensation_enabled = enabled;
        Ok(())
    }

    pub fn remove_stick(&mut self, device_id: u32, stick_id: u8) -> bool {
        self.slots.remove(&(device_id, stick_id)).is_some()
    }

    #[must_use]
    pub fn profile(&self, device_id: u32, stick_id: u8) -> Option<&StickCalibrationProfile> {
        self.slots
            .get(&(device_id, stick_id))
            .map(|slot| &slot.profile)
    }

    #[must_use]
    pub fn drift_window(&self, device_id: u32, stick_id: u8) -> Option<&DriftWindow> {
        self.slots
            .get(&(device_id, stick_id))
            .map(|slot| &slot.drift)
    }

    pub fn record_drift_sample(
        &mut self,
        device_id: u32,
        stick_id: u8,
        raw_x: i32,
        raw_y: i32,
    ) -> Result<bool, StickCalibrationError> {
        let slot = self.slots.get_mut(&(device_id, stick_id)).ok_or(
            StickCalibrationError::StickNotRegistered {
                device_id,
                stick_id,
            },
        )?;
        Ok(slot.drift.record_sample(
            raw_x,
            raw_y,
            slot.profile.center_offset_x,
            slot.profile.center_offset_y,
        ))
    }

    pub fn push_stationary_drift_sample(
        &mut self,
        device_id: u32,
        stick_id: u8,
        raw_x: i32,
        raw_y: i32,
    ) -> Result<(), StickCalibrationError> {
        let slot = self.slots.get_mut(&(device_id, stick_id)).ok_or(
            StickCalibrationError::StickNotRegistered {
                device_id,
                stick_id,
            },
        )?;
        slot.drift.push_stationary_sample(raw_x, raw_y);
        Ok(())
    }

    pub fn calibrate_i16(
        &self,
        device_id: u32,
        stick_id: u8,
        raw_x: i16,
        raw_y: i16,
    ) -> Result<CalibratedStickOutput, StickCalibrationError> {
        self.calibrate_raw(
            device_id,
            stick_id,
            i32::from(raw_x),
            i32::from(raw_y),
            DEFAULT_AXIS_FULL_SCALE,
        )
    }

    pub fn calibrate_raw(
        &self,
        device_id: u32,
        stick_id: u8,
        raw_x: i32,
        raw_y: i32,
        full_scale: i32,
    ) -> Result<CalibratedStickOutput, StickCalibrationError> {
        if full_scale <= 0 {
            return Err(StickCalibrationError::InvalidFullScale { full_scale });
        }
        let slot = self.slots.get(&(device_id, stick_id)).ok_or(
            StickCalibrationError::StickNotRegistered {
                device_id,
                stick_id,
            },
        )?;
        Ok(evaluate_stick_slot(slot, raw_x, raw_y, full_scale))
    }

    pub fn calibrate_and_record_drift(
        &mut self,
        device_id: u32,
        stick_id: u8,
        raw_x: i32,
        raw_y: i32,
        full_scale: i32,
    ) -> Result<CalibratedStickOutput, StickCalibrationError> {
        if full_scale <= 0 {
            return Err(StickCalibrationError::InvalidFullScale { full_scale });
        }
        let slot = self.slots.get_mut(&(device_id, stick_id)).ok_or(
            StickCalibrationError::StickNotRegistered {
                device_id,
                stick_id,
            },
        )?;
        if slot.drift_compensation_enabled {
            let _ = slot.drift.record_sample(
                raw_x,
                raw_y,
                slot.profile.center_offset_x,
                slot.profile.center_offset_y,
            );
        }
        Ok(evaluate_stick_slot(slot, raw_x, raw_y, full_scale))
    }

    pub fn clear_all_drift_windows(&mut self) {
        for slot in self.slots.values_mut() {
            slot.drift.clear();
        }
    }

    pub fn reset_for_pie(&mut self) {
        self.clear_all_drift_windows();
    }

    pub fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u32(self.slots.len() as u32);
        for (&(device_id, stick_id), slot) in &self.slots {
            hasher.write_u32(device_id);
            hasher.write_bytes(&[stick_id, u8::from(slot.drift_compensation_enabled)]);
            slot.profile.write_blake3(hasher);
            slot.drift.write_blake3(hasher);
        }
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(ANALOG_DEADZONE_CALIBRATOR_HASH_DOMAIN.as_bytes());
        self.write_blake3(&mut hasher);
        hasher.finalize()
    }
}

impl PieParticipant for AnalogDeadzoneCalibrator {
    fn participant_name(&self) -> &'static str {
        "analog_deadzone_calibrator"
    }

    fn capture_pie_snapshot(&mut self) {
        let mut saved_slots = self.slots.clone();
        for slot in saved_slots.values_mut() {
            slot.drift.clear();
        }
        self.pie_snapshot = Some(CalibratorPieSnapshot { slots: saved_slots });
    }

    fn reset_pie_state(&mut self) {
        if let Some(ref snapshot) = self.pie_snapshot {
            self.slots = snapshot.slots.clone();
        }
        self.reset_for_pie();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.slots = snapshot.slots;
        }
        self.reset_for_pie();
    }

    fn state_hash(&self) -> [u8; 32] {
        AnalogDeadzoneCalibrator::state_hash(self)
    }
}

#[must_use]
fn evaluate_stick_slot(
    slot: &StickSlot,
    raw_x: i32,
    raw_y: i32,
    full_scale: i32,
) -> CalibratedStickOutput {
    let profile = &slot.profile;
    let drift_corrected = slot.drift_compensation_enabled && slot.drift.is_ready();

    let offset_x = if drift_corrected {
        i64::from(slot.drift.estimated_offset_x())
    } else {
        i64::from(profile.center_offset_x)
    };
    let offset_y = if drift_corrected {
        i64::from(slot.drift.estimated_offset_y())
    } else {
        i64::from(profile.center_offset_y)
    };

    let mut dx = i64::from(raw_x).saturating_sub(offset_x);
    let mut dy = i64::from(raw_y).saturating_sub(offset_y);
    if profile.invert_x {
        dx = dx.saturating_neg();
    }
    if profile.invert_y {
        dy = dy.saturating_neg();
    }

    let scale = i128::from(BPS_SCALE);
    let denom = i128::from(full_scale);
    let mut nx = (i128::from(dx) * scale) / denom;
    let mut ny = (i128::from(dy) * scale) / denom;

    let inner = i128::from(profile.inner_deadzone_bps);
    let outer = i128::from(profile.outer_deadzone_bps);
    let snap = i128::from(profile.axial_snap_bps);

    match profile.shape {
        DeadzoneShape::Axial => {
            let eff_inner = inner.max(snap).min(outer.saturating_sub(1));
            let ax = remap_axial_axis(nx, eff_inner, outer, &profile.curve);
            let ay = remap_axial_axis(ny, eff_inner, outer, &profile.curve);
            if ax == 0 && ay == 0 {
                return CalibratedStickOutput {
                    x_bps: 0,
                    y_bps: 0,
                    magnitude_bps: 0,
                    in_deadzone: true,
                    drift_corrected,
                };
            }
            let mag_sq = (ax.unsigned_abs() as u64) * (ax.unsigned_abs() as u64)
                + (ay.unsigned_abs() as u64) * (ay.unsigned_abs() as u64);
            let mag = isqrt_u64(mag_sq);
            let (out_x, out_y, out_mag) = if mag > u64::from(BPS_SCALE) && mag > 0 {
                let cx = (i64::from(ax) * i64::from(BPS_SCALE)) / (mag as i64);
                let cy = (i64::from(ay) * i64::from(BPS_SCALE)) / (mag as i64);
                let cx = cx.clamp(-i64::from(BPS_SCALE), i64::from(BPS_SCALE)) as i32;
                let cy = cy.clamp(-i64::from(BPS_SCALE), i64::from(BPS_SCALE)) as i32;
                let cm = isqrt_u64(
                    (cx.unsigned_abs() as u64) * (cx.unsigned_abs() as u64)
                        + (cy.unsigned_abs() as u64) * (cy.unsigned_abs() as u64),
                )
                .min(u64::from(BPS_SCALE)) as u16;
                (cx, cy, cm)
            } else {
                (ax, ay, (mag.min(u64::from(BPS_SCALE))) as u16)
            };
            CalibratedStickOutput {
                x_bps: out_x,
                y_bps: out_y,
                magnitude_bps: out_mag,
                in_deadzone: false,
                drift_corrected,
            }
        }
        DeadzoneShape::Radial | DeadzoneShape::ScaledRadial => {
            if snap > 0 {
                let abs_x = nx.abs();
                let abs_y = ny.abs();
                if abs_x <= snap && abs_y > snap {
                    nx = 0;
                } else if abs_y <= snap && abs_x > snap {
                    ny = 0;
                }
            }

            let abs_nx = nx.unsigned_abs();
            let abs_ny = ny.unsigned_abs();
            let mag_sq = abs_nx
                .saturating_mul(abs_nx)
                .saturating_add(abs_ny.saturating_mul(abs_ny));
            let mag = isqrt_u128(mag_sq);

            if mag == 0 || mag <= inner as u128 {
                return CalibratedStickOutput {
                    x_bps: 0,
                    y_bps: 0,
                    magnitude_bps: 0,
                    in_deadzone: true,
                    drift_corrected,
                };
            }

            let outer_u = outer as u128;
            let inner_u = inner as u128;
            let clamped_mag = mag.min(outer_u);

            let linear_bps = match profile.shape {
                DeadzoneShape::Radial => (clamped_mag * u128::from(BPS_SCALE))
                    .checked_div(outer_u)
                    .unwrap_or(0)
                    .min(u128::from(BPS_SCALE)) as u16,
                DeadzoneShape::ScaledRadial => {
                    let span = outer_u.saturating_sub(inner_u);
                    (clamped_mag.saturating_sub(inner_u) * u128::from(BPS_SCALE))
                        .checked_div(span)
                        .unwrap_or(0)
                        .min(u128::from(BPS_SCALE)) as u16
                }
                DeadzoneShape::Axial => 0,
            };

            let curved_bps = profile.curve.evaluate_bps(linear_bps);
            if curved_bps == 0 {
                return CalibratedStickOutput {
                    x_bps: 0,
                    y_bps: 0,
                    magnitude_bps: 0,
                    in_deadzone: true,
                    drift_corrected,
                };
            }

            let target_mag = i128::from(curved_bps);
            let mag_i = mag as i128;
            let out_x = ((nx * target_mag) / mag_i)
                .clamp(-i128::from(BPS_SCALE), i128::from(BPS_SCALE))
                as i32;
            let out_y = ((ny * target_mag) / mag_i)
                .clamp(-i128::from(BPS_SCALE), i128::from(BPS_SCALE))
                as i32;

            CalibratedStickOutput {
                x_bps: out_x,
                y_bps: out_y,
                magnitude_bps: curved_bps,
                in_deadzone: false,
                drift_corrected,
            }
        }
    }
}

#[must_use]
fn remap_axial_axis(v: i128, inner: i128, outer: i128, curve: &ResponseCurve) -> i32 {
    let abs_v = v.abs();
    if abs_v <= inner || outer <= inner {
        return 0;
    }
    let clamped = abs_v.min(outer);
    let span = outer - inner;
    let linear =
        (((clamped - inner) * i128::from(BPS_SCALE)) / span).clamp(0, i128::from(BPS_SCALE)) as u16;
    let curved = i32::from(curve.evaluate_bps(linear));
    if v < 0 { -curved } else { curved }
}
