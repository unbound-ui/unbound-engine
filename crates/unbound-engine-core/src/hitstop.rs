use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;

use crate::hash::Blake3Hasher;
use crate::pie::PieParticipant;
use crate::time::{MAX_TIME_SCALE, TimeScale};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TimeGroup {
    World,
    Player,
    Camera,
    Ui,
    Custom(u16),
}

impl TimeGroup {
    pub const BUILTIN: [Self; 4] = [Self::World, Self::Player, Self::Camera, Self::Ui];

    #[must_use]
    const fn hash_tag(self) -> (u32, u32) {
        match self {
            Self::World => (1, 0),
            Self::Player => (2, 0),
            Self::Camera => (3, 0),
            Self::Ui => (4, 0),
            Self::Custom(slot) => (5, slot as u32),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HitstopDecay {
    Step,
    Linear,
    EaseOutQuad,
}

impl HitstopDecay {
    #[must_use]
    const fn code(self) -> u32 {
        match self {
            Self::Step => 1,
            Self::Linear => 2,
            Self::EaseOutQuad => 3,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HitstopError {
    InvalidDuration,
    InvalidDelta,
    InvalidScale,
}

impl fmt::Display for HitstopError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidDuration => {
                write!(f, "hitstop duration must be finite and greater than 0")
            }
            Self::InvalidDelta => write!(f, "delta time must be finite and non-negative"),
            Self::InvalidScale => {
                write!(f, "hitstop scale must be finite and within [0.0, 1.0]")
            }
        }
    }
}

impl Error for HitstopError {}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct HitstopRequest {
    duration: f64,
    min_scale: f32,
    decay: HitstopDecay,
}

impl HitstopRequest {
    pub fn new(duration: f64, min_scale: f32, decay: HitstopDecay) -> Result<Self, HitstopError> {
        if !duration.is_finite() || duration <= 0.0 {
            return Err(HitstopError::InvalidDuration);
        }
        if !min_scale.is_finite() || !(0.0..=1.0).contains(&min_scale) {
            return Err(HitstopError::InvalidScale);
        }
        Ok(Self {
            duration: normalize_zero_f64(duration),
            min_scale: normalize_zero_f32(min_scale),
            decay,
        })
    }

    pub fn freeze(duration: f64) -> Result<Self, HitstopError> {
        Self::new(duration, 0.0, HitstopDecay::Step)
    }

    #[must_use]
    pub const fn duration(self) -> f64 {
        self.duration
    }

    #[must_use]
    pub const fn min_scale(self) -> f32 {
        self.min_scale
    }

    #[must_use]
    pub const fn decay(self) -> HitstopDecay {
        self.decay
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
struct HitstopState {
    duration: f64,
    remaining: f64,
    min_scale: f32,
    decay: HitstopDecay,
}

impl HitstopState {
    const fn from_request(request: HitstopRequest) -> Self {
        Self {
            duration: request.duration,
            remaining: request.duration,
            min_scale: request.min_scale,
            decay: request.decay,
        }
    }

    fn merge(&mut self, incoming: HitstopRequest) {
        if incoming.duration >= self.remaining {
            self.duration = incoming.duration;
            self.remaining = incoming.duration;
            self.decay = incoming.decay;
        }
        if incoming.min_scale < self.min_scale {
            self.min_scale = incoming.min_scale;
        }
    }

    fn current_factor(&self) -> f32 {
        if self.remaining <= 0.0 {
            return 1.0;
        }
        let progress = (1.0 - self.remaining / self.duration).clamp(0.0, 1.0) as f32;
        let factor = match self.decay {
            HitstopDecay::Step => self.min_scale,
            HitstopDecay::Linear => self.min_scale + (1.0 - self.min_scale) * progress,
            HitstopDecay::EaseOutQuad => {
                let inv = 1.0 - progress;
                let eased = 1.0 - inv * inv;
                self.min_scale + (1.0 - self.min_scale) * eased
            }
        };
        normalize_zero_f32(factor.clamp(0.0, 1.0))
    }

    fn advance(&mut self, dt: f64) -> bool {
        self.remaining = normalize_zero_f64((self.remaining - dt).max(0.0));
        self.remaining == 0.0
    }

    fn write_hash(&self, hasher: &mut Blake3Hasher) {
        hasher.write_f64(self.duration);
        hasher.write_f64(self.remaining);
        hasher.write_f32(self.min_scale);
        hasher.write_u32(self.decay.code());
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct TimeScaleStepReport {
    pub unscaled_dt: f64,
    pub global_effective_scale: f32,
    pub group_scaled_dt: BTreeMap<TimeGroup, f64>,
    pub active_hitstop_groups: BTreeSet<TimeGroup>,
    pub completed_hitstop_groups: BTreeSet<TimeGroup>,
    pub global_hitstop_completed: bool,
}

#[derive(Debug, Clone)]
struct LayeredTimeScaleSnapshot {
    global_scale: TimeScale,
    group_scales: BTreeMap<TimeGroup, TimeScale>,
    global_hitstop: Option<HitstopState>,
    group_hitstops: BTreeMap<TimeGroup, HitstopState>,
    global_exempt: BTreeSet<TimeGroup>,
}

#[derive(Debug, Clone)]
pub struct LayeredTimeScale {
    global_scale: TimeScale,
    group_scales: BTreeMap<TimeGroup, TimeScale>,
    global_hitstop: Option<HitstopState>,
    group_hitstops: BTreeMap<TimeGroup, HitstopState>,
    global_exempt: BTreeSet<TimeGroup>,
    pie_snapshot: Option<LayeredTimeScaleSnapshot>,
}

impl Default for LayeredTimeScale {
    fn default() -> Self {
        Self::new()
    }
}

impl PartialEq for LayeredTimeScale {
    fn eq(&self, other: &Self) -> bool {
        self.global_scale == other.global_scale
            && self.group_scales == other.group_scales
            && self.global_hitstop == other.global_hitstop
            && self.group_hitstops == other.group_hitstops
            && self.global_exempt == other.global_exempt
    }
}

impl LayeredTimeScale {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            global_scale: TimeScale::NORMAL,
            group_scales: BTreeMap::new(),
            global_hitstop: None,
            group_hitstops: BTreeMap::new(),
            global_exempt: BTreeSet::new(),
            pie_snapshot: None,
        }
    }

    pub fn set_global_scale(&mut self, scale: TimeScale) {
        self.global_scale = scale;
    }

    #[must_use]
    pub const fn global_scale(&self) -> TimeScale {
        self.global_scale
    }

    pub fn set_group_scale(&mut self, group: TimeGroup, scale: TimeScale) {
        self.group_scales.insert(group, scale);
    }

    #[must_use]
    pub fn group_scale(&self, group: TimeGroup) -> TimeScale {
        self.group_scales
            .get(&group)
            .copied()
            .unwrap_or(TimeScale::NORMAL)
    }

    pub fn clear_group_scale(&mut self, group: TimeGroup) {
        self.group_scales.remove(&group);
    }

    pub fn set_exempt_from_global(&mut self, group: TimeGroup, exempt: bool) {
        if exempt {
            self.global_exempt.insert(group);
        } else {
            self.global_exempt.remove(&group);
        }
    }

    #[must_use]
    pub fn is_exempt_from_global(&self, group: TimeGroup) -> bool {
        self.global_exempt.contains(&group)
    }

    pub fn trigger_global_hitstop(&mut self, request: HitstopRequest) {
        match &mut self.global_hitstop {
            Some(existing) => existing.merge(request),
            None => self.global_hitstop = Some(HitstopState::from_request(request)),
        }
    }

    pub fn trigger_group_hitstop(&mut self, group: TimeGroup, request: HitstopRequest) {
        self.group_hitstops
            .entry(group)
            .and_modify(|existing| existing.merge(request))
            .or_insert_with(|| HitstopState::from_request(request));
    }

    pub fn clear_hitstops(&mut self) {
        self.global_hitstop = None;
        self.group_hitstops.clear();
    }

    #[must_use]
    pub fn global_hitstop_remaining(&self) -> f64 {
        self.global_hitstop.map_or(0.0, |state| state.remaining)
    }

    #[must_use]
    pub fn group_hitstop_remaining(&self, group: TimeGroup) -> f64 {
        self.group_hitstops
            .get(&group)
            .map_or(0.0, |state| state.remaining)
    }

    #[must_use]
    pub fn is_in_hitstop(&self, group: TimeGroup) -> bool {
        let global_active = self.global_hitstop.is_some() && !self.is_exempt_from_global(group);
        global_active || self.group_hitstops.contains_key(&group)
    }

    #[must_use]
    pub fn global_effective_scale(&self) -> f32 {
        let hitstop_factor = self
            .global_hitstop
            .map_or(1.0, |state| state.current_factor());
        let combined = self.global_scale.get() * hitstop_factor;
        if combined.is_finite() {
            normalize_zero_f32(combined.clamp(0.0, MAX_TIME_SCALE))
        } else {
            0.0
        }
    }

    #[must_use]
    pub fn effective_scale(&self, group: TimeGroup) -> f32 {
        let group_base = self.group_scale(group).get();
        let group_hitstop_factor = self
            .group_hitstops
            .get(&group)
            .map_or(1.0, HitstopState::current_factor);
        let global_factor = if self.is_exempt_from_global(group) {
            1.0
        } else {
            self.global_effective_scale()
        };
        let combined = global_factor * group_base * group_hitstop_factor;
        if combined.is_finite() {
            normalize_zero_f32(combined.clamp(0.0, MAX_TIME_SCALE))
        } else {
            0.0
        }
    }

    pub fn scaled_dt(&self, group: TimeGroup, unscaled_dt: f64) -> Result<f64, HitstopError> {
        validate_non_negative_dt(unscaled_dt)?;
        let scaled = unscaled_dt * f64::from(self.effective_scale(group));
        if scaled.is_finite() {
            Ok(normalize_zero_f64(scaled.max(0.0)))
        } else {
            Err(HitstopError::InvalidDelta)
        }
    }

    pub fn tick(&mut self, unscaled_dt: f64) -> Result<TimeScaleStepReport, HitstopError> {
        validate_non_negative_dt(unscaled_dt)?;
        let global_effective_scale = self.global_effective_scale();

        let mut all_groups = BTreeSet::new();
        for group in TimeGroup::BUILTIN {
            all_groups.insert(group);
        }
        for &group in self.group_scales.keys() {
            all_groups.insert(group);
        }
        for &group in self.group_hitstops.keys() {
            all_groups.insert(group);
        }
        for &group in &self.global_exempt {
            all_groups.insert(group);
        }

        let mut group_scaled_dt = BTreeMap::new();
        let mut active_hitstop_groups = BTreeSet::new();
        for group in all_groups {
            let scaled = self.scaled_dt(group, unscaled_dt)?;
            group_scaled_dt.insert(group, scaled);
            if self.is_in_hitstop(group) {
                active_hitstop_groups.insert(group);
            }
        }

        let mut global_hitstop_completed = false;
        if unscaled_dt > 0.0
            && let Some(mut state) = self.global_hitstop
        {
            if state.advance(unscaled_dt) {
                self.global_hitstop = None;
                global_hitstop_completed = true;
            } else {
                self.global_hitstop = Some(state);
            }
        }

        let mut completed_hitstop_groups = BTreeSet::new();
        if unscaled_dt > 0.0 {
            for (&group, state) in &mut self.group_hitstops {
                if state.advance(unscaled_dt) {
                    completed_hitstop_groups.insert(group);
                }
            }
            for group in &completed_hitstop_groups {
                self.group_hitstops.remove(group);
            }
        }

        Ok(TimeScaleStepReport {
            unscaled_dt: normalize_zero_f64(unscaled_dt),
            global_effective_scale,
            group_scaled_dt,
            active_hitstop_groups,
            completed_hitstop_groups,
            global_hitstop_completed,
        })
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_f32(self.global_scale.get());

        hasher.write_u64(self.group_scales.len() as u64);
        for (&group, &scale) in &self.group_scales {
            let (kind, slot) = group.hash_tag();
            hasher.write_u32(kind);
            hasher.write_u32(slot);
            hasher.write_f32(scale.get());
        }

        hasher.write_bool(self.global_hitstop.is_some());
        if let Some(state) = &self.global_hitstop {
            state.write_hash(&mut hasher);
        }

        hasher.write_u64(self.group_hitstops.len() as u64);
        for (&group, state) in &self.group_hitstops {
            let (kind, slot) = group.hash_tag();
            hasher.write_u32(kind);
            hasher.write_u32(slot);
            state.write_hash(&mut hasher);
        }

        hasher.write_u64(self.global_exempt.len() as u64);
        for &group in &self.global_exempt {
            let (kind, slot) = group.hash_tag();
            hasher.write_u32(kind);
            hasher.write_u32(slot);
        }

        hasher.finalize()
    }
}

impl PieParticipant for LayeredTimeScale {
    fn participant_name(&self) -> &'static str {
        "layered_time_scale"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(LayeredTimeScaleSnapshot {
            global_scale: self.global_scale,
            group_scales: self.group_scales.clone(),
            global_hitstop: self.global_hitstop,
            group_hitstops: self.group_hitstops.clone(),
            global_exempt: self.global_exempt.clone(),
        });
    }

    fn reset_pie_state(&mut self) {
        self.global_scale = TimeScale::NORMAL;
        self.group_scales.clear();
        self.global_hitstop = None;
        self.group_hitstops.clear();
        self.global_exempt.clear();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(saved) = self.pie_snapshot.take() {
            self.global_scale = saved.global_scale;
            self.group_scales = saved.group_scales;
            self.global_hitstop = saved.global_hitstop;
            self.group_hitstops = saved.group_hitstops;
            self.global_exempt = saved.global_exempt;
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

fn validate_non_negative_dt(dt: f64) -> Result<(), HitstopError> {
    if dt.is_finite() && dt >= 0.0 {
        Ok(())
    } else {
        Err(HitstopError::InvalidDelta)
    }
}

#[inline]
fn normalize_zero_f32(value: f32) -> f32 {
    if value == 0.0 { 0.0 } else { value }
}

#[inline]
fn normalize_zero_f64(value: f64) -> f64 {
    if value == 0.0 { 0.0 } else { value }
}

#[cfg(test)]
mod tests {
    use super::{HitstopDecay, HitstopError, HitstopRequest, LayeredTimeScale, TimeGroup};
    use crate::pie::PieParticipant;
    use crate::time::TimeScale;

    #[test]
    fn layered_time_scale_handles_hitstop_exemption_and_linear_decay() {
        let mut clock = LayeredTimeScale::new();
        clock.set_exempt_from_global(TimeGroup::Ui, true);
        clock.set_group_scale(TimeGroup::Player, TimeScale::new(0.5));
        clock.trigger_global_hitstop(
            HitstopRequest::new(0.2, 0.0, HitstopDecay::Linear).expect("valid"),
        );

        let r1 = clock.tick(0.1).expect("tick 1");
        assert_eq!(r1.group_scaled_dt[&TimeGroup::World], 0.0);
        assert_eq!(r1.group_scaled_dt[&TimeGroup::Player], 0.0);
        assert!((r1.group_scaled_dt[&TimeGroup::Ui] - 0.1).abs() < 1e-12);
        assert!(!r1.global_hitstop_completed);

        let r2 = clock.tick(0.1).expect("tick 2");
        assert!((r2.global_effective_scale - 0.5).abs() < 1e-6);
        assert!((r2.group_scaled_dt[&TimeGroup::World] - 0.05).abs() < 1e-6);
        assert!((r2.group_scaled_dt[&TimeGroup::Player] - 0.025).abs() < 1e-6);
        assert!(r2.global_hitstop_completed);

        assert_eq!(clock.global_hitstop_remaining(), 0.0);
        assert!((clock.effective_scale(TimeGroup::World) - 1.0).abs() < 1e-6);
    }

    #[test]
    fn hitstop_validation_and_pie_roundtrip() {
        assert_eq!(
            HitstopRequest::freeze(0.0),
            Err(HitstopError::InvalidDuration)
        );
        assert_eq!(
            HitstopRequest::new(0.1, 1.5, HitstopDecay::Step),
            Err(HitstopError::InvalidScale)
        );

        let mut clock = LayeredTimeScale::new();
        clock.set_group_scale(TimeGroup::Camera, TimeScale::new(0.75));
        let base_hash = clock.state_hash();
        clock.capture_pie_snapshot();

        clock.trigger_group_hitstop(
            TimeGroup::World,
            HitstopRequest::freeze(0.15).expect("valid"),
        );
        let _ = clock.tick(0.05).expect("tick");
        assert_ne!(clock.state_hash(), base_hash);

        clock.reset_pie_state();
        clock.restore_pie_snapshot();
        assert_eq!(clock.state_hash(), base_hash);
        assert_eq!(clock.group_hitstop_remaining(TimeGroup::World), 0.0);
    }
}
