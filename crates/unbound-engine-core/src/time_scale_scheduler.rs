use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;

use crate::hash::{Blake3Hasher, HashLayer, LayeredWorldHash, hash_to_hex};
use crate::pie::PieParticipant;
use crate::rng::DeterministicRng;

pub const NANOS_PER_SECOND: u64 = 1_000_000_000;

pub const SCALE_ONE_PPM: u32 = 1_000_000;

pub const MAX_TIME_SCALE_PPM: u32 = 64_000_000;

pub const MAX_SCHEDULER_SUBSTEPS_PER_FRAME: u32 = 1_024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TimeScaleGroup {
    World,
    Gameplay,
    Ui,
    Fx,
    Custom(u32),
}

impl TimeScaleGroup {
    pub const BUILTIN: [Self; 4] = [Self::World, Self::Gameplay, Self::Ui, Self::Fx];

    #[must_use]
    const fn hash_tag(self) -> (u32, u32) {
        match self {
            Self::World => (1, 0),
            Self::Gameplay => (2, 0),
            Self::Ui => (3, 0),
            Self::Fx => (4, 0),
            Self::Custom(slot) => (5, slot),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimeScaleRampCurve {
    Step,
    Linear,
    SmoothStep,
    EaseInQuad,
    EaseOutQuad,
}

impl TimeScaleRampCurve {
    #[must_use]
    const fn code(self) -> u32 {
        match self {
            Self::Step => 1,
            Self::Linear => 2,
            Self::SmoothStep => 3,
            Self::EaseInQuad => 4,
            Self::EaseOutQuad => 5,
        }
    }

    #[must_use]
    fn evaluate_ppm(self, elapsed_ticks: u64, duration_ticks: u64) -> u32 {
        if duration_ticks == 0 || elapsed_ticks >= duration_ticks {
            return SCALE_ONE_PPM;
        }
        if elapsed_ticks == 0 {
            return 0;
        }
        let scale = u128::from(SCALE_ONE_PPM);
        let t = (u128::from(elapsed_ticks) * scale) / u128::from(duration_ticks);
        let eased = match self {
            Self::Step => 0,
            Self::Linear => t,
            Self::SmoothStep => {
                let t2 = (t * t) / scale;
                let t3 = (t2 * t) / scale;
                (3 * t2).saturating_sub(2 * t3)
            }
            Self::EaseInQuad => (t * t) / scale,
            Self::EaseOutQuad => {
                let t2 = (t * t) / scale;
                (2 * t).saturating_sub(t2)
            }
        };
        u32::try_from(eased.min(scale)).unwrap_or(SCALE_ONE_PPM)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TimeScaleSchedulerError {
    InvalidFixedStepNs,
    InvalidMaxFrameDtNs,
    InvalidMaxSubstepsPerFrame,
    InvalidScalePpm {
        scale_ppm: u32,
        max_ppm: u32,
    },
    InvalidDurationTicks,
    GroupNotRegistered(TimeScaleGroup),
    CycleDetected {
        group: TimeScaleGroup,
        parent: TimeScaleGroup,
    },
    UnresolvedParent {
        group: TimeScaleGroup,
        parent: TimeScaleGroup,
    },
}

impl fmt::Display for TimeScaleSchedulerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidFixedStepNs => write!(f, "fixed_step_ns must be greater than 0"),
            Self::InvalidMaxFrameDtNs => {
                write!(f, "max_frame_dt_ns must be at least fixed_step_ns")
            }
            Self::InvalidMaxSubstepsPerFrame => write!(
                f,
                "max_substeps_per_frame must be within 1..={MAX_SCHEDULER_SUBSTEPS_PER_FRAME}"
            ),
            Self::InvalidScalePpm { scale_ppm, max_ppm } => {
                write!(f, "scale_ppm {scale_ppm} exceeds allowed maximum {max_ppm}")
            }
            Self::InvalidDurationTicks => write!(f, "duration_ticks must be greater than 0"),
            Self::GroupNotRegistered(group) => {
                write!(f, "time scale group {group:?} is not registered")
            }
            Self::CycleDetected { group, parent } => write!(
                f,
                "setting parent {parent:?} for group {group:?} creates a hierarchy cycle"
            ),
            Self::UnresolvedParent { group, parent } => write!(
                f,
                "parent {parent:?} referenced by group {group:?} is not registered"
            ),
        }
    }
}

impl Error for TimeScaleSchedulerError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimeScaleSchedulerConfig {
    fixed_step_ns: u64,
    max_frame_dt_ns: u64,
    max_substeps_per_frame: u32,
    discard_excess_accumulator: bool,
}

impl TimeScaleSchedulerConfig {
    pub fn new(
        fixed_step_ns: u64,
        max_frame_dt_ns: u64,
        max_substeps_per_frame: u32,
        discard_excess_accumulator: bool,
    ) -> Result<Self, TimeScaleSchedulerError> {
        if fixed_step_ns == 0 {
            return Err(TimeScaleSchedulerError::InvalidFixedStepNs);
        }
        if max_frame_dt_ns < fixed_step_ns {
            return Err(TimeScaleSchedulerError::InvalidMaxFrameDtNs);
        }
        if max_substeps_per_frame == 0 || max_substeps_per_frame > MAX_SCHEDULER_SUBSTEPS_PER_FRAME
        {
            return Err(TimeScaleSchedulerError::InvalidMaxSubstepsPerFrame);
        }
        Ok(Self {
            fixed_step_ns,
            max_frame_dt_ns,
            max_substeps_per_frame,
            discard_excess_accumulator,
        })
    }

    #[must_use]
    pub const fn fixed_step_ns(self) -> u64 {
        self.fixed_step_ns
    }

    #[must_use]
    pub const fn max_frame_dt_ns(self) -> u64 {
        self.max_frame_dt_ns
    }

    #[must_use]
    pub const fn max_substeps_per_frame(self) -> u32 {
        self.max_substeps_per_frame
    }

    #[must_use]
    pub const fn discard_excess_accumulator(self) -> bool {
        self.discard_excess_accumulator
    }

    fn write_hash(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.fixed_step_ns);
        hasher.write_u64(self.max_frame_dt_ns);
        hasher.write_u32(self.max_substeps_per_frame);
        hasher.write_bool(self.discard_excess_accumulator);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimeScaleRampRequest {
    target_scale_ppm: u32,
    duration_ticks: u64,
    curve: TimeScaleRampCurve,
}

impl TimeScaleRampRequest {
    pub fn new(
        target_scale_ppm: u32,
        duration_ticks: u64,
        curve: TimeScaleRampCurve,
    ) -> Result<Self, TimeScaleSchedulerError> {
        if target_scale_ppm > MAX_TIME_SCALE_PPM {
            return Err(TimeScaleSchedulerError::InvalidScalePpm {
                scale_ppm: target_scale_ppm,
                max_ppm: MAX_TIME_SCALE_PPM,
            });
        }
        if duration_ticks == 0 {
            return Err(TimeScaleSchedulerError::InvalidDurationTicks);
        }
        Ok(Self {
            target_scale_ppm,
            duration_ticks,
            curve,
        })
    }

    #[must_use]
    pub const fn target_scale_ppm(self) -> u32 {
        self.target_scale_ppm
    }

    #[must_use]
    pub const fn duration_ticks(self) -> u64 {
        self.duration_ticks
    }

    #[must_use]
    pub const fn curve(self) -> TimeScaleRampCurve {
        self.curve
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimeScaleHitstopRequest {
    duration_ticks: u64,
    min_scale_ppm: u32,
    curve: TimeScaleRampCurve,
}

impl TimeScaleHitstopRequest {
    pub fn new(
        duration_ticks: u64,
        min_scale_ppm: u32,
        curve: TimeScaleRampCurve,
    ) -> Result<Self, TimeScaleSchedulerError> {
        if duration_ticks == 0 {
            return Err(TimeScaleSchedulerError::InvalidDurationTicks);
        }
        if min_scale_ppm > SCALE_ONE_PPM {
            return Err(TimeScaleSchedulerError::InvalidScalePpm {
                scale_ppm: min_scale_ppm,
                max_ppm: SCALE_ONE_PPM,
            });
        }
        Ok(Self {
            duration_ticks,
            min_scale_ppm,
            curve,
        })
    }

    pub fn freeze(duration_ticks: u64) -> Result<Self, TimeScaleSchedulerError> {
        Self::new(duration_ticks, 0, TimeScaleRampCurve::Step)
    }

    #[must_use]
    pub const fn duration_ticks(self) -> u64 {
        self.duration_ticks
    }

    #[must_use]
    pub const fn min_scale_ppm(self) -> u32 {
        self.min_scale_ppm
    }

    #[must_use]
    pub const fn curve(self) -> TimeScaleRampCurve {
        self.curve
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RampState {
    start_scale_ppm: u32,
    target_scale_ppm: u32,
    duration_ticks: u64,
    elapsed_ticks: u64,
    curve: TimeScaleRampCurve,
}

impl RampState {
    const fn new(start_scale_ppm: u32, request: TimeScaleRampRequest) -> Self {
        Self {
            start_scale_ppm,
            target_scale_ppm: request.target_scale_ppm,
            duration_ticks: request.duration_ticks,
            elapsed_ticks: 0,
            curve: request.curve,
        }
    }

    fn advance_one_tick(&mut self) -> (u32, bool) {
        self.elapsed_ticks = self
            .elapsed_ticks
            .saturating_add(1)
            .min(self.duration_ticks);
        if self.elapsed_ticks >= self.duration_ticks {
            return (self.target_scale_ppm, true);
        }
        let eased_ppm = self
            .curve
            .evaluate_ppm(self.elapsed_ticks, self.duration_ticks);
        let value = interpolate_ppm(self.start_scale_ppm, self.target_scale_ppm, eased_ppm);
        (value, false)
    }

    fn write_hash(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u32(self.start_scale_ppm);
        hasher.write_u32(self.target_scale_ppm);
        hasher.write_u64(self.duration_ticks);
        hasher.write_u64(self.elapsed_ticks);
        hasher.write_u32(self.curve.code());
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct HitstopOverlayState {
    duration_ticks: u64,
    remaining_ticks: u64,
    min_scale_ppm: u32,
    curve: TimeScaleRampCurve,
}

impl HitstopOverlayState {
    const fn from_request(request: TimeScaleHitstopRequest) -> Self {
        Self {
            duration_ticks: request.duration_ticks,
            remaining_ticks: request.duration_ticks,
            min_scale_ppm: request.min_scale_ppm,
            curve: request.curve,
        }
    }

    fn merge(&mut self, incoming: TimeScaleHitstopRequest) {
        if incoming.duration_ticks >= self.remaining_ticks {
            self.duration_ticks = incoming.duration_ticks;
            self.remaining_ticks = incoming.duration_ticks;
            self.curve = incoming.curve;
        }
        if incoming.min_scale_ppm < self.min_scale_ppm {
            self.min_scale_ppm = incoming.min_scale_ppm;
        }
    }

    fn current_factor_ppm(&self) -> u32 {
        if self.remaining_ticks == 0 {
            return SCALE_ONE_PPM;
        }
        let elapsed_ticks = self.duration_ticks.saturating_sub(self.remaining_ticks);
        let eased_ppm = self.curve.evaluate_ppm(elapsed_ticks, self.duration_ticks);
        interpolate_ppm(self.min_scale_ppm, SCALE_ONE_PPM, eased_ppm)
    }

    fn advance_one_tick(&mut self) -> bool {
        self.remaining_ticks = self.remaining_ticks.saturating_sub(1);
        self.remaining_ticks == 0
    }

    fn write_hash(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.duration_ticks);
        hasher.write_u64(self.remaining_ticks);
        hasher.write_u32(self.min_scale_ppm);
        hasher.write_u32(self.curve.code());
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct GroupNodeState {
    parent: Option<TimeScaleGroup>,
    inherit_parent: bool,
    local_scale_ppm: u32,
    active_ramp: Option<RampState>,
    active_hitstop: Option<HitstopOverlayState>,
    accumulator_ns: u64,
    step_count: u64,
    sim_elapsed_ns: u64,
    clamped_frame_count: u64,
    discarded_ns_total: u64,
}

impl GroupNodeState {
    const fn new(
        parent: Option<TimeScaleGroup>,
        inherit_parent: bool,
        local_scale_ppm: u32,
    ) -> Self {
        Self {
            parent,
            inherit_parent,
            local_scale_ppm,
            active_ramp: None,
            active_hitstop: None,
            accumulator_ns: 0,
            step_count: 0,
            sim_elapsed_ns: 0,
            clamped_frame_count: 0,
            discarded_ns_total: 0,
        }
    }

    fn local_effective_ppm(&self) -> u32 {
        let hitstop_factor = self
            .active_hitstop
            .map_or(SCALE_ONE_PPM, |state| state.current_factor_ppm());
        mul_scale_ppm(self.local_scale_ppm, hitstop_factor)
    }

    fn write_hash(&self, hasher: &mut Blake3Hasher) {
        hasher.write_bool(self.parent.is_some());
        if let Some(parent) = self.parent {
            let (kind, slot) = parent.hash_tag();
            hasher.write_u32(kind);
            hasher.write_u32(slot);
        }
        hasher.write_bool(self.inherit_parent);
        hasher.write_u32(self.local_scale_ppm);

        hasher.write_bool(self.active_ramp.is_some());
        if let Some(ramp) = &self.active_ramp {
            ramp.write_hash(hasher);
        }

        hasher.write_bool(self.active_hitstop.is_some());
        if let Some(hitstop) = &self.active_hitstop {
            hitstop.write_hash(hasher);
        }

        hasher.write_u64(self.accumulator_ns);
        hasher.write_u64(self.step_count);
        hasher.write_u64(self.sim_elapsed_ns);
        hasher.write_u64(self.clamped_frame_count);
        hasher.write_u64(self.discarded_ns_total);
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TimeScaleGroupReport {
    pub group: TimeScaleGroup,
    pub local_scale_ppm: u32,
    pub effective_scale_ppm: u32,
    pub scaled_dt_ns: u64,
    pub steps: u32,
    pub accumulator_ns: u64,
    pub alpha_ppm: u32,
    pub alpha: f32,
    pub clamped_by_max_substeps: bool,
    pub discarded_ns: u64,
    pub total_steps: u64,
    pub sim_elapsed_ns: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct TimeScaleFrameReport {
    pub frame_index: u64,
    pub unscaled_dt_ns: u64,
    pub master_steps: u32,
    pub master_alpha_ppm: u32,
    pub master_alpha: f32,
    pub master_clamped_by_max_substeps: bool,
    pub master_discarded_ns: u64,
    pub groups: BTreeMap<TimeScaleGroup, TimeScaleGroupReport>,
    pub completed_ramps: BTreeSet<TimeScaleGroup>,
    pub completed_hitstops: BTreeSet<TimeScaleGroup>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimeScaleGroupSnapshot {
    pub group: TimeScaleGroup,
    pub parent: Option<TimeScaleGroup>,
    pub inherit_parent: bool,
    pub local_scale_ppm: u32,
    pub effective_scale_ppm: u32,
    pub accumulator_ns: u64,
    pub alpha_ppm: u32,
    pub step_count: u64,
    pub sim_elapsed_ns: u64,
    pub clamped_frame_count: u64,
    pub discarded_ns_total: u64,
    pub has_active_ramp: bool,
    pub hitstop_remaining_ticks: u64,
}

#[derive(Debug, Clone)]
struct SchedulerPieSnapshot {
    config: TimeScaleSchedulerConfig,
    frame_count: u64,
    master_tick_count: u64,
    master_accumulator_ns: u64,
    unscaled_elapsed_ns: u64,
    master_clamped_frame_count: u64,
    master_discarded_ns_total: u64,
    groups: BTreeMap<TimeScaleGroup, GroupNodeState>,
}

#[derive(Debug, Clone)]
pub struct TimeScaleScheduler {
    config: TimeScaleSchedulerConfig,
    frame_count: u64,
    master_tick_count: u64,
    master_accumulator_ns: u64,
    unscaled_elapsed_ns: u64,
    master_clamped_frame_count: u64,
    master_discarded_ns_total: u64,
    groups: BTreeMap<TimeScaleGroup, GroupNodeState>,
    pie_snapshot: Option<SchedulerPieSnapshot>,
}

impl PartialEq for TimeScaleScheduler {
    fn eq(&self, other: &Self) -> bool {
        self.config == other.config
            && self.frame_count == other.frame_count
            && self.master_tick_count == other.master_tick_count
            && self.master_accumulator_ns == other.master_accumulator_ns
            && self.unscaled_elapsed_ns == other.unscaled_elapsed_ns
            && self.master_clamped_frame_count == other.master_clamped_frame_count
            && self.master_discarded_ns_total == other.master_discarded_ns_total
            && self.groups == other.groups
    }
}

impl Eq for TimeScaleScheduler {}

impl TimeScaleScheduler {
    #[must_use]
    pub const fn new(config: TimeScaleSchedulerConfig) -> Self {
        Self {
            config,
            frame_count: 0,
            master_tick_count: 0,
            master_accumulator_ns: 0,
            unscaled_elapsed_ns: 0,
            master_clamped_frame_count: 0,
            master_discarded_ns_total: 0,
            groups: BTreeMap::new(),
            pie_snapshot: None,
        }
    }

    #[must_use]
    pub fn with_builtin_hierarchy(config: TimeScaleSchedulerConfig) -> Self {
        let mut scheduler = Self::new(config);
        scheduler.groups.insert(
            TimeScaleGroup::World,
            GroupNodeState::new(None, true, SCALE_ONE_PPM),
        );
        scheduler.groups.insert(
            TimeScaleGroup::Gameplay,
            GroupNodeState::new(Some(TimeScaleGroup::World), true, SCALE_ONE_PPM),
        );
        scheduler.groups.insert(
            TimeScaleGroup::Fx,
            GroupNodeState::new(Some(TimeScaleGroup::Gameplay), true, SCALE_ONE_PPM),
        );
        scheduler.groups.insert(
            TimeScaleGroup::Ui,
            GroupNodeState::new(None, false, SCALE_ONE_PPM),
        );
        scheduler
    }

    #[must_use]
    pub const fn config(&self) -> TimeScaleSchedulerConfig {
        self.config
    }

    pub fn set_config(&mut self, config: TimeScaleSchedulerConfig) {
        self.config = config;
    }

    #[must_use]
    pub const fn frame_count(&self) -> u64 {
        self.frame_count
    }

    #[must_use]
    pub const fn master_tick_count(&self) -> u64 {
        self.master_tick_count
    }

    #[must_use]
    pub const fn master_accumulator_ns(&self) -> u64 {
        self.master_accumulator_ns
    }

    #[must_use]
    pub const fn unscaled_elapsed_ns(&self) -> u64 {
        self.unscaled_elapsed_ns
    }

    #[must_use]
    pub const fn master_clamped_frame_count(&self) -> u64 {
        self.master_clamped_frame_count
    }

    #[must_use]
    pub const fn master_discarded_ns_total(&self) -> u64 {
        self.master_discarded_ns_total
    }

    #[must_use]
    pub fn master_alpha_ppm(&self) -> u32 {
        compute_alpha_ppm(self.master_accumulator_ns, self.config.fixed_step_ns)
    }

    #[must_use]
    pub fn master_alpha(&self) -> f32 {
        ppm_to_alpha_f32(self.master_alpha_ppm())
    }

    #[must_use]
    pub fn group_count(&self) -> usize {
        self.groups.len()
    }

    #[must_use]
    pub fn contains_group(&self, group: TimeScaleGroup) -> bool {
        self.groups.contains_key(&group)
    }

    #[must_use]
    pub fn registered_groups(&self) -> Vec<TimeScaleGroup> {
        self.groups.keys().copied().collect()
    }

    pub fn register_group(
        &mut self,
        group: TimeScaleGroup,
        parent: Option<TimeScaleGroup>,
        local_scale_ppm: u32,
        inherit_parent: bool,
    ) -> Result<(), TimeScaleSchedulerError> {
        validate_scale_ppm(local_scale_ppm)?;
        if let Some(parent_group) = parent
            && self.would_create_cycle(group, parent_group)
        {
            return Err(TimeScaleSchedulerError::CycleDetected {
                group,
                parent: parent_group,
            });
        }
        self.groups.insert(
            group,
            GroupNodeState::new(parent, inherit_parent, local_scale_ppm),
        );
        Ok(())
    }

    pub fn set_group_parent(
        &mut self,
        group: TimeScaleGroup,
        parent: Option<TimeScaleGroup>,
    ) -> Result<(), TimeScaleSchedulerError> {
        if !self.groups.contains_key(&group) {
            return Err(TimeScaleSchedulerError::GroupNotRegistered(group));
        }
        if let Some(parent_group) = parent
            && self.would_create_cycle(group, parent_group)
        {
            return Err(TimeScaleSchedulerError::CycleDetected {
                group,
                parent: parent_group,
            });
        }
        if let Some(node) = self.groups.get_mut(&group) {
            node.parent = parent;
        }
        Ok(())
    }

    pub fn set_inherit_parent(
        &mut self,
        group: TimeScaleGroup,
        inherit_parent: bool,
    ) -> Result<(), TimeScaleSchedulerError> {
        let node = self
            .groups
            .get_mut(&group)
            .ok_or(TimeScaleSchedulerError::GroupNotRegistered(group))?;
        node.inherit_parent = inherit_parent;
        Ok(())
    }

    pub fn set_local_scale_ppm(
        &mut self,
        group: TimeScaleGroup,
        scale_ppm: u32,
    ) -> Result<(), TimeScaleSchedulerError> {
        validate_scale_ppm(scale_ppm)?;
        let node = self
            .groups
            .get_mut(&group)
            .ok_or(TimeScaleSchedulerError::GroupNotRegistered(group))?;
        node.local_scale_ppm = scale_ppm;
        node.active_ramp = None;
        Ok(())
    }

    pub fn start_ramp(
        &mut self,
        group: TimeScaleGroup,
        request: TimeScaleRampRequest,
    ) -> Result<(), TimeScaleSchedulerError> {
        let node = self
            .groups
            .get_mut(&group)
            .ok_or(TimeScaleSchedulerError::GroupNotRegistered(group))?;
        node.active_ramp = Some(RampState::new(node.local_scale_ppm, request));
        Ok(())
    }

    pub fn cancel_ramp(&mut self, group: TimeScaleGroup) -> Result<(), TimeScaleSchedulerError> {
        let node = self
            .groups
            .get_mut(&group)
            .ok_or(TimeScaleSchedulerError::GroupNotRegistered(group))?;
        node.active_ramp = None;
        Ok(())
    }

    pub fn trigger_hitstop(
        &mut self,
        group: TimeScaleGroup,
        request: TimeScaleHitstopRequest,
    ) -> Result<(), TimeScaleSchedulerError> {
        let node = self
            .groups
            .get_mut(&group)
            .ok_or(TimeScaleSchedulerError::GroupNotRegistered(group))?;
        match &mut node.active_hitstop {
            Some(existing) => existing.merge(request),
            None => node.active_hitstop = Some(HitstopOverlayState::from_request(request)),
        }
        Ok(())
    }

    pub fn clear_hitstop(&mut self, group: TimeScaleGroup) -> Result<(), TimeScaleSchedulerError> {
        let node = self
            .groups
            .get_mut(&group)
            .ok_or(TimeScaleSchedulerError::GroupNotRegistered(group))?;
        node.active_hitstop = None;
        Ok(())
    }

    pub fn validate_hierarchy(&self) -> Result<(), TimeScaleSchedulerError> {
        for (&group, node) in &self.groups {
            if let Some(parent) = node.parent {
                if !self.groups.contains_key(&parent) {
                    return Err(TimeScaleSchedulerError::UnresolvedParent { group, parent });
                }
                let mut visited = BTreeSet::new();
                visited.insert(group);
                let mut cursor = Some(parent);
                while let Some(curr) = cursor {
                    if !visited.insert(curr) {
                        return Err(TimeScaleSchedulerError::CycleDetected { group, parent });
                    }
                    cursor = self.groups.get(&curr).and_then(|entry| entry.parent);
                }
            }
        }
        Ok(())
    }

    pub fn local_scale_ppm(&self, group: TimeScaleGroup) -> Result<u32, TimeScaleSchedulerError> {
        self.groups
            .get(&group)
            .map(|node| node.local_scale_ppm)
            .ok_or(TimeScaleSchedulerError::GroupNotRegistered(group))
    }

    pub fn effective_scale_ppm(
        &self,
        group: TimeScaleGroup,
    ) -> Result<u32, TimeScaleSchedulerError> {
        let start = self
            .groups
            .get(&group)
            .ok_or(TimeScaleSchedulerError::GroupNotRegistered(group))?;
        let mut combined = start.local_effective_ppm();
        if !start.inherit_parent {
            return Ok(combined);
        }
        let mut visited = BTreeSet::new();
        visited.insert(group);
        let mut cursor = start.parent;
        while let Some(parent_group) = cursor {
            if !visited.insert(parent_group) {
                break;
            }
            let Some(parent_node) = self.groups.get(&parent_group) else {
                break;
            };
            combined = mul_scale_ppm(combined, parent_node.local_effective_ppm());
            if !parent_node.inherit_parent {
                break;
            }
            cursor = parent_node.parent;
        }
        Ok(combined)
    }

    pub fn effective_scale_f32(
        &self,
        group: TimeScaleGroup,
    ) -> Result<f32, TimeScaleSchedulerError> {
        let ppm = self.effective_scale_ppm(group)?;
        Ok(ppm_to_scale_f32(ppm))
    }

    pub fn group_alpha_ppm(&self, group: TimeScaleGroup) -> Result<u32, TimeScaleSchedulerError> {
        let node = self
            .groups
            .get(&group)
            .ok_or(TimeScaleSchedulerError::GroupNotRegistered(group))?;
        Ok(compute_alpha_ppm(
            node.accumulator_ns,
            self.config.fixed_step_ns,
        ))
    }

    pub fn group_alpha(&self, group: TimeScaleGroup) -> Result<f32, TimeScaleSchedulerError> {
        Ok(ppm_to_alpha_f32(self.group_alpha_ppm(group)?))
    }

    pub fn group_snapshot(
        &self,
        group: TimeScaleGroup,
    ) -> Result<TimeScaleGroupSnapshot, TimeScaleSchedulerError> {
        let node = self
            .groups
            .get(&group)
            .ok_or(TimeScaleSchedulerError::GroupNotRegistered(group))?;
        let effective = self.effective_scale_ppm(group)?;
        let alpha_ppm = compute_alpha_ppm(node.accumulator_ns, self.config.fixed_step_ns);
        Ok(TimeScaleGroupSnapshot {
            group,
            parent: node.parent,
            inherit_parent: node.inherit_parent,
            local_scale_ppm: node.local_scale_ppm,
            effective_scale_ppm: effective,
            accumulator_ns: node.accumulator_ns,
            alpha_ppm,
            step_count: node.step_count,
            sim_elapsed_ns: node.sim_elapsed_ns,
            clamped_frame_count: node.clamped_frame_count,
            discarded_ns_total: node.discarded_ns_total,
            has_active_ramp: node.active_ramp.is_some(),
            hitstop_remaining_ticks: node
                .active_hitstop
                .map_or(0, |hitstop| hitstop.remaining_ticks),
        })
    }

    pub fn advance_frame(&mut self, raw_frame_dt_ns: u64) -> TimeScaleFrameReport {
        let frame_dt_ns = raw_frame_dt_ns.min(self.config.max_frame_dt_ns);
        self.frame_count = self.frame_count.saturating_add(1);
        self.unscaled_elapsed_ns = self.unscaled_elapsed_ns.saturating_add(frame_dt_ns);

        let group_keys: Vec<TimeScaleGroup> = self.groups.keys().copied().collect();
        let mut effective_scales = BTreeMap::new();
        for &group in &group_keys {
            if let Ok(scale) = self.effective_scale_ppm(group) {
                effective_scales.insert(group, scale);
            }
        }

        let mut group_reports = BTreeMap::new();
        for &group in &group_keys {
            let effective_scale_ppm = effective_scales
                .get(&group)
                .copied()
                .unwrap_or(SCALE_ONE_PPM);
            if let Some(node) = self.groups.get_mut(&group) {
                let scaled_dt_ns = scale_ns_by_ppm(frame_dt_ns, effective_scale_ppm);
                let (steps, clamped, discarded_ns) = drain_accumulator_ns(
                    &mut node.accumulator_ns,
                    scaled_dt_ns,
                    self.config.fixed_step_ns,
                    self.config.max_substeps_per_frame,
                    self.config.discard_excess_accumulator,
                );
                node.step_count = node.step_count.saturating_add(u64::from(steps));
                node.sim_elapsed_ns = node
                    .sim_elapsed_ns
                    .saturating_add(u64::from(steps).saturating_mul(self.config.fixed_step_ns));
                if clamped {
                    node.clamped_frame_count = node.clamped_frame_count.saturating_add(1);
                    node.discarded_ns_total = node.discarded_ns_total.saturating_add(discarded_ns);
                }
                let alpha_ppm = compute_alpha_ppm(node.accumulator_ns, self.config.fixed_step_ns);
                group_reports.insert(
                    group,
                    TimeScaleGroupReport {
                        group,
                        local_scale_ppm: node.local_scale_ppm,
                        effective_scale_ppm,
                        scaled_dt_ns,
                        steps,
                        accumulator_ns: node.accumulator_ns,
                        alpha_ppm,
                        alpha: ppm_to_alpha_f32(alpha_ppm),
                        clamped_by_max_substeps: clamped,
                        discarded_ns,
                        total_steps: node.step_count,
                        sim_elapsed_ns: node.sim_elapsed_ns,
                    },
                );
            }
        }

        let (master_steps, master_clamped, master_discarded_ns) = drain_accumulator_ns(
            &mut self.master_accumulator_ns,
            frame_dt_ns,
            self.config.fixed_step_ns,
            self.config.max_substeps_per_frame,
            self.config.discard_excess_accumulator,
        );
        self.master_tick_count = self
            .master_tick_count
            .saturating_add(u64::from(master_steps));
        if master_clamped {
            self.master_clamped_frame_count = self.master_clamped_frame_count.saturating_add(1);
            self.master_discarded_ns_total = self
                .master_discarded_ns_total
                .saturating_add(master_discarded_ns);
        }

        let mut completed_ramps = BTreeSet::new();
        let mut completed_hitstops = BTreeSet::new();
        for _ in 0..master_steps {
            for (&group, node) in &mut self.groups {
                if let Some(mut ramp) = node.active_ramp {
                    let (next_scale, done) = ramp.advance_one_tick();
                    node.local_scale_ppm = next_scale;
                    if done {
                        node.active_ramp = None;
                        completed_ramps.insert(group);
                    } else {
                        node.active_ramp = Some(ramp);
                    }
                }
                if let Some(mut hitstop) = node.active_hitstop {
                    if hitstop.advance_one_tick() {
                        node.active_hitstop = None;
                        completed_hitstops.insert(group);
                    } else {
                        node.active_hitstop = Some(hitstop);
                    }
                }
            }
        }

        let master_alpha_ppm =
            compute_alpha_ppm(self.master_accumulator_ns, self.config.fixed_step_ns);
        TimeScaleFrameReport {
            frame_index: self.frame_count,
            unscaled_dt_ns: frame_dt_ns,
            master_steps,
            master_alpha_ppm,
            master_alpha: ppm_to_alpha_f32(master_alpha_ppm),
            master_clamped_by_max_substeps: master_clamped,
            master_discarded_ns,
            groups: group_reports,
            completed_ramps,
            completed_hitstops,
        }
    }

    pub fn step_fixed_ticks(&mut self, ticks: u64) -> Option<TimeScaleFrameReport> {
        let mut last = None;
        for _ in 0..ticks {
            last = Some(self.advance_frame(self.config.fixed_step_ns));
        }
        last
    }

    pub fn reset_runtime_counters(&mut self) {
        self.frame_count = 0;
        self.master_tick_count = 0;
        self.master_accumulator_ns = 0;
        self.unscaled_elapsed_ns = 0;
        self.master_clamped_frame_count = 0;
        self.master_discarded_ns_total = 0;
        for node in self.groups.values_mut() {
            node.active_ramp = None;
            node.active_hitstop = None;
            node.accumulator_ns = 0;
            node.step_count = 0;
            node.sim_elapsed_ns = 0;
            node.clamped_frame_count = 0;
            node.discarded_ns_total = 0;
        }
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        self.config.write_hash(&mut hasher);
        hasher.write_u64(self.frame_count);
        hasher.write_u64(self.master_tick_count);
        hasher.write_u64(self.master_accumulator_ns);
        hasher.write_u64(self.unscaled_elapsed_ns);
        hasher.write_u64(self.master_clamped_frame_count);
        hasher.write_u64(self.master_discarded_ns_total);
        hasher.write_u64(self.groups.len() as u64);
        for (&group, node) in &self.groups {
            let (kind, slot) = group.hash_tag();
            hasher.write_u32(kind);
            hasher.write_u32(slot);
            node.write_hash(&mut hasher);
        }
        hasher.finalize()
    }

    #[must_use]
    pub fn state_hash_hex(&self) -> String {
        hash_to_hex(&self.state_hash())
    }

    #[must_use]
    pub fn state_hash_with_rng(&self, rng: &DeterministicRng) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_u64(rng.state());
        hasher.write_bytes(&self.state_hash());
        hasher.finalize()
    }

    #[must_use]
    pub fn layered_world_hash(&self) -> LayeredWorldHash {
        LayeredWorldHash::default().with_layer(HashLayer::RngClock, self.state_hash())
    }

    #[must_use]
    pub fn apply_to_layered_world_hash(&self, base: LayeredWorldHash) -> LayeredWorldHash {
        base.with_layer(HashLayer::RngClock, self.state_hash())
    }

    fn would_create_cycle(&self, group: TimeScaleGroup, candidate_parent: TimeScaleGroup) -> bool {
        if group == candidate_parent {
            return true;
        }
        let mut visited = BTreeSet::new();
        visited.insert(group);
        let mut cursor = Some(candidate_parent);
        while let Some(curr) = cursor {
            if !visited.insert(curr) {
                return true;
            }
            cursor = self.groups.get(&curr).and_then(|node| node.parent);
        }
        false
    }
}

impl PieParticipant for TimeScaleScheduler {
    fn participant_name(&self) -> &'static str {
        "time_scale_scheduler"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(SchedulerPieSnapshot {
            config: self.config,
            frame_count: self.frame_count,
            master_tick_count: self.master_tick_count,
            master_accumulator_ns: self.master_accumulator_ns,
            unscaled_elapsed_ns: self.unscaled_elapsed_ns,
            master_clamped_frame_count: self.master_clamped_frame_count,
            master_discarded_ns_total: self.master_discarded_ns_total,
            groups: self.groups.clone(),
        });
    }

    fn reset_pie_state(&mut self) {
        self.reset_runtime_counters();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(saved) = self.pie_snapshot.take() {
            self.config = saved.config;
            self.frame_count = saved.frame_count;
            self.master_tick_count = saved.master_tick_count;
            self.master_accumulator_ns = saved.master_accumulator_ns;
            self.unscaled_elapsed_ns = saved.unscaled_elapsed_ns;
            self.master_clamped_frame_count = saved.master_clamped_frame_count;
            self.master_discarded_ns_total = saved.master_discarded_ns_total;
            self.groups = saved.groups;
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

fn validate_scale_ppm(scale_ppm: u32) -> Result<(), TimeScaleSchedulerError> {
    if scale_ppm > MAX_TIME_SCALE_PPM {
        return Err(TimeScaleSchedulerError::InvalidScalePpm {
            scale_ppm,
            max_ppm: MAX_TIME_SCALE_PPM,
        });
    }
    Ok(())
}

#[inline]
fn mul_scale_ppm(lhs_ppm: u32, rhs_ppm: u32) -> u32 {
    let product = (u128::from(lhs_ppm) * u128::from(rhs_ppm)) / u128::from(SCALE_ONE_PPM);
    let clamped = product.min(u128::from(MAX_TIME_SCALE_PPM));
    u32::try_from(clamped).unwrap_or(MAX_TIME_SCALE_PPM)
}

#[inline]
fn interpolate_ppm(start_ppm: u32, target_ppm: u32, eased_ppm: u32) -> u32 {
    let scale = u128::from(SCALE_ONE_PPM);
    if target_ppm >= start_ppm {
        let delta = u128::from(target_ppm - start_ppm);
        let step = (delta * u128::from(eased_ppm)) / scale;
        let value = u128::from(start_ppm) + step;
        u32::try_from(value.min(u128::from(MAX_TIME_SCALE_PPM))).unwrap_or(MAX_TIME_SCALE_PPM)
    } else {
        let delta = u128::from(start_ppm - target_ppm);
        let step = (delta * u128::from(eased_ppm)) / scale;
        let value = u128::from(start_ppm).saturating_sub(step);
        u32::try_from(value).unwrap_or(0)
    }
}

#[inline]
fn scale_ns_by_ppm(dt_ns: u64, scale_ppm: u32) -> u64 {
    let scaled = (u128::from(dt_ns) * u128::from(scale_ppm)) / u128::from(SCALE_ONE_PPM);
    u64::try_from(scaled).unwrap_or(u64::MAX)
}

#[inline]
fn compute_alpha_ppm(accumulator_ns: u64, fixed_step_ns: u64) -> u32 {
    if fixed_step_ns == 0 {
        return 0;
    }
    let ratio =
        (u128::from(accumulator_ns) * u128::from(SCALE_ONE_PPM)) / u128::from(fixed_step_ns);
    u32::try_from(ratio.min(u128::from(SCALE_ONE_PPM))).unwrap_or(SCALE_ONE_PPM)
}

#[inline]
fn ppm_to_alpha_f32(alpha_ppm: u32) -> f32 {
    let clamped = alpha_ppm.min(SCALE_ONE_PPM);
    if clamped == 0 {
        0.0
    } else {
        (f64::from(clamped) / f64::from(SCALE_ONE_PPM)) as f32
    }
}

#[inline]
fn ppm_to_scale_f32(scale_ppm: u32) -> f32 {
    if scale_ppm == 0 {
        0.0
    } else {
        (f64::from(scale_ppm) / f64::from(SCALE_ONE_PPM)) as f32
    }
}

fn drain_accumulator_ns(
    accumulator_ns: &mut u64,
    incoming_ns: u64,
    fixed_step_ns: u64,
    max_substeps_per_frame: u32,
    discard_excess_accumulator: bool,
) -> (u32, bool, u64) {
    *accumulator_ns = accumulator_ns.saturating_add(incoming_ns);

    let mut steps = 0_u32;
    while *accumulator_ns >= fixed_step_ns && steps < max_substeps_per_frame {
        *accumulator_ns -= fixed_step_ns;
        steps = steps.saturating_add(1);
    }

    if steps >= max_substeps_per_frame && *accumulator_ns >= fixed_step_ns {
        let discarded = if discard_excess_accumulator {
            let excess = *accumulator_ns;
            *accumulator_ns = 0;
            excess
        } else {
            let kept = *accumulator_ns % fixed_step_ns;
            let excess = *accumulator_ns - kept;
            *accumulator_ns = kept;
            excess
        };
        (steps, true, discarded)
    } else {
        (steps, false, 0)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        MAX_SCHEDULER_SUBSTEPS_PER_FRAME, MAX_TIME_SCALE_PPM, SCALE_ONE_PPM, TimeScaleGroup,
        TimeScaleHitstopRequest, TimeScaleRampCurve, TimeScaleRampRequest, TimeScaleScheduler,
        TimeScaleSchedulerConfig, TimeScaleSchedulerError,
    };
    use crate::hash::HashLayer;
    use crate::pie::PieParticipant;

    #[test]
    fn config_and_request_validation_rejects_invalid_inputs() {
        assert_eq!(
            TimeScaleSchedulerConfig::new(0, 16_000_000, 4, true),
            Err(TimeScaleSchedulerError::InvalidFixedStepNs)
        );
        assert_eq!(
            TimeScaleSchedulerConfig::new(16_000_000, 8_000_000, 4, true),
            Err(TimeScaleSchedulerError::InvalidMaxFrameDtNs)
        );
        assert_eq!(
            TimeScaleSchedulerConfig::new(16_000_000, 64_000_000, 0, true),
            Err(TimeScaleSchedulerError::InvalidMaxSubstepsPerFrame)
        );
        assert_eq!(
            TimeScaleSchedulerConfig::new(
                16_000_000,
                64_000_000,
                MAX_SCHEDULER_SUBSTEPS_PER_FRAME + 1,
                true
            ),
            Err(TimeScaleSchedulerError::InvalidMaxSubstepsPerFrame)
        );
        assert_eq!(
            TimeScaleRampRequest::new(MAX_TIME_SCALE_PPM + 1, 10, TimeScaleRampCurve::Linear),
            Err(TimeScaleSchedulerError::InvalidScalePpm {
                scale_ppm: MAX_TIME_SCALE_PPM + 1,
                max_ppm: MAX_TIME_SCALE_PPM,
            })
        );
        assert_eq!(
            TimeScaleRampRequest::new(500_000, 0, TimeScaleRampCurve::Linear),
            Err(TimeScaleSchedulerError::InvalidDurationTicks)
        );
        assert_eq!(
            TimeScaleHitstopRequest::new(0, 0, TimeScaleRampCurve::Step),
            Err(TimeScaleSchedulerError::InvalidDurationTicks)
        );
        assert_eq!(
            TimeScaleHitstopRequest::new(5, SCALE_ONE_PPM + 1, TimeScaleRampCurve::Linear),
            Err(TimeScaleSchedulerError::InvalidScalePpm {
                scale_ppm: SCALE_ONE_PPM + 1,
                max_ppm: SCALE_ONE_PPM,
            })
        );
    }

    #[test]
    fn hierarchy_inheritance_and_cycle_detection_work_deterministically() {
        let cfg = TimeScaleSchedulerConfig::new(10_000_000, 100_000_000, 4, true).expect("cfg");
        let mut sched = TimeScaleScheduler::with_builtin_hierarchy(cfg);

        sched
            .set_local_scale_ppm(TimeScaleGroup::World, 500_000)
            .expect("world scale");
        sched
            .set_local_scale_ppm(TimeScaleGroup::Gameplay, 500_000)
            .expect("gameplay scale");
        sched
            .set_local_scale_ppm(TimeScaleGroup::Fx, 800_000)
            .expect("fx scale");

        assert_eq!(
            sched.effective_scale_ppm(TimeScaleGroup::World),
            Ok(500_000)
        );
        assert_eq!(
            sched.effective_scale_ppm(TimeScaleGroup::Gameplay),
            Ok(250_000)
        );
        assert_eq!(sched.effective_scale_ppm(TimeScaleGroup::Fx), Ok(200_000));
        assert_eq!(
            sched.effective_scale_ppm(TimeScaleGroup::Ui),
            Ok(SCALE_ONE_PPM)
        );

        assert_eq!(
            sched.set_group_parent(TimeScaleGroup::World, Some(TimeScaleGroup::Fx)),
            Err(TimeScaleSchedulerError::CycleDetected {
                group: TimeScaleGroup::World,
                parent: TimeScaleGroup::Fx,
            })
        );
        assert!(sched.validate_hierarchy().is_ok());
    }

    #[test]
    fn ramp_curves_step_deterministically_in_fixed_ticks() {
        let cfg = TimeScaleSchedulerConfig::new(10_000_000, 100_000_000, 8, true).expect("cfg");
        let mut sched = TimeScaleScheduler::with_builtin_hierarchy(cfg);

        sched
            .start_ramp(
                TimeScaleGroup::World,
                TimeScaleRampRequest::new(200_000, 10, TimeScaleRampCurve::SmoothStep)
                    .expect("ramp"),
            )
            .expect("start ramp");

        let mut samples = Vec::new();
        for _ in 0..10 {
            let report = sched.advance_frame(10_000_000);
            samples.push(
                sched
                    .local_scale_ppm(TimeScaleGroup::World)
                    .expect("world scale"),
            );
            if samples.len() == 10 {
                assert!(report.completed_ramps.contains(&TimeScaleGroup::World));
            }
        }

        assert_eq!(samples[4], 600_000);
        assert_eq!(samples[9], 200_000);
        for window in samples.windows(2) {
            assert!(window[0] >= window[1]);
        }
    }

    #[test]
    fn spiral_of_death_clamping_and_alpha_normalization() {
        let cfg = TimeScaleSchedulerConfig::new(10_000_000, 200_000_000, 3, true).expect("cfg");
        let mut sched = TimeScaleScheduler::with_builtin_hierarchy(cfg);

        let report = sched.advance_frame(100_000_000);
        assert_eq!(report.master_steps, 3);
        assert!(report.master_clamped_by_max_substeps);
        assert_eq!(report.master_discarded_ns, 70_000_000);
        assert_eq!(report.master_alpha_ppm, 0);
        assert_eq!(report.master_alpha, 0.0);

        let partial = sched.advance_frame(5_000_000);
        assert_eq!(partial.master_steps, 0);
        assert_eq!(partial.master_alpha_ppm, 500_000);
        assert!((partial.master_alpha - 0.5).abs() < 1e-6);
    }

    #[test]
    fn pie_roundtrip_and_layered_world_hash_are_bit_exact() {
        let cfg = TimeScaleSchedulerConfig::new(16_000_000, 160_000_000, 4, true).expect("cfg");
        let mut sched = TimeScaleScheduler::with_builtin_hierarchy(cfg);
        sched
            .set_local_scale_ppm(TimeScaleGroup::Gameplay, 750_000)
            .expect("scale");
        let before_hash = sched.state_hash();
        let before_layered = sched.layered_world_hash();
        assert!(before_layered.verify_world_hash());
        assert_eq!(before_layered.layer_hash(HashLayer::RngClock), before_hash);

        sched.capture_pie_snapshot();
        sched
            .trigger_hitstop(
                TimeScaleGroup::World,
                TimeScaleHitstopRequest::freeze(5).expect("hitstop"),
            )
            .expect("trigger");
        let _ = sched.step_fixed_ticks(20);
        assert_ne!(sched.state_hash(), before_hash);

        sched.reset_pie_state();
        sched.restore_pie_snapshot();
        assert_eq!(sched.state_hash(), before_hash);
        assert_eq!(sched.layered_world_hash(), before_layered);
    }
}
