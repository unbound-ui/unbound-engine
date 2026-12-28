use std::collections::BTreeMap;
use std::fmt;

use unbound_engine_core::{Blake3Hasher, PieParticipant};

pub const IK_HAND_PLACEMENT_HASH_DOMAIN: &[u8] =
    b"unbound.animation.ik_hand_placement_reach_governor.v1";

pub const IK_HAND_WEIGHT_BPS_SCALE: u16 = 10_000;
pub const MAX_ELBOW_ABDUCTION_CAP_MDEG: u32 = 180_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HandSide {
    Left,
    Right,
}

impl HandSide {
    pub const ALL: [Self; 2] = [Self::Left, Self::Right];

    #[inline]
    const fn discriminant(self) -> u32 {
        match self {
            Self::Left => 0,
            Self::Right => 1,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash)]
pub struct MillimeterVec3 {
    pub x_mm: i32,
    pub y_mm: i32,
    pub z_mm: i32,
}

impl MillimeterVec3 {
    pub const ZERO: Self = Self {
        x_mm: 0,
        y_mm: 0,
        z_mm: 0,
    };

    #[inline]
    #[must_use]
    pub const fn new(x_mm: i32, y_mm: i32, z_mm: i32) -> Self {
        Self { x_mm, y_mm, z_mm }
    }

    #[inline]
    #[must_use]
    pub fn distance_mm(self, other: Self) -> u32 {
        let dx = i128::from(self.x_mm) - i128::from(other.x_mm);
        let dy = i128::from(self.y_mm) - i128::from(other.y_mm);
        let dz = i128::from(self.z_mm) - i128::from(other.z_mm);
        let dist_sq = dx
            .unsigned_abs()
            .saturating_mul(dx.unsigned_abs())
            .saturating_add(dy.unsigned_abs().saturating_mul(dy.unsigned_abs()))
            .saturating_add(dz.unsigned_abs().saturating_mul(dz.unsigned_abs()));
        let dist = isqrt_u128(dist_sq);
        u32::try_from(dist).unwrap_or(u32::MAX)
    }

    #[must_use]
    fn project_to_radius(origin: Self, target: Self, target_radius_mm: u32) -> Self {
        let dx = i128::from(target.x_mm) - i128::from(origin.x_mm);
        let dy = i128::from(target.y_mm) - i128::from(origin.y_mm);
        let dz = i128::from(target.z_mm) - i128::from(origin.z_mm);
        let dist_sq = dx
            .unsigned_abs()
            .saturating_mul(dx.unsigned_abs())
            .saturating_add(dy.unsigned_abs().saturating_mul(dy.unsigned_abs()))
            .saturating_add(dz.unsigned_abs().saturating_mul(dz.unsigned_abs()));
        let dist = isqrt_u128(dist_sq);
        let radius = i128::from(target_radius_mm);

        if dist == 0 {
            let z = i128::from(origin.z_mm).saturating_add(radius);
            return Self {
                x_mm: origin.x_mm,
                y_mm: origin.y_mm,
                z_mm: clamp_i128_to_i32(z),
            };
        }

        let dist_i128 = i128::try_from(dist).unwrap_or(i128::MAX);
        let scaled_x = dx.saturating_mul(radius) / dist_i128;
        let scaled_y = dy.saturating_mul(radius) / dist_i128;
        let scaled_z = dz.saturating_mul(radius) / dist_i128;

        Self {
            x_mm: clamp_i128_to_i32(i128::from(origin.x_mm).saturating_add(scaled_x)),
            y_mm: clamp_i128_to_i32(i128::from(origin.y_mm).saturating_add(scaled_y)),
            z_mm: clamp_i128_to_i32(i128::from(origin.z_mm).saturating_add(scaled_z)),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HandReachState {
    Idle,
    Reaching,
    Locked,
    Releasing,
}

impl HandReachState {
    #[inline]
    const fn discriminant(self) -> u32 {
        match self {
            Self::Idle => 0,
            Self::Reaching => 1,
            Self::Locked => 2,
            Self::Releasing => 3,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HandReachClampReason {
    WithinReachShell,
    ClampedInnerShell,
    HyperextensionRetracted,
    ClampedOuterReach,
}

impl HandReachClampReason {
    #[inline]
    const fn discriminant(self) -> u32 {
        match self {
            Self::WithinReachShell => 0,
            Self::ClampedInnerShell => 1,
            Self::HyperextensionRetracted => 2,
            Self::ClampedOuterReach => 3,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HandReachConfig {
    pub min_reach_mm: u32,
    pub max_reach_mm: u32,
    pub hyperextension_limit_mm: u32,
    pub max_elbow_abduction_mdeg: u32,
    pub weight_fade_in_bps_per_tick: u16,
    pub weight_fade_out_bps_per_tick: u16,
    pub lock_weight_threshold_bps: u16,
    pub overreach_release_ticks: u16,
}

impl Default for HandReachConfig {
    fn default() -> Self {
        Self {
            min_reach_mm: 150,
            max_reach_mm: 720,
            hyperextension_limit_mm: 680,
            max_elbow_abduction_mdeg: 135_000,
            weight_fade_in_bps_per_tick: 2_500,
            weight_fade_out_bps_per_tick: 2_500,
            lock_weight_threshold_bps: IK_HAND_WEIGHT_BPS_SCALE,
            overreach_release_ticks: 3,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HandPlacementTarget {
    pub world_target_mm: MillimeterVec3,
    pub elbow_abduction_mdeg: u32,
    pub desired_weight_bps: u16,
}

impl HandPlacementTarget {
    #[inline]
    #[must_use]
    pub const fn new(
        world_target_mm: MillimeterVec3,
        elbow_abduction_mdeg: u32,
        desired_weight_bps: u16,
    ) -> Self {
        Self {
            world_target_mm,
            elbow_abduction_mdeg,
            desired_weight_bps,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HandPlacementStepOutput {
    pub hand: HandSide,
    pub state: HandReachState,
    pub effective_target_mm: MillimeterVec3,
    pub clamped_elbow_abduction_mdeg: u32,
    pub weight_bps: u16,
    pub raw_distance_mm: u32,
    pub clamped_distance_mm: u32,
    pub clamp_reason: HandReachClampReason,
    pub elbow_limit_clamped: bool,
    pub hyperextension_guarded: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandReachTickReport {
    pub tick_index: u64,
    pub hands: BTreeMap<HandSide, HandPlacementStepOutput>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IkHandPlacementError {
    InvalidConfig(&'static str),
    InvalidTarget(&'static str),
}

impl fmt::Display for IkHandPlacementError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(reason) => {
                write!(f, "IK 手部触达治理器配置非法: {reason}")
            }
            Self::InvalidTarget(reason) => {
                write!(f, "IK 手部放置目标非法: {reason}")
            }
        }
    }
}

impl std::error::Error for IkHandPlacementError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct HandSlotState {
    state: HandReachState,
    active_target: Option<HandPlacementTarget>,
    effective_target_mm: MillimeterVec3,
    clamped_elbow_abduction_mdeg: u32,
    weight_bps: u16,
    raw_distance_mm: u32,
    clamped_distance_mm: u32,
    clamp_reason: HandReachClampReason,
    elbow_limit_clamped: bool,
    hyperextension_guarded: bool,
    consecutive_overreach_ticks: u16,
}

impl HandSlotState {
    #[inline]
    const fn initial() -> Self {
        Self {
            state: HandReachState::Idle,
            active_target: None,
            effective_target_mm: MillimeterVec3::ZERO,
            clamped_elbow_abduction_mdeg: 0,
            weight_bps: 0,
            raw_distance_mm: 0,
            clamped_distance_mm: 0,
            clamp_reason: HandReachClampReason::WithinReachShell,
            elbow_limit_clamped: false,
            hyperextension_guarded: false,
            consecutive_overreach_ticks: 0,
        }
    }

    #[inline]
    const fn to_output(self, hand: HandSide) -> HandPlacementStepOutput {
        HandPlacementStepOutput {
            hand,
            state: self.state,
            effective_target_mm: self.effective_target_mm,
            clamped_elbow_abduction_mdeg: self.clamped_elbow_abduction_mdeg,
            weight_bps: self.weight_bps,
            raw_distance_mm: self.raw_distance_mm,
            clamped_distance_mm: self.clamped_distance_mm,
            clamp_reason: self.clamp_reason,
            elbow_limit_clamped: self.elbow_limit_clamped,
            hyperextension_guarded: self.hyperextension_guarded,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct GovernorRuntimeState {
    tick_index: u64,
    slots: BTreeMap<HandSide, HandSlotState>,
}

impl GovernorRuntimeState {
    fn initial() -> Self {
        let mut slots = BTreeMap::new();
        for hand in HandSide::ALL {
            slots.insert(hand, HandSlotState::initial());
        }
        Self {
            tick_index: 0,
            slots,
        }
    }
}

#[derive(Debug, Clone)]
pub struct IkHandPlacementReachGovernor {
    config: HandReachConfig,
    runtime: GovernorRuntimeState,
    pie_snapshot: Option<GovernorRuntimeState>,
}

impl IkHandPlacementReachGovernor {
    pub fn new(config: HandReachConfig) -> Result<Self, IkHandPlacementError> {
        validate_config(&config)?;
        Ok(Self {
            config,
            runtime: GovernorRuntimeState::initial(),
            pie_snapshot: None,
        })
    }

    #[must_use]
    pub fn config(&self) -> &HandReachConfig {
        &self.config
    }

    #[must_use]
    pub fn tick_index(&self) -> u64 {
        self.runtime.tick_index
    }

    pub fn set_hand_target(
        &mut self,
        hand: HandSide,
        target: HandPlacementTarget,
    ) -> Result<(), IkHandPlacementError> {
        validate_target(&target)?;
        let slot = self
            .runtime
            .slots
            .entry(hand)
            .or_insert_with(HandSlotState::initial);
        slot.active_target = Some(target);
        slot.consecutive_overreach_ticks = 0;

        if target.desired_weight_bps == 0 {
            slot.state = if slot.weight_bps > 0 {
                HandReachState::Releasing
            } else {
                HandReachState::Idle
            };
        } else if matches!(slot.state, HandReachState::Idle | HandReachState::Releasing) {
            slot.state = HandReachState::Reaching;
        }
        Ok(())
    }

    pub fn release_hand(&mut self, hand: HandSide) {
        let slot = self
            .runtime
            .slots
            .entry(hand)
            .or_insert_with(HandSlotState::initial);
        slot.active_target = None;
        slot.consecutive_overreach_ticks = 0;
        if slot.weight_bps > 0 {
            slot.state = HandReachState::Releasing;
        } else {
            slot.state = HandReachState::Idle;
        }
    }

    #[must_use]
    pub fn hand_output(&self, hand: HandSide) -> HandPlacementStepOutput {
        self.runtime
            .slots
            .get(&hand)
            .copied()
            .unwrap_or_else(HandSlotState::initial)
            .to_output(hand)
    }

    #[must_use]
    pub fn hand_state(&self, hand: HandSide) -> HandReachState {
        self.runtime
            .slots
            .get(&hand)
            .map_or(HandReachState::Idle, |slot| slot.state)
    }

    #[must_use]
    pub fn hand_weight_bps(&self, hand: HandSide) -> u16 {
        self.runtime
            .slots
            .get(&hand)
            .map_or(0, |slot| slot.weight_bps)
    }

    pub fn step(
        &mut self,
        left_shoulder_mm: MillimeterVec3,
        right_shoulder_mm: MillimeterVec3,
    ) -> HandReachTickReport {
        let mut shoulders = BTreeMap::new();
        shoulders.insert(HandSide::Left, left_shoulder_mm);
        shoulders.insert(HandSide::Right, right_shoulder_mm);
        self.step_with_shoulders(&shoulders)
    }

    pub fn step_with_shoulders(
        &mut self,
        shoulders: &BTreeMap<HandSide, MillimeterVec3>,
    ) -> HandReachTickReport {
        self.runtime.tick_index = self.runtime.tick_index.saturating_add(1);
        let mut outputs = BTreeMap::new();

        for hand in HandSide::ALL {
            let shoulder_mm = shoulders
                .get(&hand)
                .copied()
                .unwrap_or(MillimeterVec3::ZERO);
            let slot = self
                .runtime
                .slots
                .entry(hand)
                .or_insert_with(HandSlotState::initial);
            step_hand_slot(&self.config, shoulder_mm, slot);
            outputs.insert(hand, slot.to_output(hand));
        }

        HandReachTickReport {
            tick_index: self.runtime.tick_index,
            hands: outputs,
        }
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(IK_HAND_PLACEMENT_HASH_DOMAIN);
        hasher.write_u32(self.config.min_reach_mm);
        hasher.write_u32(self.config.max_reach_mm);
        hasher.write_u32(self.config.hyperextension_limit_mm);
        hasher.write_u32(self.config.max_elbow_abduction_mdeg);
        hasher.write_u32(u32::from(self.config.weight_fade_in_bps_per_tick));
        hasher.write_u32(u32::from(self.config.weight_fade_out_bps_per_tick));
        hasher.write_u32(u32::from(self.config.lock_weight_threshold_bps));
        hasher.write_u32(u32::from(self.config.overreach_release_ticks));
        hasher.write_u64(self.runtime.tick_index);
        hasher.write_u32(u32::try_from(self.runtime.slots.len()).unwrap_or(u32::MAX));

        for (hand, slot) in &self.runtime.slots {
            hasher.write_u32(hand.discriminant());
            hasher.write_u32(slot.state.discriminant());
            match slot.active_target {
                Some(target) => {
                    hasher.write_u32(1);
                    write_vec3(&mut hasher, target.world_target_mm);
                    hasher.write_u32(target.elbow_abduction_mdeg);
                    hasher.write_u32(u32::from(target.desired_weight_bps));
                }
                None => {
                    hasher.write_u32(0);
                }
            }
            write_vec3(&mut hasher, slot.effective_target_mm);
            hasher.write_u32(slot.clamped_elbow_abduction_mdeg);
            hasher.write_u32(u32::from(slot.weight_bps));
            hasher.write_u32(slot.raw_distance_mm);
            hasher.write_u32(slot.clamped_distance_mm);
            hasher.write_u32(slot.clamp_reason.discriminant());
            hasher.write_u32(u32::from(slot.elbow_limit_clamped));
            hasher.write_u32(u32::from(slot.hyperextension_guarded));
            hasher.write_u32(u32::from(slot.consecutive_overreach_ticks));
        }

        hasher.finalize()
    }

    pub fn reset_for_pie(&mut self) {
        self.runtime = GovernorRuntimeState::initial();
    }
}

impl PieParticipant for IkHandPlacementReachGovernor {
    fn participant_name(&self) -> &'static str {
        "ik_hand_placement_reach_governor"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(self.runtime.clone());
    }

    fn reset_pie_state(&mut self) {
        self.reset_for_pie();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.runtime = snapshot;
        } else {
            self.reset_for_pie();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

fn step_hand_slot(config: &HandReachConfig, shoulder_mm: MillimeterVec3, slot: &mut HandSlotState) {
    match slot.state {
        HandReachState::Idle => {
            slot.effective_target_mm = shoulder_mm;
            slot.clamped_elbow_abduction_mdeg = 0;
            slot.weight_bps = 0;
            slot.raw_distance_mm = 0;
            slot.clamped_distance_mm = 0;
            slot.clamp_reason = HandReachClampReason::WithinReachShell;
            slot.elbow_limit_clamped = false;
            slot.hyperextension_guarded = false;
            slot.consecutive_overreach_ticks = 0;
        }
        HandReachState::Releasing => {
            slot.weight_bps = slot
                .weight_bps
                .saturating_sub(config.weight_fade_out_bps_per_tick);
            if slot.weight_bps == 0 {
                *slot = HandSlotState::initial();
                slot.effective_target_mm = shoulder_mm;
            }
        }
        HandReachState::Reaching | HandReachState::Locked => {
            let Some(target) = slot.active_target else {
                slot.state = if slot.weight_bps > 0 {
                    HandReachState::Releasing
                } else {
                    HandReachState::Idle
                };
                if slot.state == HandReachState::Releasing {
                    step_hand_slot(config, shoulder_mm, slot);
                } else {
                    slot.effective_target_mm = shoulder_mm;
                }
                return;
            };

            let raw_dist = shoulder_mm.distance_mm(target.world_target_mm);
            slot.raw_distance_mm = raw_dist;

            if target.elbow_abduction_mdeg > config.max_elbow_abduction_mdeg {
                slot.clamped_elbow_abduction_mdeg = config.max_elbow_abduction_mdeg;
                slot.elbow_limit_clamped = true;
            } else {
                slot.clamped_elbow_abduction_mdeg = target.elbow_abduction_mdeg;
                slot.elbow_limit_clamped = false;
            }

            if raw_dist > config.max_reach_mm {
                slot.effective_target_mm = MillimeterVec3::project_to_radius(
                    shoulder_mm,
                    target.world_target_mm,
                    config.hyperextension_limit_mm,
                );
                slot.clamped_distance_mm = shoulder_mm.distance_mm(slot.effective_target_mm);
                slot.clamp_reason = HandReachClampReason::ClampedOuterReach;
                slot.hyperextension_guarded = true;
                slot.consecutive_overreach_ticks =
                    slot.consecutive_overreach_ticks.saturating_add(1);

                if slot.consecutive_overreach_ticks >= config.overreach_release_ticks {
                    slot.active_target = None;
                    slot.consecutive_overreach_ticks = 0;
                    slot.weight_bps = slot
                        .weight_bps
                        .saturating_sub(config.weight_fade_out_bps_per_tick);
                    slot.state = if slot.weight_bps == 0 {
                        HandReachState::Idle
                    } else {
                        HandReachState::Releasing
                    };
                    return;
                }
            } else if raw_dist > config.hyperextension_limit_mm {
                slot.effective_target_mm = MillimeterVec3::project_to_radius(
                    shoulder_mm,
                    target.world_target_mm,
                    config.hyperextension_limit_mm,
                );
                slot.clamped_distance_mm = shoulder_mm.distance_mm(slot.effective_target_mm);
                slot.clamp_reason = HandReachClampReason::HyperextensionRetracted;
                slot.hyperextension_guarded = true;
                slot.consecutive_overreach_ticks = 0;
            } else if raw_dist < config.min_reach_mm {
                slot.effective_target_mm = MillimeterVec3::project_to_radius(
                    shoulder_mm,
                    target.world_target_mm,
                    config.min_reach_mm,
                );
                slot.clamped_distance_mm = shoulder_mm.distance_mm(slot.effective_target_mm);
                slot.clamp_reason = HandReachClampReason::ClampedInnerShell;
                slot.hyperextension_guarded = false;
                slot.consecutive_overreach_ticks = 0;
            } else {
                slot.effective_target_mm = target.world_target_mm;
                slot.clamped_distance_mm = raw_dist;
                slot.clamp_reason = HandReachClampReason::WithinReachShell;
                slot.hyperextension_guarded = false;
                slot.consecutive_overreach_ticks = 0;
            }

            if slot.weight_bps < target.desired_weight_bps {
                slot.weight_bps = slot
                    .weight_bps
                    .saturating_add(config.weight_fade_in_bps_per_tick)
                    .min(target.desired_weight_bps);
            } else if slot.weight_bps > target.desired_weight_bps {
                slot.weight_bps = slot
                    .weight_bps
                    .saturating_sub(config.weight_fade_out_bps_per_tick)
                    .max(target.desired_weight_bps);
            }

            if target.desired_weight_bps == 0 && slot.weight_bps == 0 {
                slot.active_target = None;
                slot.state = HandReachState::Idle;
                return;
            }

            let lock_goal = config
                .lock_weight_threshold_bps
                .min(target.desired_weight_bps);
            if slot.weight_bps >= lock_goal && target.desired_weight_bps > 0 {
                slot.state = HandReachState::Locked;
            } else {
                slot.state = HandReachState::Reaching;
            }
        }
    }
}

fn validate_config(config: &HandReachConfig) -> Result<(), IkHandPlacementError> {
    if config.max_reach_mm == 0 {
        return Err(IkHandPlacementError::InvalidConfig(
            "max_reach_mm 必须大于 0",
        ));
    }
    if config.min_reach_mm >= config.max_reach_mm {
        return Err(IkHandPlacementError::InvalidConfig(
            "min_reach_mm 必须严格小于 max_reach_mm",
        ));
    }
    if config.hyperextension_limit_mm < config.min_reach_mm
        || config.hyperextension_limit_mm > config.max_reach_mm
    {
        return Err(IkHandPlacementError::InvalidConfig(
            "hyperextension_limit_mm 必须位于 [min_reach_mm, max_reach_mm] 区间内",
        ));
    }
    if config.max_elbow_abduction_mdeg == 0
        || config.max_elbow_abduction_mdeg > MAX_ELBOW_ABDUCTION_CAP_MDEG
    {
        return Err(IkHandPlacementError::InvalidConfig(
            "max_elbow_abduction_mdeg 必须位于 1..=180_000 毫度区间内",
        ));
    }
    if config.weight_fade_in_bps_per_tick == 0
        || config.weight_fade_in_bps_per_tick > IK_HAND_WEIGHT_BPS_SCALE
    {
        return Err(IkHandPlacementError::InvalidConfig(
            "weight_fade_in_bps_per_tick 必须位于 1..=10_000 bps 区间内",
        ));
    }
    if config.weight_fade_out_bps_per_tick == 0
        || config.weight_fade_out_bps_per_tick > IK_HAND_WEIGHT_BPS_SCALE
    {
        return Err(IkHandPlacementError::InvalidConfig(
            "weight_fade_out_bps_per_tick 必须位于 1..=10_000 bps 区间内",
        ));
    }
    if config.lock_weight_threshold_bps == 0
        || config.lock_weight_threshold_bps > IK_HAND_WEIGHT_BPS_SCALE
    {
        return Err(IkHandPlacementError::InvalidConfig(
            "lock_weight_threshold_bps 必须位于 1..=10_000 bps 区间内",
        ));
    }
    if config.overreach_release_ticks == 0 {
        return Err(IkHandPlacementError::InvalidConfig(
            "overreach_release_ticks 必须大于 0",
        ));
    }
    Ok(())
}

fn validate_target(target: &HandPlacementTarget) -> Result<(), IkHandPlacementError> {
    if target.desired_weight_bps > IK_HAND_WEIGHT_BPS_SCALE {
        return Err(IkHandPlacementError::InvalidTarget(
            "desired_weight_bps 不得超过 10_000 bps",
        ));
    }
    if target.elbow_abduction_mdeg > MAX_ELBOW_ABDUCTION_CAP_MDEG {
        return Err(IkHandPlacementError::InvalidTarget(
            "elbow_abduction_mdeg 不得超过 180_000 毫度",
        ));
    }
    Ok(())
}

#[inline]
fn write_vec3(hasher: &mut Blake3Hasher, v: MillimeterVec3) {
    hasher.write_i32(v.x_mm);
    hasher.write_i32(v.y_mm);
    hasher.write_i32(v.z_mm);
}

#[inline]
fn clamp_i128_to_i32(value: i128) -> i32 {
    if value > i128::from(i32::MAX) {
        i32::MAX
    } else if value < i128::from(i32::MIN) {
        i32::MIN
    } else {
        i32::try_from(value).unwrap_or(0)
    }
}

#[inline]
fn isqrt_u128(n: u128) -> u128 {
    if n < 2 {
        return n;
    }
    let shift = (128 - n.leading_zeros()).div_ceil(2);
    let mut x = 1_u128 << shift;
    loop {
        let next = (x + n / x) >> 1;
        if next >= x {
            return x;
        }
        x = next;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn 可达目标平滑淡入并进入锁定状态且肘部限位生效() {
        let cfg = HandReachConfig {
            min_reach_mm: 150,
            max_reach_mm: 720,
            hyperextension_limit_mm: 680,
            max_elbow_abduction_mdeg: 110_000,
            weight_fade_in_bps_per_tick: 5_000,
            weight_fade_out_bps_per_tick: 5_000,
            lock_weight_threshold_bps: 10_000,
            overreach_release_ticks: 2,
        };
        let mut gov = IkHandPlacementReachGovernor::new(cfg).unwrap();
        let left_shoulder = MillimeterVec3::new(-200, 1400, 0);
        let right_shoulder = MillimeterVec3::new(200, 1400, 0);

        gov.set_hand_target(
            HandSide::Left,
            HandPlacementTarget::new(
                MillimeterVec3::new(-200, 1400, 500),
                145_000,
                IK_HAND_WEIGHT_BPS_SCALE,
            ),
        )
        .unwrap();

        let r1 = gov.step(left_shoulder, right_shoulder);
        let left_1 = r1.hands[&HandSide::Left];
        assert_eq!(left_1.state, HandReachState::Reaching);
        assert_eq!(left_1.weight_bps, 5_000);
        assert_eq!(left_1.raw_distance_mm, 500);
        assert_eq!(left_1.clamped_distance_mm, 500);
        assert_eq!(left_1.clamp_reason, HandReachClampReason::WithinReachShell);
        assert_eq!(left_1.clamped_elbow_abduction_mdeg, 110_000);
        assert!(left_1.elbow_limit_clamped);
        assert!(!left_1.hyperextension_guarded);

        let r2 = gov.step(left_shoulder, right_shoulder);
        let left_2 = r2.hands[&HandSide::Left];
        assert_eq!(left_2.state, HandReachState::Locked);
        assert_eq!(left_2.weight_bps, IK_HAND_WEIGHT_BPS_SCALE);
        assert_eq!(
            left_2.effective_target_mm,
            MillimeterVec3::new(-200, 1400, 500)
        );
    }

    #[test]
    fn 超距钳制过伸回退并在连续超距后自动释放回空闲() {
        let cfg = HandReachConfig {
            min_reach_mm: 150,
            max_reach_mm: 700,
            hyperextension_limit_mm: 650,
            max_elbow_abduction_mdeg: 135_000,
            weight_fade_in_bps_per_tick: 5_000,
            weight_fade_out_bps_per_tick: 2_500,
            lock_weight_threshold_bps: 10_000,
            overreach_release_ticks: 2,
        };
        let mut gov = IkHandPlacementReachGovernor::new(cfg).unwrap();
        let origin = MillimeterVec3::ZERO;

        gov.set_hand_target(
            HandSide::Right,
            HandPlacementTarget::new(MillimeterVec3::new(0, 0, 680), 90_000, 10_000),
        )
        .unwrap();
        let rep_hyper = gov.step(origin, origin);
        let right_hyper = rep_hyper.hands[&HandSide::Right];
        assert_eq!(
            right_hyper.clamp_reason,
            HandReachClampReason::HyperextensionRetracted
        );
        assert!(right_hyper.hyperextension_guarded);
        assert_eq!(right_hyper.clamped_distance_mm, 650);
        assert_eq!(right_hyper.weight_bps, 5_000);

        gov.set_hand_target(
            HandSide::Right,
            HandPlacementTarget::new(MillimeterVec3::new(0, 0, 1200), 90_000, 10_000),
        )
        .unwrap();

        let rep_over_1 = gov.step(origin, origin);
        let right_over_1 = rep_over_1.hands[&HandSide::Right];
        assert_eq!(
            right_over_1.clamp_reason,
            HandReachClampReason::ClampedOuterReach
        );
        assert!(right_over_1.hyperextension_guarded);
        assert_eq!(right_over_1.clamped_distance_mm, 650);
        assert_eq!(right_over_1.state, HandReachState::Locked);
        assert_eq!(right_over_1.weight_bps, 10_000);

        let rep_over_2 = gov.step(origin, origin);
        let right_over_2 = rep_over_2.hands[&HandSide::Right];
        assert_eq!(right_over_2.state, HandReachState::Releasing);
        assert_eq!(right_over_2.weight_bps, 7_500);

        for _ in 0..3 {
            gov.step(origin, origin);
        }
        assert_eq!(gov.hand_state(HandSide::Right), HandReachState::Idle);
        assert_eq!(gov.hand_weight_bps(HandSide::Right), 0);
    }

    #[test]
    fn 左右手独立平滑权重与状态机互不干扰() {
        let cfg = HandReachConfig {
            weight_fade_in_bps_per_tick: 2_500,
            weight_fade_out_bps_per_tick: 5_000,
            ..HandReachConfig::default()
        };
        let mut gov = IkHandPlacementReachGovernor::new(cfg).unwrap();
        let left_shoulder = MillimeterVec3::new(-200, 1200, 0);
        let right_shoulder = MillimeterVec3::new(200, 1200, 0);

        gov.set_hand_target(
            HandSide::Left,
            HandPlacementTarget::new(MillimeterVec3::new(-200, 1200, 400), 60_000, 10_000),
        )
        .unwrap();
        gov.step(left_shoulder, right_shoulder);
        gov.step(left_shoulder, right_shoulder);

        gov.set_hand_target(
            HandSide::Right,
            HandPlacementTarget::new(MillimeterVec3::new(200, 1200, 450), 80_000, 7_500),
        )
        .unwrap();
        gov.release_hand(HandSide::Left);

        let rep = gov.step(left_shoulder, right_shoulder);
        assert_eq!(rep.hands[&HandSide::Left].state, HandReachState::Idle);
        assert_eq!(rep.hands[&HandSide::Left].weight_bps, 0);
        assert_eq!(rep.hands[&HandSide::Right].state, HandReachState::Reaching);
        assert_eq!(rep.hands[&HandSide::Right].weight_bps, 2_500);

        gov.step(left_shoulder, right_shoulder);
        let rep_done = gov.step(left_shoulder, right_shoulder);
        assert_eq!(
            rep_done.hands[&HandSide::Right].state,
            HandReachState::Locked
        );
        assert_eq!(rep_done.hands[&HandSide::Right].weight_bps, 7_500);
        assert_eq!(rep_done.hands[&HandSide::Left].state, HandReachState::Idle);
    }

    #[test]
    fn 确定性重放产出完全一致的状态哈希() {
        let run_once = || {
            let cfg = HandReachConfig::default();
            let mut gov = IkHandPlacementReachGovernor::new(cfg).unwrap();
            let l_sh = MillimeterVec3::new(-180, 1350, 0);
            let r_sh = MillimeterVec3::new(180, 1350, 0);

            gov.set_hand_target(
                HandSide::Left,
                HandPlacementTarget::new(MillimeterVec3::new(-180, 1350, 50), 40_000, 10_000),
            )
            .unwrap();
            gov.set_hand_target(
                HandSide::Right,
                HandPlacementTarget::new(MillimeterVec3::new(180, 1350, 900), 160_000, 8_000),
            )
            .unwrap();

            let mut hashes = Vec::new();
            for tick in 0..8 {
                if tick == 4 {
                    gov.release_hand(HandSide::Left);
                }
                gov.step(l_sh, r_sh);
                hashes.push(gov.state_hash());
            }
            hashes
        };

        assert_eq!(run_once(), run_once());
    }

    #[test]
    fn pie_快照复位与恢复零残留且配置非法时显式报错() {
        let invalid = HandReachConfig {
            min_reach_mm: 700,
            max_reach_mm: 600,
            ..HandReachConfig::default()
        };
        assert!(matches!(
            IkHandPlacementReachGovernor::new(invalid),
            Err(IkHandPlacementError::InvalidConfig(_))
        ));

        let cfg = HandReachConfig::default();
        let fresh_hash = IkHandPlacementReachGovernor::new(cfg).unwrap().state_hash();

        let mut gov = IkHandPlacementReachGovernor::new(cfg).unwrap();
        assert!(matches!(
            gov.set_hand_target(
                HandSide::Left,
                HandPlacementTarget::new(MillimeterVec3::ZERO, 50_000, 10_001),
            ),
            Err(IkHandPlacementError::InvalidTarget(_))
        ));

        gov.set_hand_target(
            HandSide::Left,
            HandPlacementTarget::new(MillimeterVec3::new(0, 0, 400), 75_000, 10_000),
        )
        .unwrap();
        gov.step(MillimeterVec3::ZERO, MillimeterVec3::ZERO);
        let mid_hash = PieParticipant::state_hash(&gov);
        assert_ne!(mid_hash, fresh_hash);

        gov.capture_pie_snapshot();
        gov.step(MillimeterVec3::ZERO, MillimeterVec3::ZERO);
        gov.step(MillimeterVec3::ZERO, MillimeterVec3::ZERO);
        assert_ne!(gov.state_hash(), mid_hash);

        gov.reset_pie_state();
        assert_eq!(gov.state_hash(), fresh_hash);
        assert_eq!(gov.tick_index(), 0);
        assert_eq!(gov.hand_state(HandSide::Left), HandReachState::Idle);

        gov.restore_pie_snapshot();
        assert_eq!(gov.participant_name(), "ik_hand_placement_reach_governor");
        assert_eq!(gov.state_hash(), mid_hash);
        assert_eq!(gov.tick_index(), 1);
    }
}
