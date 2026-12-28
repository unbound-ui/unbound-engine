use std::collections::BTreeMap;

use unbound_engine_core::{Blake3Hasher, PieParticipant};

pub const LOOK_AT_AIM_HASH_DOMAIN: &[u8] = b"unbound.animation.look_at_aim_solver.v1";
pub const MAX_AIM_JOINTS: usize = 16;
pub const MAX_AIM_ENTITIES: usize = 256;
pub const MILLIDEG_HALF_TURN: i32 = 180_000;
pub const MILLIDEG_FULL_TURN: i32 = 360_000;
pub const WEIGHT_BPS_SCALE: u16 = 10_000;

#[must_use]
pub const fn normalize_angle_mdeg(angle_mdeg: i32) -> i32 {
    let mut rem = (angle_mdeg as i64) % (MILLIDEG_FULL_TURN as i64);
    if rem > MILLIDEG_HALF_TURN as i64 {
        rem -= MILLIDEG_FULL_TURN as i64;
    } else if rem < -(MILLIDEG_HALF_TURN as i64) {
        rem += MILLIDEG_FULL_TURN as i64;
    }
    rem as i32
}

#[must_use]
pub const fn angle_delta_mdeg(from_mdeg: i32, to_mdeg: i32) -> i32 {
    let diff = (to_mdeg as i64) - (from_mdeg as i64);
    let mut rem = diff % (MILLIDEG_FULL_TURN as i64);
    if rem > MILLIDEG_HALF_TURN as i64 {
        rem -= MILLIDEG_FULL_TURN as i64;
    } else if rem < -(MILLIDEG_HALF_TURN as i64) {
        rem += MILLIDEG_FULL_TURN as i64;
    }
    rem as i32
}

#[inline]
const fn safe_clamp_i32(value: i32, bound_a: i32, bound_b: i32) -> (i32, bool) {
    let (lo, hi) = if bound_a <= bound_b {
        (bound_a, bound_b)
    } else {
        (bound_b, bound_a)
    };
    if value < lo {
        (lo, true)
    } else if value > hi {
        (hi, true)
    } else {
        (value, false)
    }
}

#[inline]
const fn within_cone_mdeg(yaw_mdeg: i32, pitch_mdeg: i32, cone_mdeg: i32) -> bool {
    if cone_mdeg < 0 {
        return false;
    }
    let y = (yaw_mdeg as i64).unsigned_abs();
    let p = (pitch_mdeg as i64).unsigned_abs();
    let c = cone_mdeg as u64;
    y.saturating_mul(y).saturating_add(p.saturating_mul(p)) <= c.saturating_mul(c)
}

#[inline]
fn step_toward_i32(current: i32, target: i32, max_step: i64) -> i32 {
    if max_step <= 0 {
        return current;
    }
    let diff = i64::from(target) - i64::from(current);
    if diff.abs() <= max_step {
        target
    } else if diff > 0 {
        (i64::from(current) + max_step).clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32
    } else {
        (i64::from(current) - max_step).clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32
    }
}

#[inline]
fn compute_blend_delta_bps(dt_us: u32, duration_us: u32) -> u16 {
    if dt_us == 0 {
        return 0;
    }
    if duration_us == 0 {
        return WEIGHT_BPS_SCALE;
    }
    let num = u128::from(WEIGHT_BPS_SCALE).saturating_mul(u128::from(dt_us));
    let delta = num / u128::from(duration_us);
    if delta >= u128::from(WEIGHT_BPS_SCALE) {
        WEIGHT_BPS_SCALE
    } else {
        delta as u16
    }
}

#[inline]
fn compute_max_angle_step(max_speed_mdeg_per_sec: u32, dt_us: u32) -> i64 {
    if dt_us == 0 || max_speed_mdeg_per_sec == 0 {
        return 0;
    }
    let num = u128::from(max_speed_mdeg_per_sec).saturating_mul(u128::from(dt_us));
    let step = num / 1_000_000_u128;
    if step >= i32::MAX as u128 {
        i64::from(i32::MAX)
    } else {
        step as i64
    }
}

#[inline]
fn scale_i32_by_ratio(value: i32, num: u64, den: u64) -> i32 {
    if den == 0 || num == 0 || value == 0 {
        return 0;
    }
    let scaled = (i128::from(value) * i128::from(num)) / i128::from(den);
    scaled.clamp(i128::from(i32::MIN), i128::from(i32::MAX)) as i32
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AimJointConfig {
    pub joint_id: u32,
    pub weight_bps: u16,
    pub max_yaw_mdeg: i32,
    pub min_yaw_mdeg: i32,
    pub max_pitch_mdeg: i32,
    pub min_pitch_mdeg: i32,
    pub max_speed_mdeg_per_sec: u32,
}

impl AimJointConfig {
    #[must_use]
    pub const fn new(
        joint_id: u32,
        weight_bps: u16,
        min_yaw_mdeg: i32,
        max_yaw_mdeg: i32,
        min_pitch_mdeg: i32,
        max_pitch_mdeg: i32,
        max_speed_mdeg_per_sec: u32,
    ) -> Self {
        Self {
            joint_id,
            weight_bps,
            max_yaw_mdeg,
            min_yaw_mdeg,
            max_pitch_mdeg,
            min_pitch_mdeg,
            max_speed_mdeg_per_sec,
        }
    }

    #[must_use]
    pub const fn sanitized(self) -> Self {
        let (min_yaw, max_yaw) = if self.min_yaw_mdeg <= self.max_yaw_mdeg {
            (self.min_yaw_mdeg, self.max_yaw_mdeg)
        } else {
            (self.max_yaw_mdeg, self.min_yaw_mdeg)
        };
        let (min_pitch, max_pitch) = if self.min_pitch_mdeg <= self.max_pitch_mdeg {
            (self.min_pitch_mdeg, self.max_pitch_mdeg)
        } else {
            (self.max_pitch_mdeg, self.min_pitch_mdeg)
        };
        Self {
            joint_id: self.joint_id,
            weight_bps: self.weight_bps,
            max_yaw_mdeg: max_yaw,
            min_yaw_mdeg: min_yaw,
            max_pitch_mdeg: max_pitch,
            min_pitch_mdeg: min_pitch,
            max_speed_mdeg_per_sec: self.max_speed_mdeg_per_sec,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AimChainConfig {
    pub joints: Vec<AimJointConfig>,
    pub engage_cone_mdeg: i32,
    pub disengage_cone_mdeg: i32,
    pub blend_in_us: u32,
    pub blend_out_us: u32,
}

impl AimChainConfig {
    #[must_use]
    pub fn new(
        joints: Vec<AimJointConfig>,
        engage_cone_mdeg: i32,
        disengage_cone_mdeg: i32,
        blend_in_us: u32,
        blend_out_us: u32,
    ) -> Self {
        Self {
            joints,
            engage_cone_mdeg,
            disengage_cone_mdeg,
            blend_in_us,
            blend_out_us,
        }
    }

    #[must_use]
    pub fn sanitized(&self) -> Self {
        let (engage_clamped, _) = safe_clamp_i32(self.engage_cone_mdeg, 0, MILLIDEG_HALF_TURN);
        let (disengage_clamped, _) =
            safe_clamp_i32(self.disengage_cone_mdeg, 0, MILLIDEG_HALF_TURN);
        let disengage = if disengage_clamped < engage_clamped {
            engage_clamped
        } else {
            disengage_clamped
        };
        let joints = self
            .joints
            .iter()
            .take(MAX_AIM_JOINTS)
            .copied()
            .map(AimJointConfig::sanitized)
            .collect();
        Self {
            joints,
            engage_cone_mdeg: engage_clamped,
            disengage_cone_mdeg: disengage,
            blend_in_us: self.blend_in_us,
            blend_out_us: self.blend_out_us,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AimTargetRequest {
    pub target_yaw_mdeg: i32,
    pub target_pitch_mdeg: i32,
    pub active: bool,
    pub priority: u8,
}

impl AimTargetRequest {
    #[must_use]
    pub const fn new(
        target_yaw_mdeg: i32,
        target_pitch_mdeg: i32,
        active: bool,
        priority: u8,
    ) -> Self {
        Self {
            target_yaw_mdeg,
            target_pitch_mdeg,
            active,
            priority,
        }
    }

    #[must_use]
    pub const fn inactive() -> Self {
        Self {
            target_yaw_mdeg: 0,
            target_pitch_mdeg: 0,
            active: false,
            priority: 0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AimJointDelta {
    pub joint_id: u32,
    pub applied_yaw_mdeg: i32,
    pub applied_pitch_mdeg: i32,
    pub clamped: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AimJointState {
    pub joint_id: u32,
    pub current_yaw_mdeg: i32,
    pub current_pitch_mdeg: i32,
    pub clamped: bool,
}

impl AimJointState {
    #[must_use]
    const fn new(joint_id: u32) -> Self {
        Self {
            joint_id,
            current_yaw_mdeg: 0,
            current_pitch_mdeg: 0,
            clamped: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AimEntityState {
    pub config: AimChainConfig,
    pub engaged: bool,
    pub blend_weight_bps: u16,
    pub active_priority: u8,
    pub last_target_yaw_mdeg: i32,
    pub last_target_pitch_mdeg: i32,
    pub joints: Vec<AimJointState>,
}

impl AimEntityState {
    fn from_config(config: AimChainConfig) -> Self {
        let sanitized = config.sanitized();
        let joints = sanitized
            .joints
            .iter()
            .map(|j| AimJointState::new(j.joint_id))
            .collect();
        Self {
            config: sanitized,
            engaged: false,
            blend_weight_bps: 0,
            active_priority: 0,
            last_target_yaw_mdeg: 0,
            last_target_pitch_mdeg: 0,
            joints,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AimEntityOutput {
    pub entity_id: u64,
    pub engaged: bool,
    pub blend_weight_bps: u16,
    pub joints: Vec<AimJointDelta>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LookAtAimSnapshot {
    entities: BTreeMap<u64, AimEntityState>,
    tick_count: u64,
}

impl LookAtAimSnapshot {
    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        compute_state_hash(&self.entities, self.tick_count)
    }

    #[must_use]
    pub const fn tick_count(&self) -> u64 {
        self.tick_count
    }

    #[must_use]
    pub fn entity_count(&self) -> usize {
        self.entities.len()
    }
}

fn compute_state_hash(entities: &BTreeMap<u64, AimEntityState>, tick_count: u64) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(LOOK_AT_AIM_HASH_DOMAIN);
    hasher.write_u64(tick_count);
    hasher.write_u64(entities.len() as u64);
    for (&entity_id, state) in entities {
        hasher.write_u64(entity_id);
        hasher.write_bool(state.engaged);
        hasher.write_u32(u32::from(state.blend_weight_bps));
        hasher.write_u32(u32::from(state.active_priority));
        hasher.write_i32(state.last_target_yaw_mdeg);
        hasher.write_i32(state.last_target_pitch_mdeg);
        hasher.write_i32(state.config.engage_cone_mdeg);
        hasher.write_i32(state.config.disengage_cone_mdeg);
        hasher.write_u32(state.config.blend_in_us);
        hasher.write_u32(state.config.blend_out_us);
        hasher.write_u64(state.config.joints.len() as u64);
        for cfg in &state.config.joints {
            hasher.write_u32(cfg.joint_id);
            hasher.write_u32(u32::from(cfg.weight_bps));
            hasher.write_i32(cfg.max_yaw_mdeg);
            hasher.write_i32(cfg.min_yaw_mdeg);
            hasher.write_i32(cfg.max_pitch_mdeg);
            hasher.write_i32(cfg.min_pitch_mdeg);
            hasher.write_u32(cfg.max_speed_mdeg_per_sec);
        }
        hasher.write_u64(state.joints.len() as u64);
        for joint in &state.joints {
            hasher.write_u32(joint.joint_id);
            hasher.write_i32(joint.current_yaw_mdeg);
            hasher.write_i32(joint.current_pitch_mdeg);
            hasher.write_bool(joint.clamped);
        }
    }
    hasher.finalize()
}

#[must_use]
pub fn select_highest_priority_request(requests: &[AimTargetRequest]) -> AimTargetRequest {
    let mut best: Option<AimTargetRequest> = None;
    for &req in requests {
        if !req.active {
            continue;
        }
        match best {
            None => best = Some(req),
            Some(current) if req.priority > current.priority => best = Some(req),
            Some(_) => {}
        }
    }
    best.unwrap_or_else(AimTargetRequest::inactive)
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LookAtAimSolver {
    entities: BTreeMap<u64, AimEntityState>,
    tick_count: u64,
    pie_snapshot: Option<LookAtAimSnapshot>,
}

impl LookAtAimSolver {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register_entity(&mut self, entity_id: u64, config: AimChainConfig) -> bool {
        if !self.entities.contains_key(&entity_id) && self.entities.len() >= MAX_AIM_ENTITIES {
            return false;
        }
        self.entities
            .insert(entity_id, AimEntityState::from_config(config));
        true
    }

    pub fn unregister_entity(&mut self, entity_id: u64) -> bool {
        self.entities.remove(&entity_id).is_some()
    }

    #[must_use]
    pub fn entity_count(&self) -> usize {
        self.entities.len()
    }

    #[must_use]
    pub fn entity_state(&self, entity_id: u64) -> Option<&AimEntityState> {
        self.entities.get(&entity_id)
    }

    #[must_use]
    pub const fn tick_count(&self) -> u64 {
        self.tick_count
    }

    pub fn step_entity(
        &mut self,
        entity_id: u64,
        request: AimTargetRequest,
        dt_us: u32,
    ) -> Option<AimEntityOutput> {
        let state = self.entities.get_mut(&entity_id)?;
        let output = step_entity_state(entity_id, state, request, dt_us);
        self.tick_count = self.tick_count.saturating_add(1);
        Some(output)
    }

    pub fn step_entity_prioritized(
        &mut self,
        entity_id: u64,
        requests: &[AimTargetRequest],
        dt_us: u32,
    ) -> Option<AimEntityOutput> {
        let selected = select_highest_priority_request(requests);
        self.step_entity(entity_id, selected, dt_us)
    }

    pub fn step_all(
        &mut self,
        requests: &BTreeMap<u64, AimTargetRequest>,
        dt_us: u32,
    ) -> BTreeMap<u64, AimEntityOutput> {
        let mut outputs = BTreeMap::new();
        for (&entity_id, state) in &mut self.entities {
            let req = requests
                .get(&entity_id)
                .copied()
                .unwrap_or_else(AimTargetRequest::inactive);
            let out = step_entity_state(entity_id, state, req, dt_us);
            outputs.insert(entity_id, out);
        }
        self.tick_count = self.tick_count.saturating_add(1);
        outputs
    }

    pub fn reset_for_pie(&mut self) {
        self.entities.clear();
        self.tick_count = 0;
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        compute_state_hash(&self.entities, self.tick_count)
    }

    #[must_use]
    pub fn capture_snapshot(&self) -> LookAtAimSnapshot {
        LookAtAimSnapshot {
            entities: self.entities.clone(),
            tick_count: self.tick_count,
        }
    }

    pub fn restore_snapshot(&mut self, snapshot: &LookAtAimSnapshot) {
        self.entities = snapshot.entities.clone();
        self.tick_count = snapshot.tick_count;
    }
}

fn step_entity_state(
    entity_id: u64,
    state: &mut AimEntityState,
    request: AimTargetRequest,
    dt_us: u32,
) -> AimEntityOutput {
    let norm_yaw = normalize_angle_mdeg(request.target_yaw_mdeg);
    let norm_pitch = normalize_angle_mdeg(request.target_pitch_mdeg);

    if request.active {
        let cone_limit = if state.engaged {
            state.config.disengage_cone_mdeg
        } else {
            state.config.engage_cone_mdeg
        };
        if within_cone_mdeg(norm_yaw, norm_pitch, cone_limit) {
            state.engaged = true;
            state.active_priority = request.priority;
            state.last_target_yaw_mdeg = norm_yaw;
            state.last_target_pitch_mdeg = norm_pitch;
        } else {
            state.engaged = false;
            state.active_priority = 0;
        }
    } else {
        state.engaged = false;
        state.active_priority = 0;
    }

    if state.engaged {
        let delta_bps = compute_blend_delta_bps(dt_us, state.config.blend_in_us);
        state.blend_weight_bps = state
            .blend_weight_bps
            .saturating_add(delta_bps)
            .min(WEIGHT_BPS_SCALE);
    } else {
        let delta_bps = compute_blend_delta_bps(dt_us, state.config.blend_out_us);
        state.blend_weight_bps = state.blend_weight_bps.saturating_sub(delta_bps);
        if state.blend_weight_bps == 0 {
            state.last_target_yaw_mdeg = 0;
            state.last_target_pitch_mdeg = 0;
        }
    }

    let total_weight: u64 = state
        .config
        .joints
        .iter()
        .map(|j| u64::from(j.weight_bps))
        .sum();

    let mut deltas = Vec::with_capacity(state.config.joints.len());
    for (cfg, joint_state) in state.config.joints.iter().zip(state.joints.iter_mut()) {
        let (desired_yaw, desired_pitch) = if total_weight == 0 || state.blend_weight_bps == 0 {
            (0, 0)
        } else {
            let share_yaw = scale_i32_by_ratio(
                state.last_target_yaw_mdeg,
                u64::from(cfg.weight_bps),
                total_weight,
            );
            let share_pitch = scale_i32_by_ratio(
                state.last_target_pitch_mdeg,
                u64::from(cfg.weight_bps),
                total_weight,
            );
            let blended_yaw = scale_i32_by_ratio(
                share_yaw,
                u64::from(state.blend_weight_bps),
                u64::from(WEIGHT_BPS_SCALE),
            );
            let blended_pitch = scale_i32_by_ratio(
                share_pitch,
                u64::from(state.blend_weight_bps),
                u64::from(WEIGHT_BPS_SCALE),
            );
            (blended_yaw, blended_pitch)
        };

        let (clamped_yaw, yaw_clamped) =
            safe_clamp_i32(desired_yaw, cfg.min_yaw_mdeg, cfg.max_yaw_mdeg);
        let (clamped_pitch, pitch_clamped) =
            safe_clamp_i32(desired_pitch, cfg.min_pitch_mdeg, cfg.max_pitch_mdeg);

        let max_step = compute_max_angle_step(cfg.max_speed_mdeg_per_sec, dt_us);
        let next_yaw = step_toward_i32(joint_state.current_yaw_mdeg, clamped_yaw, max_step);
        let next_pitch = step_toward_i32(joint_state.current_pitch_mdeg, clamped_pitch, max_step);
        let clamped = yaw_clamped || pitch_clamped;

        joint_state.current_yaw_mdeg = next_yaw;
        joint_state.current_pitch_mdeg = next_pitch;
        joint_state.clamped = clamped;

        deltas.push(AimJointDelta {
            joint_id: cfg.joint_id,
            applied_yaw_mdeg: next_yaw,
            applied_pitch_mdeg: next_pitch,
            clamped,
        });
    }

    AimEntityOutput {
        entity_id,
        engaged: state.engaged,
        blend_weight_bps: state.blend_weight_bps,
        joints: deltas,
    }
}

impl PieParticipant for LookAtAimSolver {
    fn participant_name(&self) -> &'static str {
        "look_at_aim_solver"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(self.capture_snapshot());
    }

    fn reset_pie_state(&mut self) {
        self.reset_for_pie();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.restore_snapshot(&snapshot);
        } else {
            self.reset_for_pie();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        AimChainConfig, AimJointConfig, AimTargetRequest, LOOK_AT_AIM_HASH_DOMAIN, LookAtAimSolver,
        MAX_AIM_ENTITIES, MAX_AIM_JOINTS, WEIGHT_BPS_SCALE, angle_delta_mdeg, normalize_angle_mdeg,
        select_highest_priority_request,
    };

    #[test]
    fn angle_normalization_and_delta_cover_extremes() {
        assert_eq!(normalize_angle_mdeg(0), 0);
        assert_eq!(normalize_angle_mdeg(180_000), 180_000);
        assert_eq!(normalize_angle_mdeg(-180_000), -180_000);
        assert_eq!(normalize_angle_mdeg(180_001), -179_999);
        assert_eq!(normalize_angle_mdeg(-180_001), 179_999);
        assert_eq!(normalize_angle_mdeg(360_000), 0);
        assert_eq!(normalize_angle_mdeg(-360_000), 0);
        assert_eq!(normalize_angle_mdeg(i32::MAX), 83_647);
        assert_eq!(normalize_angle_mdeg(i32::MIN), -83_648);

        assert_eq!(angle_delta_mdeg(170_000, -170_000), 20_000);
        assert_eq!(angle_delta_mdeg(-170_000, 170_000), -20_000);
        let extreme_delta = angle_delta_mdeg(i32::MIN, i32::MAX);
        assert!((-180_000..=180_000).contains(&extreme_delta));
    }

    #[test]
    fn priority_selection_prefers_highest_active_request() {
        let reqs = [
            AimTargetRequest::new(10_000, 0, false, 255),
            AimTargetRequest::new(20_000, 5_000, true, 10),
            AimTargetRequest::new(30_000, -5_000, true, 40),
            AimTargetRequest::new(40_000, 0, true, 40),
        ];
        let picked = select_highest_priority_request(&reqs);
        assert!(picked.active);
        assert_eq!(picked.priority, 40);
        assert_eq!(picked.target_yaw_mdeg, 30_000);

        let none_active = select_highest_priority_request(&[AimTargetRequest::inactive()]);
        assert!(!none_active.active);
    }

    #[test]
    fn domain_prefix_is_expected_and_bounds_are_enforced() {
        assert_eq!(
            LOOK_AT_AIM_HASH_DOMAIN,
            b"unbound.animation.look_at_aim_solver.v1"
        );
        let many_joints: Vec<AimJointConfig> = (0..(MAX_AIM_JOINTS + 8) as u32)
            .map(|id| AimJointConfig::new(id, 1000, -45_000, 45_000, -30_000, 30_000, 90_000))
            .collect();
        let cfg = AimChainConfig::new(many_joints, 90_000, 60_000, 100_000, 100_000);
        let mut solver = LookAtAimSolver::new();
        assert!(solver.register_entity(1, cfg.clone()));
        let st = solver.entity_state(1).expect("entity state");
        assert_eq!(st.config.joints.len(), MAX_AIM_JOINTS);
        assert_eq!(st.config.engage_cone_mdeg, 90_000);
        assert_eq!(st.config.disengage_cone_mdeg, 90_000);

        for id in 2..=(MAX_AIM_ENTITIES as u64) {
            assert!(solver.register_entity(id, cfg.clone()));
        }
        assert_eq!(solver.entity_count(), MAX_AIM_ENTITIES);
        assert!(!solver.register_entity(9999, cfg));
        assert_eq!(solver.entity_count(), MAX_AIM_ENTITIES);
        assert_eq!(WEIGHT_BPS_SCALE, 10_000);
    }
}
