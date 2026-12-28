use std::collections::BTreeMap;

use unbound_engine_core::{Blake3Hasher, PieParticipant};

pub const HIT_REACTION_HASH_DOMAIN: &[u8] = b"unbound.animation.hit_reaction_impulse_blender.v1";
pub const HIT_REACTION_BPS_SCALE: u16 = 10_000;
pub const HIT_REACTION_DIR_SCALE: i32 = 1_000;
pub const MAX_HIT_ZONES: usize = 64;
pub const MAX_RULES_PER_ZONE: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct BoneId(pub u16);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct HitZoneId(pub u16);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct EulerMilliDeg {
    pub pitch: i32,
    pub yaw: i32,
    pub roll: i32,
}

impl EulerMilliDeg {
    #[must_use]
    pub const fn new(pitch: i32, yaw: i32, roll: i32) -> Self {
        Self { pitch, yaw, roll }
    }

    #[must_use]
    pub const fn zero() -> Self {
        Self {
            pitch: 0,
            yaw: 0,
            roll: 0,
        }
    }

    #[must_use]
    pub const fn is_below_epsilon(self, epsilon_mdeg: i32) -> bool {
        let eps = if epsilon_mdeg <= 0 {
            0
        } else {
            epsilon_mdeg as u32
        };
        if eps == 0 {
            self.pitch == 0 && self.yaw == 0 && self.roll == 0
        } else {
            self.pitch.unsigned_abs() < eps
                && self.yaw.unsigned_abs() < eps
                && self.roll.unsigned_abs() < eps
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HitReactionConfig {
    pub zone_cooldown_ms: u32,
    pub epsilon_mdeg: i32,
    pub base_impulse_mdeg: i32,
}

impl HitReactionConfig {
    #[must_use]
    pub const fn new(zone_cooldown_ms: u32, epsilon_mdeg: i32, base_impulse_mdeg: i32) -> Self {
        Self {
            zone_cooldown_ms,
            epsilon_mdeg,
            base_impulse_mdeg,
        }
    }

    #[must_use]
    pub const fn sanitized(self) -> Self {
        Self {
            zone_cooldown_ms: self.zone_cooldown_ms,
            epsilon_mdeg: if self.epsilon_mdeg < 0 {
                0
            } else {
                self.epsilon_mdeg
            },
            base_impulse_mdeg: if self.base_impulse_mdeg < 0 {
                0
            } else {
                self.base_impulse_mdeg
            },
        }
    }
}

impl Default for HitReactionConfig {
    fn default() -> Self {
        Self {
            zone_cooldown_ms: 80,
            epsilon_mdeg: 100,
            base_impulse_mdeg: 45_000,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BoneImpulseRule {
    pub bone_id: BoneId,
    pub pitch_weight_bps: i16,
    pub yaw_weight_bps: i16,
    pub roll_weight_bps: i16,
    pub max_angle_mdeg: i32,
    pub damping_bps_per_sec: u16,
}

impl BoneImpulseRule {
    #[must_use]
    pub const fn new(
        bone_id: BoneId,
        pitch_weight_bps: i16,
        yaw_weight_bps: i16,
        roll_weight_bps: i16,
        max_angle_mdeg: i32,
        damping_bps_per_sec: u16,
    ) -> Self {
        Self {
            bone_id,
            pitch_weight_bps,
            yaw_weight_bps,
            roll_weight_bps,
            max_angle_mdeg,
            damping_bps_per_sec,
        }
    }

    #[must_use]
    pub const fn sanitized(self) -> Self {
        Self {
            bone_id: self.bone_id,
            pitch_weight_bps: self.pitch_weight_bps,
            yaw_weight_bps: self.yaw_weight_bps,
            roll_weight_bps: self.roll_weight_bps,
            max_angle_mdeg: if self.max_angle_mdeg < 0 {
                0
            } else {
                self.max_angle_mdeg
            },
            damping_bps_per_sec: self.damping_bps_per_sec,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HitImpulseRequest {
    pub zone: HitZoneId,
    pub dx_milli: i32,
    pub dy_milli: i32,
    pub dz_milli: i32,
    pub intensity_bps: u16,
    pub pierce_poise: bool,
}

impl HitImpulseRequest {
    #[must_use]
    pub const fn new(
        zone: HitZoneId,
        dx_milli: i32,
        dy_milli: i32,
        dz_milli: i32,
        intensity_bps: u16,
        pierce_poise: bool,
    ) -> Self {
        Self {
            zone,
            dx_milli,
            dy_milli,
            dz_milli,
            intensity_bps,
            pierce_poise,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PoiseState {
    #[default]
    Normal,
    HyperArmor {
        damp_bps: u16,
    },
    Invulnerable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ActiveBoneState {
    offset: EulerMilliDeg,
    max_angle_mdeg: i32,
    damping_bps_per_sec: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HitReactionSnapshot {
    config: HitReactionConfig,
    zone_rules: BTreeMap<HitZoneId, Vec<BoneImpulseRule>>,
    poise: PoiseState,
    zone_cooldowns_ms: BTreeMap<HitZoneId, u32>,
    active_bones: BTreeMap<BoneId, ActiveBoneState>,
}

impl HitReactionSnapshot {
    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        compute_state_hash(
            self.config,
            &self.zone_rules,
            self.poise,
            &self.zone_cooldowns_ms,
            &self.active_bones,
        )
    }

    #[must_use]
    pub fn active_bone_count(&self) -> usize {
        self.active_bones.len()
    }
}

#[inline]
const fn isqrt_u128(n: u128) -> u128 {
    if n < 2 {
        return n;
    }
    let shift = (128 - n.leading_zeros()).div_ceil(2);
    let mut x = 1u128 << shift;
    loop {
        let next = (x + n / x) >> 1;
        if next >= x {
            return x;
        }
        x = next;
    }
}

#[inline]
fn normalize_direction_milli(dx: i32, dy: i32, dz: i32) -> Option<(i32, i32, i32)> {
    let x = i128::from(dx);
    let y = i128::from(dy);
    let z = i128::from(dz);
    let mag_sq = x
        .unsigned_abs()
        .saturating_mul(x.unsigned_abs())
        .saturating_add(y.unsigned_abs().saturating_mul(y.unsigned_abs()))
        .saturating_add(z.unsigned_abs().saturating_mul(z.unsigned_abs()));
    if mag_sq == 0 {
        return None;
    }
    let mag = isqrt_u128(mag_sq);
    if mag == 0 {
        return None;
    }
    let scale = i128::from(HIT_REACTION_DIR_SCALE);
    let mag_i = mag as i128;
    let nx = ((x * scale) / mag_i).clamp(-scale, scale) as i32;
    let ny = ((y * scale) / mag_i).clamp(-scale, scale) as i32;
    let nz = ((z * scale) / mag_i).clamp(-scale, scale) as i32;
    if nx == 0 && ny == 0 && nz == 0 {
        return None;
    }
    Some((nx, ny, nz))
}

#[inline]
const fn clamp_symmetric_i32(value: i64, max_abs: i32) -> i32 {
    let limit = if max_abs <= 0 { 0i64 } else { max_abs as i64 };
    if value > limit {
        limit as i32
    } else if value < -limit {
        (-limit) as i32
    } else {
        value as i32
    }
}

#[inline]
fn compute_axis_delta(
    dir_component_milli: i32,
    base_impulse_mdeg: i32,
    weight_bps: i16,
    effective_intensity_bps: u16,
) -> i64 {
    if dir_component_milli == 0
        || base_impulse_mdeg <= 0
        || weight_bps == 0
        || effective_intensity_bps == 0
    {
        return 0;
    }
    let num = i128::from(dir_component_milli)
        * i128::from(base_impulse_mdeg)
        * i128::from(weight_bps)
        * i128::from(effective_intensity_bps);
    let den = i128::from(HIT_REACTION_DIR_SCALE)
        * i128::from(HIT_REACTION_BPS_SCALE)
        * i128::from(HIT_REACTION_BPS_SCALE);
    (num / den).clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64
}

#[inline]
fn decay_component(current: i32, damping_bps_per_sec: u16, dt_ms: u32) -> i32 {
    if current == 0 || damping_bps_per_sec == 0 || dt_ms == 0 {
        return current;
    }
    let decay_bps = (u128::from(damping_bps_per_sec) * u128::from(dt_ms)) / 1_000u128;
    let scale = u128::from(HIT_REACTION_BPS_SCALE);
    if decay_bps >= scale {
        return 0;
    }
    let retain_bps = (scale - decay_bps) as i128;
    let next = ((i128::from(current) * retain_bps) / (scale as i128)) as i32;
    if next == current {
        if current > 0 {
            current - 1
        } else {
            current + 1
        }
    } else {
        next
    }
}

#[inline]
fn effective_intensity_for_poise(req: HitImpulseRequest, poise: PoiseState) -> Option<u16> {
    if req.intensity_bps == 0 {
        return None;
    }
    match poise {
        PoiseState::Normal => Some(req.intensity_bps),
        PoiseState::Invulnerable => {
            if req.pierce_poise {
                Some(req.intensity_bps)
            } else {
                None
            }
        }
        PoiseState::HyperArmor { damp_bps } => {
            if req.pierce_poise {
                return Some(req.intensity_bps);
            }
            let clamped_damp = damp_bps.min(HIT_REACTION_BPS_SCALE);
            let retain_bps = HIT_REACTION_BPS_SCALE - clamped_damp;
            if retain_bps == 0 {
                return None;
            }
            let scaled = (u64::from(req.intensity_bps) * u64::from(retain_bps))
                / u64::from(HIT_REACTION_BPS_SCALE);
            if scaled == 0 {
                None
            } else {
                Some(scaled as u16)
            }
        }
    }
}

fn compute_state_hash(
    config: HitReactionConfig,
    zone_rules: &BTreeMap<HitZoneId, Vec<BoneImpulseRule>>,
    poise: PoiseState,
    zone_cooldowns_ms: &BTreeMap<HitZoneId, u32>,
    active_bones: &BTreeMap<BoneId, ActiveBoneState>,
) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(HIT_REACTION_HASH_DOMAIN);
    hasher.write_u32(config.zone_cooldown_ms);
    hasher.write_i32(config.epsilon_mdeg);
    hasher.write_i32(config.base_impulse_mdeg);

    match poise {
        PoiseState::Normal => {
            hasher.write_u32(0);
            hasher.write_u32(0);
        }
        PoiseState::HyperArmor { damp_bps } => {
            hasher.write_u32(1);
            hasher.write_u32(u32::from(damp_bps));
        }
        PoiseState::Invulnerable => {
            hasher.write_u32(2);
            hasher.write_u32(0);
        }
    }

    hasher.write_u64(zone_rules.len() as u64);
    for (&zone_id, rules) in zone_rules {
        hasher.write_u32(u32::from(zone_id.0));
        hasher.write_u64(rules.len() as u64);
        for rule in rules {
            hasher.write_u32(u32::from(rule.bone_id.0));
            hasher.write_i32(i32::from(rule.pitch_weight_bps));
            hasher.write_i32(i32::from(rule.yaw_weight_bps));
            hasher.write_i32(i32::from(rule.roll_weight_bps));
            hasher.write_i32(rule.max_angle_mdeg);
            hasher.write_u32(u32::from(rule.damping_bps_per_sec));
        }
    }

    hasher.write_u64(zone_cooldowns_ms.len() as u64);
    for (&zone_id, &remaining_ms) in zone_cooldowns_ms {
        hasher.write_u32(u32::from(zone_id.0));
        hasher.write_u32(remaining_ms);
    }

    hasher.write_u64(active_bones.len() as u64);
    for (&bone_id, state) in active_bones {
        hasher.write_u32(u32::from(bone_id.0));
        hasher.write_i32(state.offset.pitch);
        hasher.write_i32(state.offset.yaw);
        hasher.write_i32(state.offset.roll);
        hasher.write_i32(state.max_angle_mdeg);
        hasher.write_u32(u32::from(state.damping_bps_per_sec));
    }

    hasher.finalize()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HitReactionImpulseBlender {
    config: HitReactionConfig,
    zone_rules: BTreeMap<HitZoneId, Vec<BoneImpulseRule>>,
    poise: PoiseState,
    zone_cooldowns_ms: BTreeMap<HitZoneId, u32>,
    active_bones: BTreeMap<BoneId, ActiveBoneState>,
    pie_snapshot: Option<HitReactionSnapshot>,
}

impl HitReactionImpulseBlender {
    #[must_use]
    pub fn new(config: HitReactionConfig) -> Self {
        Self {
            config: config.sanitized(),
            zone_rules: BTreeMap::new(),
            poise: PoiseState::Normal,
            zone_cooldowns_ms: BTreeMap::new(),
            active_bones: BTreeMap::new(),
            pie_snapshot: None,
        }
    }

    #[must_use]
    pub const fn config(&self) -> HitReactionConfig {
        self.config
    }

    #[must_use]
    pub const fn poise(&self) -> PoiseState {
        self.poise
    }

    #[must_use]
    pub fn bone_offset(&self, bone_id: BoneId) -> Option<EulerMilliDeg> {
        self.active_bones.get(&bone_id).map(|s| s.offset)
    }

    #[must_use]
    pub fn zone_cooldown_remaining_ms(&self, zone: HitZoneId) -> u32 {
        self.zone_cooldowns_ms.get(&zone).copied().unwrap_or(0)
    }

    pub fn register_zone_rule(&mut self, zone: HitZoneId, rule: BoneImpulseRule) {
        if !self.zone_rules.contains_key(&zone) && self.zone_rules.len() >= MAX_HIT_ZONES {
            return;
        }
        let sanitized_rule = rule.sanitized();
        let rules = self.zone_rules.entry(zone).or_default();
        if let Some(existing) = rules
            .iter_mut()
            .find(|r| r.bone_id == sanitized_rule.bone_id)
        {
            *existing = sanitized_rule;
        } else if rules.len() < MAX_RULES_PER_ZONE {
            rules.push(sanitized_rule);
            rules.sort_by_key(|r| r.bone_id);
        }
    }

    pub fn set_poise(&mut self, poise: PoiseState) {
        self.poise = poise;
    }

    pub fn trigger_hit(&mut self, req: HitImpulseRequest) -> bool {
        let Some(effective_intensity) = effective_intensity_for_poise(req, self.poise) else {
            return false;
        };
        let Some((nx, ny, nz)) =
            normalize_direction_milli(req.dx_milli, req.dy_milli, req.dz_milli)
        else {
            return false;
        };
        if self.zone_cooldown_remaining_ms(req.zone) > 0 {
            return false;
        }
        let Some(rules) = self.zone_rules.get(&req.zone) else {
            return false;
        };
        if rules.is_empty() {
            return false;
        }

        let mut applied_any = false;
        for rule in rules {
            let max_abs = rule.max_angle_mdeg.max(0);
            if max_abs == 0 {
                continue;
            }
            let dp = compute_axis_delta(
                nz,
                self.config.base_impulse_mdeg,
                rule.pitch_weight_bps,
                effective_intensity,
            );
            let dy = compute_axis_delta(
                nx,
                self.config.base_impulse_mdeg,
                rule.yaw_weight_bps,
                effective_intensity,
            );
            let dr = compute_axis_delta(
                ny,
                self.config.base_impulse_mdeg,
                rule.roll_weight_bps,
                effective_intensity,
            );
            if dp == 0 && dy == 0 && dr == 0 {
                continue;
            }

            let prev = self
                .active_bones
                .get(&rule.bone_id)
                .map_or_else(EulerMilliDeg::zero, |s| s.offset);
            let next = EulerMilliDeg::new(
                clamp_symmetric_i32(i64::from(prev.pitch).saturating_add(dp), max_abs),
                clamp_symmetric_i32(i64::from(prev.yaw).saturating_add(dy), max_abs),
                clamp_symmetric_i32(i64::from(prev.roll).saturating_add(dr), max_abs),
            );
            if next.is_below_epsilon(self.config.epsilon_mdeg) {
                self.active_bones.remove(&rule.bone_id);
            } else {
                self.active_bones.insert(
                    rule.bone_id,
                    ActiveBoneState {
                        offset: next,
                        max_angle_mdeg: max_abs,
                        damping_bps_per_sec: rule.damping_bps_per_sec,
                    },
                );
            }
            applied_any = true;
        }

        if applied_any && self.config.zone_cooldown_ms > 0 {
            self.zone_cooldowns_ms
                .insert(req.zone, self.config.zone_cooldown_ms);
        }
        applied_any
    }

    pub fn tick(&mut self, dt_ms: u32) -> BTreeMap<BoneId, EulerMilliDeg> {
        if dt_ms > 0 {
            let mut expired_zones = Vec::new();
            for (&zone_id, remaining) in &mut self.zone_cooldowns_ms {
                *remaining = remaining.saturating_sub(dt_ms);
                if *remaining == 0 {
                    expired_zones.push(zone_id);
                }
            }
            for zone_id in expired_zones {
                self.zone_cooldowns_ms.remove(&zone_id);
            }

            let epsilon = self.config.epsilon_mdeg;
            let mut settled_bones = Vec::new();
            for (&bone_id, state) in &mut self.active_bones {
                let limit = state.max_angle_mdeg.max(0);
                let next_pitch = clamp_symmetric_i32(
                    i64::from(decay_component(
                        state.offset.pitch,
                        state.damping_bps_per_sec,
                        dt_ms,
                    )),
                    limit,
                );
                let next_yaw = clamp_symmetric_i32(
                    i64::from(decay_component(
                        state.offset.yaw,
                        state.damping_bps_per_sec,
                        dt_ms,
                    )),
                    limit,
                );
                let next_roll = clamp_symmetric_i32(
                    i64::from(decay_component(
                        state.offset.roll,
                        state.damping_bps_per_sec,
                        dt_ms,
                    )),
                    limit,
                );
                let next = EulerMilliDeg::new(next_pitch, next_yaw, next_roll);
                if next.is_below_epsilon(epsilon) {
                    settled_bones.push(bone_id);
                } else {
                    state.offset = next;
                }
            }
            for bone_id in settled_bones {
                self.active_bones.remove(&bone_id);
            }
        }

        let mut result = BTreeMap::new();
        for (&bone_id, state) in &self.active_bones {
            result.insert(bone_id, state.offset);
        }
        result
    }

    #[must_use]
    pub fn active_bone_count(&self) -> usize {
        self.active_bones.len()
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        compute_state_hash(
            self.config,
            &self.zone_rules,
            self.poise,
            &self.zone_cooldowns_ms,
            &self.active_bones,
        )
    }

    pub fn reset_for_pie(&mut self) {
        self.active_bones.clear();
        self.zone_cooldowns_ms.clear();
        self.poise = PoiseState::Normal;
    }

    #[must_use]
    pub fn capture_snapshot(&self) -> HitReactionSnapshot {
        HitReactionSnapshot {
            config: self.config,
            zone_rules: self.zone_rules.clone(),
            poise: self.poise,
            zone_cooldowns_ms: self.zone_cooldowns_ms.clone(),
            active_bones: self.active_bones.clone(),
        }
    }

    pub fn restore_snapshot(&mut self, snapshot: &HitReactionSnapshot) {
        self.config = snapshot.config;
        self.zone_rules = snapshot.zone_rules.clone();
        self.poise = snapshot.poise;
        self.zone_cooldowns_ms = snapshot.zone_cooldowns_ms.clone();
        self.active_bones = snapshot.active_bones.clone();
    }
}

impl Default for HitReactionImpulseBlender {
    fn default() -> Self {
        Self::new(HitReactionConfig::default())
    }
}

impl PieParticipant for HitReactionImpulseBlender {
    fn participant_name(&self) -> &'static str {
        "hit_reaction_impulse_blender"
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
        BoneId, BoneImpulseRule, EulerMilliDeg, HIT_REACTION_HASH_DOMAIN, HitImpulseRequest,
        HitReactionConfig, HitReactionImpulseBlender, HitZoneId, PoiseState, clamp_symmetric_i32,
        isqrt_u128, normalize_direction_milli,
    };

    #[test]
    fn direction_normalization_and_isqrt_handle_extremes() {
        assert_eq!(isqrt_u128(0), 0);
        assert_eq!(isqrt_u128(1), 1);
        assert_eq!(isqrt_u128(1_000_000), 1_000);
        assert_eq!(normalize_direction_milli(0, 0, 0), None);
        assert_eq!(normalize_direction_milli(1_000, 0, 0), Some((1_000, 0, 0)));
        let extreme = normalize_direction_milli(i32::MAX, i32::MIN, i32::MAX);
        assert!(extreme.is_some());
        if let Some((nx, ny, nz)) = extreme {
            assert!((-1_000..=1_000).contains(&nx));
            assert!((-1_000..=1_000).contains(&ny));
            assert!((-1_000..=1_000).contains(&nz));
        }
    }

    #[test]
    fn negative_max_angle_and_epsilon_are_sanitized() {
        assert_eq!(clamp_symmetric_i32(12_000, -500), 0);
        assert_eq!(clamp_symmetric_i32(-12_000, 0), 0);
        assert_eq!(clamp_symmetric_i32(50_000, 30_000), 30_000);
        assert_eq!(clamp_symmetric_i32(-50_000, 30_000), -30_000);

        let cfg = HitReactionConfig::new(50, -200, -1_000).sanitized();
        assert_eq!(cfg.epsilon_mdeg, 0);
        assert_eq!(cfg.base_impulse_mdeg, 0);

        assert!(EulerMilliDeg::zero().is_below_epsilon(0));
        assert!(!EulerMilliDeg::new(1, 0, 0).is_below_epsilon(0));
        assert!(EulerMilliDeg::new(99, -99, 0).is_below_epsilon(100));
        assert!(!EulerMilliDeg::new(100, 0, 0).is_below_epsilon(100));
    }

    #[test]
    fn domain_prefix_matches_contract_and_poise_defaults_normal() {
        assert_eq!(
            HIT_REACTION_HASH_DOMAIN,
            b"unbound.animation.hit_reaction_impulse_blender.v1"
        );
        let mut blender = HitReactionImpulseBlender::new(HitReactionConfig::new(0, 50, 30_000));
        assert_eq!(blender.poise(), PoiseState::Normal);
        blender.register_zone_rule(
            HitZoneId(1),
            BoneImpulseRule::new(BoneId(2), 10_000, 0, 0, 20_000, 5_000),
        );
        assert!(blender.trigger_hit(HitImpulseRequest::new(
            HitZoneId(1),
            0,
            0,
            1_000,
            10_000,
            false,
        )));
        assert_eq!(blender.active_bone_count(), 1);
    }
}
