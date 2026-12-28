use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use unbound_engine_core::hash::{Blake3Hasher, hash_to_hex};
use unbound_engine_core::pie::PieParticipant;

pub const PROJECTILE_BALLISTICS_STEPPER_HASH_DOMAIN: &[u8] =
    b"unbound.physics.projectile_ballistics_stepper.v1";

pub const BALLISTICS_BPS_SCALE: i128 = 10_000;
pub const BALLISTICS_MAX_BPS: u16 = 10_000;
pub const MILLI_SCALE: i128 = 1_000;
pub const DRAG_TIME_SCALE: i128 = BALLISTICS_BPS_SCALE * MILLI_SCALE;
pub const DEFAULT_GRAVITY_MM_S2: i64 = -9_810;
pub const DEFAULT_MAX_PROJECTILES: usize = 1_024;
pub const DEFAULT_MIN_SPEED_SQ: i128 = 10_000;

#[derive(
    Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub struct ProjectileId(pub u64);

impl ProjectileId {
    #[must_use]
    pub const fn new(raw: u64) -> Self {
        Self(raw)
    }

    #[must_use]
    pub const fn raw(self) -> u64 {
        self.0
    }
}

#[derive(
    Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub struct Vec3Milli {
    pub x: i64,
    pub y: i64,
    pub z: i64,
}

impl Vec3Milli {
    pub const ZERO: Self = Self { x: 0, y: 0, z: 0 };

    #[must_use]
    pub const fn new(x: i64, y: i64, z: i64) -> Self {
        Self { x, y, z }
    }

    #[must_use]
    pub const fn saturating_add(self, rhs: Self) -> Self {
        Self {
            x: self.x.saturating_add(rhs.x),
            y: self.y.saturating_add(rhs.y),
            z: self.z.saturating_add(rhs.z),
        }
    }

    #[must_use]
    pub const fn saturating_sub(self, rhs: Self) -> Self {
        Self {
            x: self.x.saturating_sub(rhs.x),
            y: self.y.saturating_sub(rhs.y),
            z: self.z.saturating_sub(rhs.z),
        }
    }

    #[must_use]
    pub fn length_sq_i128(self) -> i128 {
        let ax = i128::from(self.x).unsigned_abs();
        let ay = i128::from(self.y).unsigned_abs();
        let az = i128::from(self.z).unsigned_abs();
        let sq = ax
            .saturating_mul(ax)
            .saturating_add(ay.saturating_mul(ay))
            .saturating_add(az.saturating_mul(az));
        sq.min(i128::MAX as u128) as i128
    }

    #[must_use]
    pub fn length_milli(self) -> u64 {
        let len = vec3_length_u128([i128::from(self.x), i128::from(self.y), i128::from(self.z)]);
        u64::try_from(len).unwrap_or(u64::MAX)
    }

    fn write_to_hasher(self, hasher: &mut Blake3Hasher) {
        hasher.write_i64(self.x);
        hasher.write_i64(self.y);
        hasher.write_i64(self.z);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct BallisticsConfig {
    pub gravity_mm_s2: i64,
    pub max_projectiles: usize,
    pub min_speed_sq: i128,
}

impl Default for BallisticsConfig {
    fn default() -> Self {
        Self {
            gravity_mm_s2: DEFAULT_GRAVITY_MM_S2,
            max_projectiles: DEFAULT_MAX_PROJECTILES,
            min_speed_sq: DEFAULT_MIN_SPEED_SQ,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ProjectileSpec {
    pub position_milli: Vec3Milli,
    pub velocity_milli: Vec3Milli,
    pub drag_bps: u16,
    pub max_lifetime_ms: u32,
    pub max_bounces: u8,
    pub restitution_bps: u16,
    pub max_ricochet_normal_cos_bps: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SurfaceImpact {
    pub toi_bps: u16,
    pub normal_milli: Vec3Milli,
    pub restitution_override_bps: Option<u16>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum StopReason {
    MaxBouncesReached,
    LowSpeed,
    IncidenceAngleExceeded,
    InvalidImpactNormal,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum BallisticsEvent {
    Moved {
        id: ProjectileId,
        position_milli: Vec3Milli,
        velocity_milli: Vec3Milli,
    },
    Ricocheted {
        id: ProjectileId,
        bounce_count: u8,
        post_vel: Vec3Milli,
    },
    Stopped {
        id: ProjectileId,
        reason: StopReason,
    },
    Expired {
        id: ProjectileId,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ProjectileState {
    pub id: ProjectileId,
    pub position_milli: Vec3Milli,
    pub velocity_milli: Vec3Milli,
    pub drag_bps: u16,
    pub elapsed_ms: u32,
    pub max_lifetime_ms: u32,
    pub bounce_count: u8,
    pub max_bounces: u8,
    pub restitution_bps: u16,
    pub max_ricochet_normal_cos_bps: u16,
}

impl ProjectileState {
    fn write_to_hasher(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.id.0);
        self.position_milli.write_to_hasher(hasher);
        self.velocity_milli.write_to_hasher(hasher);
        hasher.write_u32(u32::from(self.drag_bps));
        hasher.write_u32(self.elapsed_ms);
        hasher.write_u32(self.max_lifetime_ms);
        hasher.write_u32(u32::from(self.bounce_count));
        hasher.write_u32(u32::from(self.max_bounces));
        hasher.write_u32(u32::from(self.restitution_bps));
        hasher.write_u32(u32::from(self.max_ricochet_normal_cos_bps));
    }
}

#[derive(Debug, Clone)]
struct ProjectileBallisticsPieSnapshot {
    config: BallisticsConfig,
    next_id: u64,
    projectiles: BTreeMap<ProjectileId, ProjectileState>,
}

#[derive(Debug, Clone)]
pub struct ProjectileBallisticsStepper {
    config: BallisticsConfig,
    next_id: u64,
    projectiles: BTreeMap<ProjectileId, ProjectileState>,
    pie_snapshot: Option<ProjectileBallisticsPieSnapshot>,
}

impl Default for ProjectileBallisticsStepper {
    fn default() -> Self {
        Self::new(BallisticsConfig::default())
    }
}

impl ProjectileBallisticsStepper {
    #[must_use]
    pub fn new(config: BallisticsConfig) -> Self {
        Self {
            config: BallisticsConfig {
                gravity_mm_s2: config.gravity_mm_s2,
                max_projectiles: config.max_projectiles,
                min_speed_sq: config.min_speed_sq.max(0),
            },
            next_id: 1,
            projectiles: BTreeMap::new(),
            pie_snapshot: None,
        }
    }

    #[must_use]
    pub const fn config(&self) -> BallisticsConfig {
        self.config
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.projectiles.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.projectiles.is_empty()
    }

    #[must_use]
    pub const fn next_projectile_id(&self) -> u64 {
        self.next_id
    }

    #[must_use]
    pub fn get(&self, id: ProjectileId) -> Option<&ProjectileState> {
        self.projectiles.get(&id)
    }

    #[must_use]
    pub const fn projectiles(&self) -> &BTreeMap<ProjectileId, ProjectileState> {
        &self.projectiles
    }

    pub fn spawn(&mut self, spec: ProjectileSpec) -> Option<ProjectileId> {
        if self.projectiles.len() >= self.config.max_projectiles {
            return None;
        }
        let id = ProjectileId(self.next_id);
        self.next_id = self.next_id.saturating_add(1);
        let state = ProjectileState {
            id,
            position_milli: spec.position_milli,
            velocity_milli: spec.velocity_milli,
            drag_bps: spec.drag_bps.min(BALLISTICS_MAX_BPS),
            elapsed_ms: 0,
            max_lifetime_ms: spec.max_lifetime_ms,
            bounce_count: 0,
            max_bounces: spec.max_bounces,
            restitution_bps: spec.restitution_bps.min(BALLISTICS_MAX_BPS),
            max_ricochet_normal_cos_bps: spec.max_ricochet_normal_cos_bps.min(BALLISTICS_MAX_BPS),
        };
        self.projectiles.insert(id, state);
        Some(id)
    }

    pub fn despawn(&mut self, id: ProjectileId) -> bool {
        self.projectiles.remove(&id).is_some()
    }

    pub fn step_with_impacts(
        &mut self,
        dt_ms: u32,
        impacts: &BTreeMap<ProjectileId, SurfaceImpact>,
    ) -> Vec<BallisticsEvent> {
        if dt_ms == 0 || self.projectiles.is_empty() {
            return Vec::new();
        }

        let ids: Vec<ProjectileId> = self.projectiles.keys().copied().collect();
        let mut events = Vec::with_capacity(ids.len());
        let mut to_remove = Vec::new();

        for id in ids {
            let Some(mut proj) = self.projectiles.get(&id).copied() else {
                continue;
            };

            if let Some(&impact) = impacts.get(&id) {
                let toi_bps = impact.toi_bps.min(BALLISTICS_MAX_BPS);
                let dt_before_ms = ((u64::from(dt_ms) * u64::from(toi_bps)) / 10_000) as u32;
                let dt_after_ms = dt_ms.saturating_sub(dt_before_ms);

                if dt_before_ms > 0 {
                    integrate_substep(
                        &mut proj.position_milli,
                        &mut proj.velocity_milli,
                        self.config.gravity_mm_s2,
                        proj.drag_bps,
                        dt_before_ms,
                    );
                    proj.elapsed_ms = proj.elapsed_ms.saturating_add(dt_before_ms);
                }

                if proj.elapsed_ms >= proj.max_lifetime_ms {
                    to_remove.push(id);
                    events.push(BallisticsEvent::Expired { id });
                    continue;
                }

                match evaluate_ricochet(&proj, impact, self.config.min_speed_sq) {
                    RicochetOutcome::Ricocheted { post_vel } => {
                        proj.bounce_count = proj.bounce_count.saturating_add(1);
                        proj.velocity_milli = post_vel;
                        events.push(BallisticsEvent::Ricocheted {
                            id,
                            bounce_count: proj.bounce_count,
                            post_vel,
                        });

                        if dt_after_ms > 0 {
                            integrate_substep(
                                &mut proj.position_milli,
                                &mut proj.velocity_milli,
                                self.config.gravity_mm_s2,
                                proj.drag_bps,
                                dt_after_ms,
                            );
                            proj.elapsed_ms = proj.elapsed_ms.saturating_add(dt_after_ms);
                        }

                        if proj.elapsed_ms >= proj.max_lifetime_ms {
                            to_remove.push(id);
                            events.push(BallisticsEvent::Expired { id });
                        } else {
                            self.projectiles.insert(id, proj);
                            events.push(BallisticsEvent::Moved {
                                id,
                                position_milli: proj.position_milli,
                                velocity_milli: proj.velocity_milli,
                            });
                        }
                    }
                    RicochetOutcome::Stopped { reason } => {
                        to_remove.push(id);
                        events.push(BallisticsEvent::Stopped { id, reason });
                    }
                }
            } else {
                integrate_substep(
                    &mut proj.position_milli,
                    &mut proj.velocity_milli,
                    self.config.gravity_mm_s2,
                    proj.drag_bps,
                    dt_ms,
                );
                proj.elapsed_ms = proj.elapsed_ms.saturating_add(dt_ms);

                if proj.elapsed_ms >= proj.max_lifetime_ms {
                    to_remove.push(id);
                    events.push(BallisticsEvent::Expired { id });
                } else {
                    self.projectiles.insert(id, proj);
                    events.push(BallisticsEvent::Moved {
                        id,
                        position_milli: proj.position_milli,
                        velocity_milli: proj.velocity_milli,
                    });
                }
            }
        }

        for id in to_remove {
            self.projectiles.remove(&id);
        }

        events
    }

    #[must_use]
    pub fn predict_trajectory(
        &self,
        spec: &ProjectileSpec,
        dt_ms: u32,
        max_steps: u16,
    ) -> Vec<Vec3Milli> {
        if dt_ms == 0 || max_steps == 0 || spec.max_lifetime_ms == 0 {
            return Vec::new();
        }

        let drag_bps = spec.drag_bps.min(BALLISTICS_MAX_BPS);
        let mut position = spec.position_milli;
        let mut velocity = spec.velocity_milli;
        let mut elapsed_ms = 0_u32;
        let mut points = Vec::with_capacity(usize::from(max_steps));

        for _ in 0..max_steps {
            integrate_substep(
                &mut position,
                &mut velocity,
                self.config.gravity_mm_s2,
                drag_bps,
                dt_ms,
            );
            elapsed_ms = elapsed_ms.saturating_add(dt_ms);
            if elapsed_ms >= spec.max_lifetime_ms {
                break;
            }
            points.push(position);
        }

        points
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(PROJECTILE_BALLISTICS_STEPPER_HASH_DOMAIN);
        hasher.write_i64(self.config.gravity_mm_s2);
        hasher.write_u64(self.config.max_projectiles as u64);
        hasher.write_bytes(&self.config.min_speed_sq.to_le_bytes());
        hasher.write_u64(self.next_id);
        hasher.write_u64(self.projectiles.len() as u64);
        for proj in self.projectiles.values() {
            proj.write_to_hasher(&mut hasher);
        }
        hasher.finalize()
    }

    #[must_use]
    pub fn state_hash_hex(&self) -> String {
        hash_to_hex(&self.state_hash())
    }

    pub fn reset_for_pie(&mut self) {
        self.projectiles.clear();
        self.next_id = 1;
    }
}

impl PieParticipant for ProjectileBallisticsStepper {
    fn participant_name(&self) -> &'static str {
        "physics.projectile_ballistics_stepper"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(ProjectileBallisticsPieSnapshot {
            config: self.config,
            next_id: self.next_id,
            projectiles: self.projectiles.clone(),
        });
    }

    fn reset_pie_state(&mut self) {
        self.reset_for_pie();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.clone() {
            self.config = snapshot.config;
            self.next_id = snapshot.next_id;
            self.projectiles = snapshot.projectiles;
        } else {
            self.reset_for_pie();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

enum RicochetOutcome {
    Ricocheted { post_vel: Vec3Milli },
    Stopped { reason: StopReason },
}

fn evaluate_ricochet(
    proj: &ProjectileState,
    impact: SurfaceImpact,
    min_speed_sq: i128,
) -> RicochetOutcome {
    let Some(normal_unit_bps) = normalize_vec3_milli_bps(impact.normal_milli) else {
        return RicochetOutcome::Stopped {
            reason: StopReason::InvalidImpactNormal,
        };
    };

    if proj.bounce_count >= proj.max_bounces {
        return RicochetOutcome::Stopped {
            reason: StopReason::MaxBouncesReached,
        };
    }

    let vx = i128::from(proj.velocity_milli.x);
    let vy = i128::from(proj.velocity_milli.y);
    let vz = i128::from(proj.velocity_milli.z);
    let speed = vec3_length_u128([vx, vy, vz]);
    if speed == 0 {
        return RicochetOutcome::Stopped {
            reason: StopReason::LowSpeed,
        };
    }

    let v_dot_n = vx
        .saturating_mul(normal_unit_bps[0])
        .saturating_add(vy.saturating_mul(normal_unit_bps[1]))
        .saturating_add(vz.saturating_mul(normal_unit_bps[2]))
        / BALLISTICS_BPS_SCALE;

    let max_cos_bps = proj.max_ricochet_normal_cos_bps.min(BALLISTICS_MAX_BPS);
    if v_dot_n < 0 {
        let inward_speed = v_dot_n.unsigned_abs();
        let cos_bps_u128 = scale_unsigned_ratio(inward_speed, BALLISTICS_BPS_SCALE as u128, speed)
            .min(u128::from(BALLISTICS_MAX_BPS));
        let normal_cos_bps = cos_bps_u128 as u16;
        if normal_cos_bps > max_cos_bps {
            return RicochetOutcome::Stopped {
                reason: StopReason::IncidenceAngleExceeded,
            };
        }
    }

    let reflected = if v_dot_n < 0 {
        let two_dot = v_dot_n.saturating_mul(2);
        [
            vx.saturating_sub(two_dot.saturating_mul(normal_unit_bps[0]) / BALLISTICS_BPS_SCALE),
            vy.saturating_sub(two_dot.saturating_mul(normal_unit_bps[1]) / BALLISTICS_BPS_SCALE),
            vz.saturating_sub(two_dot.saturating_mul(normal_unit_bps[2]) / BALLISTICS_BPS_SCALE),
        ]
    } else {
        [vx, vy, vz]
    };

    let restitution_bps = i128::from(
        impact
            .restitution_override_bps
            .unwrap_or(proj.restitution_bps)
            .min(BALLISTICS_MAX_BPS),
    );
    let post_vel = Vec3Milli::new(
        clamp_i128_to_i64(reflected[0].saturating_mul(restitution_bps) / BALLISTICS_BPS_SCALE),
        clamp_i128_to_i64(reflected[1].saturating_mul(restitution_bps) / BALLISTICS_BPS_SCALE),
        clamp_i128_to_i64(reflected[2].saturating_mul(restitution_bps) / BALLISTICS_BPS_SCALE),
    );

    if post_vel.length_sq_i128() < min_speed_sq.max(0) {
        return RicochetOutcome::Stopped {
            reason: StopReason::LowSpeed,
        };
    }

    RicochetOutcome::Ricocheted { post_vel }
}

fn integrate_substep(
    position: &mut Vec3Milli,
    velocity: &mut Vec3Milli,
    gravity_mm_s2: i64,
    drag_bps: u16,
    dt_ms: u32,
) {
    let dt = i128::from(dt_ms);
    let dv_y = i128::from(gravity_mm_s2).saturating_mul(dt) / MILLI_SCALE;
    let mut vx = i128::from(velocity.x);
    let mut vy = i128::from(velocity.y).saturating_add(dv_y);
    let mut vz = i128::from(velocity.z);

    let clamped_drag_bps = i128::from(drag_bps.min(BALLISTICS_MAX_BPS));
    if clamped_drag_bps > 0 {
        let loss = clamped_drag_bps.saturating_mul(dt).min(DRAG_TIME_SCALE);
        let retain = DRAG_TIME_SCALE - loss;
        vx = vx.saturating_mul(retain) / DRAG_TIME_SCALE;
        vy = vy.saturating_mul(retain) / DRAG_TIME_SCALE;
        vz = vz.saturating_mul(retain) / DRAG_TIME_SCALE;
    }

    let next_vx = clamp_i128_to_i64(vx);
    let next_vy = clamp_i128_to_i64(vy);
    let next_vz = clamp_i128_to_i64(vz);

    let dx = i128::from(next_vx).saturating_mul(dt) / MILLI_SCALE;
    let dy = i128::from(next_vy).saturating_mul(dt) / MILLI_SCALE;
    let dz = i128::from(next_vz).saturating_mul(dt) / MILLI_SCALE;

    velocity.x = next_vx;
    velocity.y = next_vy;
    velocity.z = next_vz;

    position.x = clamp_i128_to_i64(i128::from(position.x).saturating_add(dx));
    position.y = clamp_i128_to_i64(i128::from(position.y).saturating_add(dy));
    position.z = clamp_i128_to_i64(i128::from(position.z).saturating_add(dz));
}

fn normalize_vec3_milli_bps(v: Vec3Milli) -> Option<[i128; 3]> {
    let components = [i128::from(v.x), i128::from(v.y), i128::from(v.z)];
    let len = vec3_length_u128(components);
    if len == 0 {
        return None;
    }
    Some([
        scale_signed_ratio(components[0], BALLISTICS_BPS_SCALE as u128, len),
        scale_signed_ratio(components[1], BALLISTICS_BPS_SCALE as u128, len),
        scale_signed_ratio(components[2], BALLISTICS_BPS_SCALE as u128, len),
    ])
}

fn vec3_length_u128(v: [i128; 3]) -> u128 {
    let ax = v[0].unsigned_abs();
    let ay = v[1].unsigned_abs();
    let az = v[2].unsigned_abs();
    let max_c = ax.max(ay).max(az);
    if max_c == 0 {
        return 0;
    }
    let shift = if max_c > (1_u128 << 61) {
        (128 - max_c.leading_zeros()).saturating_sub(61)
    } else {
        0
    };
    let sx = ax >> shift;
    let sy = ay >> shift;
    let sz = az >> shift;
    isqrt_u128(sx * sx + sy * sy + sz * sz) << shift
}

const fn isqrt_u128(n: u128) -> u128 {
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

fn scale_unsigned_ratio(value: u128, num: u128, den: u128) -> u128 {
    if value == 0 || num == 0 || den == 0 {
        return 0;
    }
    if let Some(prod) = value.checked_mul(num) {
        prod / den
    } else {
        let shift_v = (128 - value.leading_zeros()).saturating_sub(64);
        let shift_n = (128 - num.leading_zeros()).saturating_sub(64);
        let total_shift = shift_v + shift_n;
        let sv = value >> shift_v;
        let sn = num >> shift_n;
        let sd = (den >> total_shift).max(1);
        (sv * sn) / sd
    }
}

fn scale_signed_ratio(component: i128, num: u128, den: u128) -> i128 {
    if component == 0 || num == 0 || den == 0 {
        return 0;
    }
    let neg = component < 0;
    let mag = scale_unsigned_ratio(component.unsigned_abs(), num, den);
    let capped = mag.min(i128::MAX as u128) as i128;
    if neg { -capped } else { capped }
}

#[inline]
const fn clamp_i128_to_i64(value: i128) -> i64 {
    if value > i64::MAX as i128 {
        i64::MAX
    } else if value < i64::MIN as i128 {
        i64::MIN
    } else {
        value as i64
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vec3_milli_length_and_saturation_never_overflow() {
        let v = Vec3Milli::new(3_000, 4_000, 0);
        assert_eq!(v.length_sq_i128(), 25_000_000);
        assert_eq!(v.length_milli(), 5_000);

        let extreme = Vec3Milli::new(i64::MAX, i64::MIN, i64::MAX);
        assert!(extreme.length_sq_i128() > 0);
        assert!(extreme.length_milli() > 0);
        assert_eq!(
            Vec3Milli::new(i64::MAX, 0, 0).saturating_add(Vec3Milli::new(10, 0, 0)),
            Vec3Milli::new(i64::MAX, 0, 0)
        );
    }

    #[test]
    fn normalize_vec3_milli_handles_zero_and_large_unnormalized_vectors() {
        assert_eq!(normalize_vec3_milli_bps(Vec3Milli::ZERO), None);
        assert_eq!(
            normalize_vec3_milli_bps(Vec3Milli::new(0, 50_000, 0)),
            Some([0, 10_000, 0])
        );
        let diag = normalize_vec3_milli_bps(Vec3Milli::new(300_000, 400_000, 0))
            .expect("non-zero normal must normalize");
        assert_eq!(diag, [6_000, 8_000, 0]);
        let huge = normalize_vec3_milli_bps(Vec3Milli::new(i64::MAX, 0, 0))
            .expect("extreme normal must normalize without overflow");
        assert_eq!(huge[0], 10_000);
        assert_eq!(huge[1], 0);
        assert_eq!(huge[2], 0);
    }

    #[test]
    fn integrate_substep_applies_gravity_and_linear_drag_deterministically() {
        let mut pos = Vec3Milli::ZERO;
        let mut vel = Vec3Milli::new(10_000, 0, 0);
        integrate_substep(&mut pos, &mut vel, -10_000, 1_000, 100);
        assert_eq!(vel, Vec3Milli::new(9_900, -990, 0));
        assert_eq!(pos, Vec3Milli::new(990, -99, 0));
    }
}
