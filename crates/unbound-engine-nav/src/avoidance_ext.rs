use unbound_engine_core::hash::canonical_f32_bits;
use unbound_engine_core::math::{Vec2, Vec3};

use crate::avoidance::AvoidanceAgent;

const EPSILON: f32 = 1.0e-5;
const DEFAULT_RADIUS: f32 = 0.4;
const DEFAULT_MAX_ACCELERATION: f32 = 24.0;
const MIN_COLLISION_DT: f32 = 0.05;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum AvoidancePriority {
    Yielding,
    #[default]
    Normal,
    High,
    Immovable,
}

impl AvoidancePriority {
    #[must_use]
    pub const fn weight(self) -> f32 {
        match self {
            Self::Yielding => 0.25,
            Self::Normal => 1.0,
            Self::High => 4.0,
            Self::Immovable => 1_000_000.0,
        }
    }

    #[must_use]
    pub fn responsibility_against(self, other: Self) -> f32 {
        match (self, other) {
            (Self::Immovable, _) => 0.0,
            (_, Self::Immovable) => 1.0,
            _ => {
                let w_self = self.weight();
                let w_other = other.weight();
                w_other / (w_self + w_other)
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct AvoidanceAgentState {
    pub agent_id: u64,
    pub position: Vec3,
    pub velocity: Vec3,
    pub preferred_velocity: Vec3,
    pub radius: f32,
    pub max_speed: f32,
    pub max_acceleration: f32,
    pub priority: AvoidancePriority,
}

impl AvoidanceAgentState {
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn new(
        agent_id: u64,
        position: Vec3,
        velocity: Vec3,
        preferred_velocity: Vec3,
        radius: f32,
        max_speed: f32,
        max_acceleration: f32,
        priority: AvoidancePriority,
    ) -> Self {
        Self {
            agent_id,
            position,
            velocity,
            preferred_velocity,
            radius,
            max_speed,
            max_acceleration,
            priority,
        }
    }

    #[must_use]
    pub fn from_avoidance_agent(
        agent: AvoidanceAgent,
        priority: AvoidancePriority,
        max_acceleration: f32,
    ) -> Self {
        Self {
            agent_id: agent.entity_id,
            position: agent.position,
            velocity: agent.velocity,
            preferred_velocity: agent.preferred_velocity,
            radius: agent.radius,
            max_speed: agent.max_speed,
            max_acceleration,
            priority,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct AvoidanceExtConfig {
    pub time_horizon: f32,
    pub neighbor_distance: f32,
    pub max_neighbors: usize,
    pub min_clearance_margin: f32,
    pub dt: f32,
    pub deadlock_facing_threshold: f32,
    pub deadlock_speed_ratio: f32,
    pub deadlock_perturbation_strength: f32,
    pub penetration_stiffness: f32,
}

impl Default for AvoidanceExtConfig {
    fn default() -> Self {
        Self {
            time_horizon: 2.0,
            neighbor_distance: 6.0,
            max_neighbors: 16,
            min_clearance_margin: 0.06,
            dt: 1.0 / 60.0,
            deadlock_facing_threshold: -0.65,
            deadlock_speed_ratio: 0.35,
            deadlock_perturbation_strength: 0.45,
            penetration_stiffness: 1.5,
        }
    }
}

impl AvoidanceExtConfig {
    #[must_use]
    pub fn sanitized(self) -> Self {
        let fallback = Self::default();
        Self {
            time_horizon: if self.time_horizon.is_finite() && self.time_horizon > 0.0 {
                self.time_horizon
            } else {
                fallback.time_horizon
            },
            neighbor_distance: if self.neighbor_distance.is_finite()
                && self.neighbor_distance >= 0.0
            {
                self.neighbor_distance
            } else {
                fallback.neighbor_distance
            },
            max_neighbors: self.max_neighbors,
            min_clearance_margin: if self.min_clearance_margin.is_finite()
                && self.min_clearance_margin >= 0.0
            {
                self.min_clearance_margin
            } else {
                fallback.min_clearance_margin
            },
            dt: if self.dt.is_finite() && self.dt > 0.0 {
                self.dt
            } else {
                fallback.dt
            },
            deadlock_facing_threshold: if self.deadlock_facing_threshold.is_finite()
                && (-1.0..=0.0).contains(&self.deadlock_facing_threshold)
            {
                self.deadlock_facing_threshold
            } else {
                fallback.deadlock_facing_threshold
            },
            deadlock_speed_ratio: if self.deadlock_speed_ratio.is_finite()
                && (0.0..=1.0).contains(&self.deadlock_speed_ratio)
            {
                self.deadlock_speed_ratio
            } else {
                fallback.deadlock_speed_ratio
            },
            deadlock_perturbation_strength: if self.deadlock_perturbation_strength.is_finite()
                && self.deadlock_perturbation_strength >= 0.0
            {
                self.deadlock_perturbation_strength.min(2.0)
            } else {
                fallback.deadlock_perturbation_strength
            },
            penetration_stiffness: if self.penetration_stiffness.is_finite()
                && self.penetration_stiffness > 0.0
            {
                self.penetration_stiffness.min(10.0)
            } else {
                fallback.penetration_stiffness
            },
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct AvoidanceSolveOutcome {
    pub agent_id: u64,
    pub velocity: Vec3,
    pub deadlock_perturbed: bool,
}

#[derive(Debug, Clone, Copy)]
struct SanitizedAgentState {
    agent_id: u64,
    pos_xz: Vec2,
    vel_xz: Vec2,
    pref_xz: Vec2,
    pref_y: f32,
    radius: f32,
    max_speed: f32,
    max_acceleration: Option<f32>,
    priority: AvoidancePriority,
}

#[derive(Debug, Clone, Copy)]
struct OrcaLine {
    point: Vec2,
    direction: Vec2,
}

#[derive(Debug, Default, Clone)]
pub struct PriorityAvoidanceScratch {
    sorted_agents: Vec<SanitizedAgentState>,
    sort_staging: Vec<(u64, usize, SanitizedAgentState)>,
    neighbors: Vec<(u32, u64, SanitizedAgentState)>,
    orca_lines: Vec<OrcaLine>,
    proj_lines: Vec<OrcaLine>,
}

impl PriorityAvoidanceScratch {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn clear(&mut self) {
        self.sorted_agents.clear();
        self.sort_staging.clear();
        self.neighbors.clear();
        self.orca_lines.clear();
        self.proj_lines.clear();
    }
}

#[must_use]
pub fn solve_priority_avoidance(
    agents: &[AvoidanceAgentState],
    config: AvoidanceExtConfig,
) -> Vec<AvoidanceSolveOutcome> {
    let mut scratch = PriorityAvoidanceScratch::new();
    let mut out = Vec::with_capacity(agents.len());
    solve_priority_avoidance_into(agents, config, &mut scratch, &mut out);
    out
}

pub fn solve_priority_avoidance_into(
    agents: &[AvoidanceAgentState],
    config: AvoidanceExtConfig,
    scratch: &mut PriorityAvoidanceScratch,
    out: &mut Vec<AvoidanceSolveOutcome>,
) {
    out.clear();
    scratch.sorted_agents.clear();

    let cfg = config.sanitized();

    let mut strictly_sorted = true;
    let mut prev_id = 0_u64;
    for (idx, &agent) in agents.iter().enumerate() {
        let sanitized = sanitize_agent_state(agent);
        if idx > 0 && sanitized.agent_id <= prev_id {
            strictly_sorted = false;
        }
        prev_id = sanitized.agent_id;
        scratch.sorted_agents.push(sanitized);
    }

    if scratch.sorted_agents.is_empty() {
        return;
    }

    if !strictly_sorted {
        scratch.sort_staging.clear();
        for (idx, &sanitized) in scratch.sorted_agents.iter().enumerate() {
            scratch
                .sort_staging
                .push((sanitized.agent_id, idx, sanitized));
        }
        scratch
            .sort_staging
            .sort_unstable_by_key(|&(id, idx, _)| (id, idx));
        scratch.sorted_agents.clear();
        let len = scratch.sort_staging.len();
        for i in 0..len {
            let is_last =
                i + 1 == len || scratch.sort_staging[i + 1].0 != scratch.sort_staging[i].0;
            if is_last {
                scratch.sorted_agents.push(scratch.sort_staging[i].2);
            }
        }
    }

    let n = scratch.sorted_agents.len();
    out.reserve(n);

    for i in 0..n {
        let agent = scratch.sorted_agents[i];
        let clamped_pref = clamp_vec2(agent.pref_xz, agent.max_speed);

        if agent.max_speed <= 0.0 {
            out.push(AvoidanceSolveOutcome {
                agent_id: agent.agent_id,
                velocity: Vec3::new(0.0, agent.pref_y, 0.0),
                deadlock_perturbed: false,
            });
            continue;
        }

        if agent.priority == AvoidancePriority::Immovable || cfg.max_neighbors == 0 {
            let final_xz = apply_velocity_limits(
                agent.vel_xz,
                clamped_pref,
                agent.max_speed,
                agent.max_acceleration,
                cfg.dt,
            );
            out.push(AvoidanceSolveOutcome {
                agent_id: agent.agent_id,
                velocity: Vec3::new(
                    sanitize_f32(final_xz.x, 0.0),
                    agent.pref_y,
                    sanitize_f32(final_xz.y, 0.0),
                ),
                deadlock_perturbed: false,
            });
            continue;
        }

        scratch.neighbors.clear();
        for &other in &scratch.sorted_agents {
            if other.agent_id == agent.agent_id {
                continue;
            }
            let max_range = cfg.neighbor_distance + agent.radius + other.radius;
            let rel_pos = other.pos_xz - agent.pos_xz;
            let dist_sq = rel_pos.length_squared();
            if dist_sq <= max_range * max_range {
                scratch
                    .neighbors
                    .push((canonical_f32_bits(dist_sq), other.agent_id, other));
            }
        }

        if scratch.neighbors.len() > cfg.max_neighbors {
            let k = cfg.max_neighbors;
            scratch
                .neighbors
                .select_nth_unstable_by_key(k, |&(dist_bits, id, _)| (dist_bits, id));
            scratch.neighbors.truncate(k);
        }
        scratch
            .neighbors
            .sort_unstable_by_key(|&(dist_bits, id, _)| (dist_bits, id));

        let (perturbation, deadlock_perturbed) =
            compute_deadlock_perturbation(agent, clamped_pref, &scratch.neighbors, cfg);

        scratch.orca_lines.clear();
        for &(_, _, other) in &scratch.neighbors {
            let responsibility = agent.priority.responsibility_against(other.priority);
            if responsibility <= 0.0 {
                continue;
            }
            let line = build_orca_line(agent, other, responsibility, cfg);
            scratch.orca_lines.push(line);
        }

        let opt_velocity = clamp_vec2(clamped_pref + perturbation, agent.max_speed);
        let mut solved_xz = opt_velocity;
        let line_fail = linear_program_2(
            &scratch.orca_lines,
            agent.max_speed,
            opt_velocity,
            false,
            &mut solved_xz,
        );
        if line_fail < scratch.orca_lines.len() {
            linear_program_3(
                &scratch.orca_lines,
                line_fail,
                agent.max_speed,
                &mut solved_xz,
                &mut scratch.proj_lines,
            );
        }

        let final_xz = apply_velocity_limits(
            agent.vel_xz,
            solved_xz,
            agent.max_speed,
            agent.max_acceleration,
            cfg.dt,
        );

        out.push(AvoidanceSolveOutcome {
            agent_id: agent.agent_id,
            velocity: Vec3::new(
                sanitize_f32(final_xz.x, 0.0),
                agent.pref_y,
                sanitize_f32(final_xz.y, 0.0),
            ),
            deadlock_perturbed,
        });
    }
}

fn compute_deadlock_perturbation(
    agent: SanitizedAgentState,
    clamped_pref: Vec2,
    neighbors: &[(u32, u64, SanitizedAgentState)],
    cfg: AvoidanceExtConfig,
) -> (Vec2, bool) {
    if cfg.deadlock_perturbation_strength <= 0.0 {
        return (Vec2::ZERO, false);
    }

    let pref_speed = clamped_pref.length();
    if pref_speed <= EPSILON {
        return (Vec2::ZERO, false);
    }
    let pref_dir = clamped_pref / pref_speed;
    let right_dir = Vec2::new(-pref_dir.y, pref_dir.x);

    let mut total_perturbation = Vec2::ZERO;
    let mut triggered = false;

    for &(_, _, other) in neighbors {
        let responsibility = agent.priority.responsibility_against(other.priority);
        if responsibility <= 0.0 {
            continue;
        }

        let rel_pos = other.pos_xz - agent.pos_xz;
        let dist = rel_pos.length();
        let combined_radius = agent.radius + other.radius + cfg.min_clearance_margin;
        let detect_range = (combined_radius * 4.5).max(cfg.neighbor_distance * 0.75);
        if dist > detect_range {
            continue;
        }

        let other_pref = clamp_vec2(other.pref_xz, other.max_speed);
        let other_pref_speed = other_pref.length();
        let other_pref_dir = if other_pref_speed > EPSILON {
            other_pref / other_pref_speed
        } else {
            Vec2::ZERO
        };

        let dir_to_other = if dist > EPSILON {
            rel_pos / dist
        } else if agent.agent_id < other.agent_id {
            pref_dir
        } else {
            -pref_dir
        };

        let in_front = dir_to_other.dot(pref_dir) > 0.65;
        let lateral_alignment = det_vec2(pref_dir, dir_to_other).abs();
        let opposing = other_pref_speed > EPSILON
            && pref_dir.dot(other_pref_dir) <= cfg.deadlock_facing_threshold;
        let blocked_stationary =
            other_pref_speed <= EPSILON && in_front && dist < combined_radius * 2.5;
        let stalled_forward = agent.vel_xz.dot(pref_dir) < pref_speed * cfg.deadlock_speed_ratio;

        let is_symmetric_head_on = opposing && in_front && lateral_alignment < 0.3;
        let is_congested_stall = (opposing || blocked_stationary) && in_front && stalled_forward;

        if !is_symmetric_head_on && !is_congested_stall {
            continue;
        }

        triggered = true;
        let proximity = 1.0 - (dist / detect_range).clamp(0.0, 1.0);
        let id_parity_scale = if (agent.agent_id & 1) == 1 {
            1.15
        } else {
            0.85
        };
        let order_scale = if agent.agent_id > other.agent_id {
            1.1
        } else {
            0.9
        };
        let side_sign = if dist <= EPSILON {
            if agent.agent_id < other.agent_id {
                1.0
            } else {
                -1.0
            }
        } else {
            1.0
        };

        let magnitude = pref_speed
            * cfg.deadlock_perturbation_strength
            * (0.35 + 0.65 * proximity)
            * responsibility.max(0.25)
            * id_parity_scale
            * order_scale;

        total_perturbation += right_dir * (side_sign * magnitude);
    }

    (total_perturbation, triggered)
}

fn build_orca_line(
    agent: SanitizedAgentState,
    other: SanitizedAgentState,
    responsibility: f32,
    cfg: AvoidanceExtConfig,
) -> OrcaLine {
    let rel_pos = other.pos_xz - agent.pos_xz;
    let rel_vel = agent.vel_xz - other.vel_xz;
    let dist_sq = rel_pos.length_squared();
    let combined_radius = agent.radius + other.radius + cfg.min_clearance_margin;
    let combined_radius_sq = combined_radius * combined_radius;

    let (direction, u) = if dist_sq > combined_radius_sq {
        let inv_time_horizon = 1.0 / cfg.time_horizon;
        let w = rel_vel - rel_pos * inv_time_horizon;
        let w_len_sq = w.length_squared();
        let dot_product = w.dot(rel_pos);

        if dot_product < 0.0 && dot_product * dot_product > combined_radius_sq * w_len_sq {
            let w_len = w_len_sq.sqrt();
            let unit_w = if w_len > EPSILON {
                w / w_len
            } else {
                deterministic_fallback_dir(rel_pos, agent.agent_id, other.agent_id)
            };
            let dir = Vec2::new(unit_w.y, -unit_w.x);
            let correction = unit_w * (combined_radius * inv_time_horizon - w_len);
            (dir, correction)
        } else {
            let leg = (dist_sq - combined_radius_sq).max(0.0).sqrt();
            let dir = if det_vec2(rel_pos, w) > 0.0 {
                Vec2::new(
                    rel_pos.x * leg - rel_pos.y * combined_radius,
                    rel_pos.x * combined_radius + rel_pos.y * leg,
                ) / dist_sq
            } else {
                -Vec2::new(
                    rel_pos.x * leg + rel_pos.y * combined_radius,
                    -rel_pos.x * combined_radius + rel_pos.y * leg,
                ) / dist_sq
            };
            let dot_product_2 = rel_vel.dot(dir);
            let correction = dir * dot_product_2 - rel_vel;
            (dir, correction)
        }
    } else {
        let inv_time_step = cfg.penetration_stiffness / cfg.dt.max(MIN_COLLISION_DT);
        let w = rel_vel - rel_pos * inv_time_step;
        let w_len = w.length();
        let unit_w = if w_len > EPSILON {
            w / w_len
        } else {
            deterministic_fallback_dir(-rel_pos, agent.agent_id, other.agent_id)
        };
        let dir = Vec2::new(unit_w.y, -unit_w.x);
        let correction = unit_w * (combined_radius * inv_time_step - w_len);
        (dir, correction)
    };

    let norm_dir = direction.normalize_or_zero();
    let safe_dir = if norm_dir.length_squared() > 0.5 {
        norm_dir
    } else {
        Vec2::new(0.0, 1.0)
    };

    OrcaLine {
        point: agent.vel_xz + u * responsibility,
        direction: safe_dir,
    }
}

fn deterministic_fallback_dir(preferred: Vec2, agent_id: u64, other_id: u64) -> Vec2 {
    let len = preferred.length();
    if len > EPSILON {
        preferred / len
    } else if agent_id < other_id {
        Vec2::new(-1.0, 0.0)
    } else {
        Vec2::new(1.0, 0.0)
    }
}

fn linear_program_1(
    lines: &[OrcaLine],
    line_no: usize,
    radius: f32,
    opt_velocity: Vec2,
    direction_opt: bool,
    result: &mut Vec2,
) -> bool {
    let line = lines[line_no];
    let dot_product = line.point.dot(line.direction);
    let discriminant = dot_product * dot_product + radius * radius - line.point.length_squared();
    if discriminant < 0.0 {
        return false;
    }

    let sqrt_discriminant = discriminant.sqrt();
    let mut t_left = -dot_product - sqrt_discriminant;
    let mut t_right = -dot_product + sqrt_discriminant;

    for other in &lines[..line_no] {
        let denominator = det_vec2(line.direction, other.direction);
        let numerator = det_vec2(other.direction, line.point - other.point);

        if denominator.abs() <= EPSILON {
            if numerator < 0.0 {
                return false;
            }
            continue;
        }

        let t = numerator / denominator;
        if denominator >= 0.0 {
            t_right = t_right.min(t);
        } else {
            t_left = t_left.max(t);
        }

        if t_left > t_right {
            return false;
        }
    }

    if direction_opt {
        if opt_velocity.dot(line.direction) > 0.0 {
            *result = line.point + line.direction * t_right;
        } else {
            *result = line.point + line.direction * t_left;
        }
    } else {
        let t = line.direction.dot(opt_velocity - line.point);
        let clamped_t = t.clamp(t_left, t_right);
        *result = line.point + line.direction * clamped_t;
    }

    true
}

fn linear_program_2(
    lines: &[OrcaLine],
    radius: f32,
    opt_velocity: Vec2,
    direction_opt: bool,
    result: &mut Vec2,
) -> usize {
    if direction_opt {
        *result = opt_velocity * radius;
    } else if opt_velocity.length_squared() > radius * radius {
        *result = opt_velocity.normalize_or_zero() * radius;
    } else {
        *result = opt_velocity;
    }

    for (i, line) in lines.iter().enumerate() {
        if det_vec2(line.direction, line.point - *result) > 0.0 {
            let temp_result = *result;
            if !linear_program_1(lines, i, radius, opt_velocity, direction_opt, result) {
                *result = temp_result;
                return i;
            }
        }
    }

    lines.len()
}

fn linear_program_3(
    lines: &[OrcaLine],
    begin_line: usize,
    radius: f32,
    result: &mut Vec2,
    proj_lines: &mut Vec<OrcaLine>,
) {
    let mut distance = 0.0_f32;

    for i in begin_line..lines.len() {
        let line_i = lines[i];
        if det_vec2(line_i.direction, line_i.point - *result) > distance {
            proj_lines.clear();

            for line_j in &lines[..i] {
                let determinant = det_vec2(line_i.direction, line_j.direction);
                let point = if determinant.abs() <= EPSILON {
                    if line_i.direction.dot(line_j.direction) > 0.0 {
                        continue;
                    }
                    (line_i.point + line_j.point) * 0.5
                } else {
                    line_i.point
                        + line_i.direction
                            * (det_vec2(line_j.direction, line_i.point - line_j.point)
                                / determinant)
                };

                let dir = (line_j.direction - line_i.direction).normalize_or_zero();
                if dir.length_squared() > 0.5 {
                    proj_lines.push(OrcaLine {
                        point,
                        direction: dir,
                    });
                }
            }

            let temp_result = *result;
            let opt_dir = Vec2::new(-line_i.direction.y, line_i.direction.x);
            if linear_program_2(proj_lines, radius, opt_dir, true, result) < proj_lines.len() {
                *result = temp_result;
            }
            distance = det_vec2(line_i.direction, line_i.point - *result);
        }
    }
}

fn sanitize_agent_state(agent: AvoidanceAgentState) -> SanitizedAgentState {
    let radius = if agent.radius.is_finite() && agent.radius > 0.0 {
        agent.radius
    } else {
        DEFAULT_RADIUS
    };
    let max_speed = if agent.max_speed.is_finite() && agent.max_speed >= 0.0 {
        agent.max_speed
    } else {
        0.0
    };
    let max_acceleration =
        if agent.max_acceleration.is_infinite() && agent.max_acceleration.is_sign_positive() {
            None
        } else if agent.max_acceleration.is_finite() && agent.max_acceleration > 0.0 {
            Some(agent.max_acceleration)
        } else {
            Some(DEFAULT_MAX_ACCELERATION)
        };

    SanitizedAgentState {
        agent_id: agent.agent_id,
        pos_xz: Vec2::new(
            sanitize_f32(agent.position.x, 0.0),
            sanitize_f32(agent.position.z, 0.0),
        ),
        vel_xz: Vec2::new(
            sanitize_f32(agent.velocity.x, 0.0),
            sanitize_f32(agent.velocity.z, 0.0),
        ),
        pref_xz: Vec2::new(
            sanitize_f32(agent.preferred_velocity.x, 0.0),
            sanitize_f32(agent.preferred_velocity.z, 0.0),
        ),
        pref_y: sanitize_f32(agent.preferred_velocity.y, 0.0),
        radius,
        max_speed,
        max_acceleration,
        priority: agent.priority,
    }
}

#[inline]
fn apply_velocity_limits(
    current_vel: Vec2,
    target_vel: Vec2,
    max_speed: f32,
    max_acceleration: Option<f32>,
    dt: f32,
) -> Vec2 {
    let safe_cur = Vec2::new(
        sanitize_f32(current_vel.x, 0.0),
        sanitize_f32(current_vel.y, 0.0),
    );
    let safe_target = clamp_vec2(target_vel, max_speed);
    let accel_limited = match max_acceleration {
        Some(max_accel) => {
            let max_delta = sanitize_f32(max_accel * dt, 0.0).max(0.0);
            let delta = clamp_vec2(safe_target - safe_cur, max_delta);
            safe_cur + delta
        }
        None => safe_target,
    };
    clamp_vec2(accel_limited, max_speed)
}

#[inline]
fn det_vec2(a: Vec2, b: Vec2) -> f32 {
    a.x * b.y - a.y * b.x
}

#[inline]
fn sanitize_f32(value: f32, fallback: f32) -> f32 {
    if value.is_finite() {
        if value == 0.0 { 0.0 } else { value }
    } else {
        fallback
    }
}

#[inline]
fn clamp_vec2(v: Vec2, max_len: f32) -> Vec2 {
    let safe = Vec2::new(sanitize_f32(v.x, 0.0), sanitize_f32(v.y, 0.0));
    let len_sq = safe.length_squared();
    if max_len > 0.0 && len_sq > max_len * max_len {
        let clamped = safe.normalize_or_zero() * max_len;
        Vec2::new(sanitize_f32(clamped.x, 0.0), sanitize_f32(clamped.y, 0.0))
    } else if max_len <= 0.0 {
        Vec2::ZERO
    } else {
        safe
    }
}
