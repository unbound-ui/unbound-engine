use std::collections::BTreeMap;

use unbound_engine_core::math::{Vec2, Vec3};

const GRID_MIN_AGENTS: usize = 17;
const GRID_NO_NEXT: u32 = u32::MAX;
const GRID_MAX_ABS_CELL: f64 = 1.0e9;

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct LocalAvoidanceConfig {
    pub time_horizon: f32,
    pub neighbor_distance: f32,
    pub max_neighbors: usize,
    pub repulsion_strength: f32,
    pub lateral_bias_strength: f32,
    pub min_clearance_margin: f32,
}

impl Default for LocalAvoidanceConfig {
    fn default() -> Self {
        Self {
            time_horizon: 1.5,
            neighbor_distance: 4.5,
            max_neighbors: 12,
            repulsion_strength: 2.5,
            lateral_bias_strength: 0.55,
            min_clearance_margin: 0.08,
        }
    }
}

impl LocalAvoidanceConfig {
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
            repulsion_strength: if self.repulsion_strength.is_finite()
                && self.repulsion_strength >= 0.0
            {
                self.repulsion_strength
            } else {
                fallback.repulsion_strength
            },
            lateral_bias_strength: if self.lateral_bias_strength.is_finite()
                && self.lateral_bias_strength >= 0.0
            {
                self.lateral_bias_strength
            } else {
                fallback.lateral_bias_strength
            },
            min_clearance_margin: if self.min_clearance_margin.is_finite()
                && self.min_clearance_margin >= 0.0
            {
                self.min_clearance_margin
            } else {
                fallback.min_clearance_margin
            },
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct AvoidanceAgent {
    pub entity_id: u64,
    pub position: Vec3,
    pub velocity: Vec3,
    pub preferred_velocity: Vec3,
    pub radius: f32,
    pub max_speed: f32,
}

impl AvoidanceAgent {
    #[must_use]
    pub fn new(
        entity_id: u64,
        position: Vec3,
        velocity: Vec3,
        preferred_velocity: Vec3,
        radius: f32,
        max_speed: f32,
    ) -> Self {
        Self {
            entity_id,
            position,
            velocity,
            preferred_velocity,
            radius,
            max_speed,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct SanitizedAgent {
    entity_id: u64,
    pos_xz: Vec2,
    vel_xz: Vec2,
    pref_xz: Vec2,
    pref_y: f32,
    radius: f32,
    max_speed: f32,
}

#[derive(Debug, Clone, Copy, Default)]
struct GridSlot {
    generation: u32,
    cx: i64,
    cz: i64,
    head: u32,
}

/// Reusable zero-allocation workspace for [`DeterministicLocalAvoidanceSolver::solve_into`].
#[derive(Debug, Default, Clone)]
pub struct AvoidanceScratch {
    sorted_agents: Vec<SanitizedAgent>,
    sort_staging: Vec<(u64, usize, SanitizedAgent)>,
    neighbors: Vec<(u32, u64, SanitizedAgent)>,
    grid_slots: Vec<GridSlot>,
    grid_generation: u32,
    agent_next: Vec<u32>,
    agent_cells: Vec<(i64, i64)>,
}

impl AvoidanceScratch {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn clear(&mut self) {
        self.sorted_agents.clear();
        self.sort_staging.clear();
        self.neighbors.clear();
        self.agent_next.clear();
        self.agent_cells.clear();
        self.bump_grid_generation();
    }

    fn bump_grid_generation(&mut self) {
        self.grid_generation = self.grid_generation.wrapping_add(1);
        if self.grid_generation == 0 {
            for slot in &mut self.grid_slots {
                slot.generation = 0;
            }
            self.grid_generation = 1;
        }
    }

    fn build_spatial_grid(&mut self, neighbor_distance: f32) -> bool {
        let n = self.sorted_agents.len();
        if n < GRID_MIN_AGENTS || n >= u32::MAX as usize {
            return false;
        }

        let mut max_radius = 0.0_f32;
        for agent in &self.sorted_agents {
            if agent.radius > max_radius {
                max_radius = agent.radius;
            }
        }

        let cell_size =
            (f64::from(neighbor_distance) + 2.0 * f64::from(max_radius) + 1.0e-3).max(0.5);
        if !cell_size.is_finite() || cell_size <= 0.0 {
            return false;
        }
        let inv_cell = 1.0 / cell_size;

        self.agent_cells.clear();
        for agent in &self.sorted_agents {
            let fx = (f64::from(agent.pos_xz.x) * inv_cell).floor();
            let fz = (f64::from(agent.pos_xz.y) * inv_cell).floor();
            if !fx.is_finite()
                || !fz.is_finite()
                || fx.abs() >= GRID_MAX_ABS_CELL
                || fz.abs() >= GRID_MAX_ABS_CELL
            {
                return false;
            }
            self.agent_cells.push((fx as i64, fz as i64));
        }

        let required = n.saturating_mul(2).max(64).next_power_of_two();
        if self.grid_slots.len() < required {
            self.grid_slots.resize(required, GridSlot::default());
        }
        self.bump_grid_generation();
        let generation = self.grid_generation;
        let mask = self.grid_slots.len() - 1;

        self.agent_next.clear();
        self.agent_next.resize(n, GRID_NO_NEXT);

        for i in 0..n {
            let (cx, cz) = self.agent_cells[i];
            let mut idx = (mix_cell_coords(cx, cz) as usize) & mask;
            loop {
                let slot = &mut self.grid_slots[idx];
                if slot.generation != generation {
                    slot.generation = generation;
                    slot.cx = cx;
                    slot.cz = cz;
                    slot.head = i as u32;
                    self.agent_next[i] = GRID_NO_NEXT;
                    break;
                }
                if slot.cx == cx && slot.cz == cz {
                    self.agent_next[i] = slot.head;
                    slot.head = i as u32;
                    break;
                }
                idx = (idx + 1) & mask;
            }
        }

        true
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DeterministicLocalAvoidanceSolver {
    config: LocalAvoidanceConfig,
}

impl Default for DeterministicLocalAvoidanceSolver {
    fn default() -> Self {
        Self::new(LocalAvoidanceConfig::default())
    }
}

impl DeterministicLocalAvoidanceSolver {
    #[must_use]
    pub fn new(config: LocalAvoidanceConfig) -> Self {
        Self {
            config: config.sanitized(),
        }
    }

    #[must_use]
    pub const fn config(&self) -> LocalAvoidanceConfig {
        self.config
    }

    #[must_use]
    pub fn solve(&self, agents: &[AvoidanceAgent]) -> BTreeMap<u64, Vec3> {
        let mut scratch = AvoidanceScratch::new();
        let mut out_vec = Vec::with_capacity(agents.len());
        self.solve_into(agents, &mut scratch, &mut out_vec);
        out_vec.into_iter().collect()
    }

    #[must_use]
    pub fn solve_sorted(&self, agents: &[AvoidanceAgent]) -> Vec<(u64, Vec3)> {
        let mut scratch = AvoidanceScratch::new();
        let mut out = Vec::with_capacity(agents.len());
        self.solve_into(agents, &mut scratch, &mut out);
        out
    }

    pub fn solve_into(
        &self,
        agents: &[AvoidanceAgent],
        scratch: &mut AvoidanceScratch,
        out: &mut Vec<(u64, Vec3)>,
    ) {
        self.solve_iter_into(agents.iter().copied(), scratch, out);
    }

    pub fn solve_iter_into<I>(
        &self,
        agents: I,
        scratch: &mut AvoidanceScratch,
        out: &mut Vec<(u64, Vec3)>,
    ) where
        I: IntoIterator<Item = AvoidanceAgent>,
    {
        out.clear();
        scratch.sorted_agents.clear();

        let mut strictly_sorted = true;
        let mut prev_id = 0_u64;
        for (idx, agent) in agents.into_iter().enumerate() {
            let sanitized = sanitize_agent(agent);
            if idx > 0 && sanitized.entity_id <= prev_id {
                strictly_sorted = false;
            }
            prev_id = sanitized.entity_id;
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
                    .push((sanitized.entity_id, idx, sanitized));
            }
            scratch
                .sort_staging
                .sort_unstable_by_key(|&(id, idx, _)| (id, idx));
            scratch.sorted_agents.clear();
            let len = scratch.sort_staging.len();
            for i in 0..len {
                let is_last_for_id =
                    i + 1 == len || scratch.sort_staging[i + 1].0 != scratch.sort_staging[i].0;
                if is_last_for_id {
                    scratch.sorted_agents.push(scratch.sort_staging[i].2);
                }
            }
        }

        let n = scratch.sorted_agents.len();
        out.reserve(n);

        let use_grid = self.config.max_neighbors > 0
            && scratch.build_spatial_grid(self.config.neighbor_distance);

        if use_grid {
            let mask = scratch.grid_slots.len() - 1;
            let generation = scratch.grid_generation;
            for i in 0..n {
                let agent = scratch.sorted_agents[i];
                let clamped_pref = clamp_vec2(agent.pref_xz, agent.max_speed);
                if agent.max_speed <= 0.0 {
                    out.push((
                        agent.entity_id,
                        Vec3::new(clamped_pref.x, agent.pref_y, clamped_pref.y),
                    ));
                    continue;
                }

                scratch.neighbors.clear();
                let (cx, cz) = scratch.agent_cells[i];
                for dz in -1_i64..=1_i64 {
                    let qz = cz + dz;
                    for dx in -1_i64..=1_i64 {
                        let qx = cx + dx;
                        let mut idx = (mix_cell_coords(qx, qz) as usize) & mask;
                        loop {
                            let slot = scratch.grid_slots[idx];
                            if slot.generation != generation {
                                break;
                            }
                            if slot.cx == qx && slot.cz == qz {
                                let mut cur = slot.head;
                                while cur != GRID_NO_NEXT {
                                    let other = scratch.sorted_agents[cur as usize];
                                    if other.entity_id != agent.entity_id {
                                        let max_range = self.config.neighbor_distance
                                            + agent.radius
                                            + other.radius;
                                        let rel_pos = other.pos_xz - agent.pos_xz;
                                        let dist_sq = rel_pos.length_squared();
                                        if dist_sq <= max_range * max_range {
                                            scratch.neighbors.push((
                                                canonical_f32_bits(dist_sq),
                                                other.entity_id,
                                                other,
                                            ));
                                        }
                                    }
                                    cur = scratch.agent_next[cur as usize];
                                }
                                break;
                            }
                            idx = (idx + 1) & mask;
                        }
                    }
                }

                self.select_and_sort_neighbors(&mut scratch.neighbors);
                let resolved = self.resolve_from_neighbors(agent, clamped_pref, &scratch.neighbors);
                out.push((agent.entity_id, resolved));
            }
        } else {
            for i in 0..n {
                let agent = scratch.sorted_agents[i];
                let clamped_pref = clamp_vec2(agent.pref_xz, agent.max_speed);
                if self.config.max_neighbors == 0 || agent.max_speed <= 0.0 {
                    out.push((
                        agent.entity_id,
                        Vec3::new(clamped_pref.x, agent.pref_y, clamped_pref.y),
                    ));
                    continue;
                }

                scratch.neighbors.clear();
                for &other in &scratch.sorted_agents {
                    if other.entity_id == agent.entity_id {
                        continue;
                    }
                    let max_range = self.config.neighbor_distance + agent.radius + other.radius;
                    let rel_pos = other.pos_xz - agent.pos_xz;
                    let dist_sq = rel_pos.length_squared();
                    if dist_sq <= max_range * max_range {
                        scratch.neighbors.push((
                            canonical_f32_bits(dist_sq),
                            other.entity_id,
                            other,
                        ));
                    }
                }

                self.select_and_sort_neighbors(&mut scratch.neighbors);
                let resolved = self.resolve_from_neighbors(agent, clamped_pref, &scratch.neighbors);
                out.push((agent.entity_id, resolved));
            }
        }
    }

    #[inline]
    fn select_and_sort_neighbors(&self, neighbors: &mut Vec<(u32, u64, SanitizedAgent)>) {
        if neighbors.len() > self.config.max_neighbors {
            let k = self.config.max_neighbors;
            neighbors.select_nth_unstable_by_key(k, |&(dist_bits, id, _)| (dist_bits, id));
            neighbors.truncate(k);
        }
        neighbors.sort_unstable_by_key(|&(dist_bits, id, _)| (dist_bits, id));
    }

    fn resolve_from_neighbors(
        &self,
        agent: SanitizedAgent,
        clamped_pref: Vec2,
        neighbors: &[(u32, u64, SanitizedAgent)],
    ) -> Vec3 {
        let mut avoidance_delta = Vec2::ZERO;
        let pref_speed = clamped_pref.length();
        let pref_dir = if pref_speed > 1e-5 {
            clamped_pref / pref_speed
        } else {
            Vec2::ZERO
        };

        for &(_, _, other) in neighbors {
            let rel_pos = other.pos_xz - agent.pos_xz;
            let dist_sq = rel_pos.length_squared();
            let dist = dist_sq.sqrt();
            let combined_radius = agent.radius + other.radius + self.config.min_clearance_margin;

            let dir_to_other = if dist > 1e-5 {
                rel_pos / dist
            } else if agent.entity_id < other.entity_id {
                Vec2::new(1.0, 0.0)
            } else {
                Vec2::new(-1.0, 0.0)
            };
            let right_tangent = Vec2::new(-dir_to_other.y, dir_to_other.x);

            if dist < combined_radius {
                let penetration = (combined_radius - dist) / combined_radius.max(1e-4);
                let push_speed =
                    agent.max_speed * self.config.repulsion_strength * (0.35 + penetration);
                avoidance_delta -= dir_to_other * push_speed;
                avoidance_delta += right_tangent
                    * (agent.max_speed * self.config.lateral_bias_strength * (0.4 + penetration));
                continue;
            }

            let agent_blend_vel = (agent.vel_xz + clamped_pref) * 0.5;
            let other_blend_vel = (other.vel_xz + clamp_vec2(other.pref_xz, other.max_speed)) * 0.5;
            let rel_vel = agent_blend_vel - other_blend_vel;
            let rel_vel_sq = rel_vel.length_squared();

            if rel_vel_sq > 1e-6 {
                let closing_dot = rel_pos.dot(rel_vel);
                if closing_dot > 0.0 {
                    let t_cpa = (closing_dot / rel_vel_sq).clamp(0.0, self.config.time_horizon);
                    let closest = rel_pos - rel_vel * t_cpa;
                    let closest_dist = closest.length();
                    if closest_dist < combined_radius {
                        let depth = (combined_radius - closest_dist) / combined_radius.max(1e-4);
                        let time_weight = (self.config.time_horizon - t_cpa + 0.15)
                            / (self.config.time_horizon + 0.15);
                        let urgency = depth * time_weight;
                        let avoid_normal = if closest_dist > 1e-3 {
                            -closest / closest_dist
                        } else {
                            right_tangent
                        };
                        avoidance_delta += avoid_normal
                            * (agent.max_speed * self.config.repulsion_strength * urgency);
                        avoidance_delta += right_tangent
                            * (agent.max_speed * self.config.lateral_bias_strength * urgency);
                    }
                }
            }

            let other_pref_dir = other.pref_xz.normalize_or_zero();
            if pref_dir.length_squared() > 0.5
                && other_pref_dir.length_squared() > 0.5
                && dir_to_other.dot(pref_dir) > 0.55
                && pref_dir.dot(other_pref_dir) < -0.35
                && dist < combined_radius * 3.5
            {
                let proximity = 1.0 - (dist / (combined_radius * 3.5)).clamp(0.0, 1.0);
                avoidance_delta += right_tangent
                    * (agent.max_speed * self.config.lateral_bias_strength * (0.25 + proximity));
            }
        }

        let resolved_xz = clamp_vec2(clamped_pref + avoidance_delta, agent.max_speed);
        Vec3::new(
            sanitize_f32(resolved_xz.x, 0.0),
            agent.pref_y,
            sanitize_f32(resolved_xz.y, 0.0),
        )
    }
}

#[inline]
const fn mix_cell_coords(cx: i64, cz: i64) -> u64 {
    let mut h = (cx as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15)
        ^ (cz as u64).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    h ^= h >> 30;
    h = h.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    h ^= h >> 27;
    h = h.wrapping_mul(0x94D0_49BB_1331_11EB);
    h ^ (h >> 31)
}

fn sanitize_agent(agent: AvoidanceAgent) -> SanitizedAgent {
    let radius = if agent.radius.is_finite() && agent.radius > 0.0 {
        agent.radius
    } else {
        0.4
    };
    let max_speed = if agent.max_speed.is_finite() && agent.max_speed >= 0.0 {
        agent.max_speed
    } else {
        0.0
    };
    SanitizedAgent {
        entity_id: agent.entity_id,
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
    }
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

#[inline]
fn canonical_f32_bits(value: f32) -> u32 {
    if value.is_nan() {
        0x7FC0_0000
    } else if value == 0.0 {
        0.0_f32.to_bits()
    } else {
        value.to_bits()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reference_solve_naive(
        solver: &DeterministicLocalAvoidanceSolver,
        agents: &[AvoidanceAgent],
    ) -> Vec<(u64, Vec3)> {
        let mut ordered = BTreeMap::new();
        for &agent in agents {
            ordered.insert(agent.entity_id, sanitize_agent(agent));
        }
        let sorted_agents: Vec<SanitizedAgent> = ordered.values().copied().collect();
        let mut out = Vec::with_capacity(sorted_agents.len());
        let mut neighbors = Vec::new();
        for &agent in &sorted_agents {
            let clamped_pref = clamp_vec2(agent.pref_xz, agent.max_speed);
            if solver.config.max_neighbors == 0 || agent.max_speed <= 0.0 {
                out.push((
                    agent.entity_id,
                    Vec3::new(clamped_pref.x, agent.pref_y, clamped_pref.y),
                ));
                continue;
            }
            neighbors.clear();
            for &other in &sorted_agents {
                if other.entity_id == agent.entity_id {
                    continue;
                }
                let max_range = solver.config.neighbor_distance + agent.radius + other.radius;
                let rel_pos = other.pos_xz - agent.pos_xz;
                let dist_sq = rel_pos.length_squared();
                if dist_sq <= max_range * max_range {
                    neighbors.push((canonical_f32_bits(dist_sq), other.entity_id, other));
                }
            }
            neighbors.sort_unstable_by_key(|&(dist_bits, id, _)| (dist_bits, id));
            if neighbors.len() > solver.config.max_neighbors {
                neighbors.truncate(solver.config.max_neighbors);
            }
            let resolved = solver.resolve_from_neighbors(agent, clamped_pref, &neighbors);
            out.push((agent.entity_id, resolved));
        }
        out
    }

    #[test]
    fn solver_is_invariant_to_input_slice_order() {
        let solver = DeterministicLocalAvoidanceSolver::default();
        let a = AvoidanceAgent::new(
            10,
            Vec3::new(0.0, 0.0, 0.0),
            Vec3::new(3.0, 0.0, 0.0),
            Vec3::new(3.0, 0.0, 0.0),
            0.4,
            4.0,
        );
        let b = AvoidanceAgent::new(
            20,
            Vec3::new(2.0, 0.0, 0.0),
            Vec3::new(-3.0, 0.0, 0.0),
            Vec3::new(-3.0, 0.0, 0.0),
            0.4,
            4.0,
        );
        let c = AvoidanceAgent::new(
            5,
            Vec3::new(1.0, 0.0, 1.2),
            Vec3::new(0.0, 0.0, -2.5),
            Vec3::new(0.0, 0.0, -2.5),
            0.4,
            4.0,
        );

        let forward = solver.solve(&[a, b, c]);
        let reversed = solver.solve(&[c, b, a]);
        assert_eq!(forward.len(), 3);
        for (&id, &v1) in &forward {
            let v2 = reversed[&id];
            assert_eq!(v1.x.to_bits(), v2.x.to_bits());
            assert_eq!(v1.y.to_bits(), v2.y.to_bits());
            assert_eq!(v1.z.to_bits(), v2.z.to_bits());
        }
    }

    #[test]
    fn head_on_pair_deflects_to_opposite_sides_without_nan() {
        let solver = DeterministicLocalAvoidanceSolver::default();
        let a = AvoidanceAgent::new(
            1,
            Vec3::new(0.0, 0.0, 0.0),
            Vec3::new(3.0, 0.0, 0.0),
            Vec3::new(3.0, 0.0, 0.0),
            0.4,
            4.0,
        );
        let b = AvoidanceAgent::new(
            2,
            Vec3::new(2.0, 0.0, 0.0),
            Vec3::new(-3.0, 0.0, 0.0),
            Vec3::new(-3.0, 0.0, 0.0),
            0.4,
            4.0,
        );

        let velocities = solver.solve(&[a, b]);
        let va = velocities[&1];
        let vb = velocities[&2];
        assert!(va.is_finite() && vb.is_finite());
        assert!(va.z > 0.05);
        assert!(vb.z < -0.05);
    }

    #[test]
    fn solver_sanitizes_non_finite_inputs() {
        let solver = DeterministicLocalAvoidanceSolver::new(LocalAvoidanceConfig {
            time_horizon: f32::NAN,
            neighbor_distance: f32::INFINITY,
            max_neighbors: 4,
            repulsion_strength: -2.0,
            lateral_bias_strength: f32::NAN,
            min_clearance_margin: f32::NEG_INFINITY,
        });
        let malformed = AvoidanceAgent::new(
            7,
            Vec3::new(f32::NAN, 0.0, f32::INFINITY),
            Vec3::new(f32::NEG_INFINITY, 0.0, f32::NAN),
            Vec3::new(f32::NAN, f32::INFINITY, 2.0),
            -1.0,
            f32::NAN,
        );
        let out = solver.solve(&[malformed]);
        assert_eq!(out[&7], Vec3::ZERO);
    }

    #[test]
    fn spatial_grid_200_agents_matches_naive_bit_for_bit() {
        let solver = DeterministicLocalAvoidanceSolver::default();
        let mut agents = Vec::with_capacity(200);
        for i in 0..200_u64 {
            let row = (i / 20) as f32;
            let col = (i % 20) as f32;
            let dir = if i % 2 == 0 { 1.0_f32 } else { -1.0_f32 };
            let radius = 0.35 + (i % 5) as f32 * 0.12;
            agents.push(AvoidanceAgent::new(
                1000 + ((i * 37) % 200),
                Vec3::new(col * 0.95 - 9.5, 0.0, row * 0.95 - 4.5),
                Vec3::new(dir * 2.4, 0.0, ((i % 7) as f32 - 3.0) * 0.35),
                Vec3::new(dir * 3.0, 0.0, ((i % 5) as f32 - 2.0) * 0.4),
                radius,
                3.5 + (i % 3) as f32 * 0.5,
            ));
        }

        let expected = reference_solve_naive(&solver, &agents);
        let mut scratch = AvoidanceScratch::new();
        let mut actual = Vec::new();
        solver.solve_into(&agents, &mut scratch, &mut actual);

        assert_eq!(actual.len(), expected.len());
        for ((eid, ev), (aid, av)) in expected.iter().zip(actual.iter()) {
            assert_eq!(eid, aid);
            assert_eq!(ev.x.to_bits(), av.x.to_bits());
            assert_eq!(ev.y.to_bits(), av.y.to_bits());
            assert_eq!(ev.z.to_bits(), av.z.to_bits());
        }

        // Re-solve with reversed input reusing the same scratch and output buffer.
        let mut reversed = agents.clone();
        reversed.reverse();
        solver.solve_into(&reversed, &mut scratch, &mut actual);
        assert_eq!(actual.len(), expected.len());
        for ((eid, ev), (aid, av)) in expected.iter().zip(actual.iter()) {
            assert_eq!(eid, aid);
            assert_eq!(ev.x.to_bits(), av.x.to_bits());
            assert_eq!(ev.y.to_bits(), av.y.to_bits());
            assert_eq!(ev.z.to_bits(), av.z.to_bits());
        }
    }

    #[test]
    fn duplicate_entity_id_keeps_last_entry_matching_btreemap() {
        let solver = DeterministicLocalAvoidanceSolver::default();
        let agents = vec![
            AvoidanceAgent::new(
                5,
                Vec3::new(0.0, 0.0, 0.0),
                Vec3::new(1.0, 0.0, 0.0),
                Vec3::new(1.0, 0.0, 0.0),
                0.4,
                3.0,
            ),
            AvoidanceAgent::new(
                2,
                Vec3::new(1.5, 0.0, 0.0),
                Vec3::new(-1.0, 0.0, 0.0),
                Vec3::new(-1.0, 0.0, 0.0),
                0.4,
                3.0,
            ),
            AvoidanceAgent::new(
                5,
                Vec3::new(0.2, 0.0, 0.1),
                Vec3::new(2.5, 0.0, 0.0),
                Vec3::new(2.5, 0.0, 0.0),
                0.4,
                3.0,
            ),
        ];
        let expected = reference_solve_naive(&solver, &agents);
        let mut scratch = AvoidanceScratch::new();
        let mut actual = Vec::new();
        solver.solve_into(&agents, &mut scratch, &mut actual);
        assert_eq!(actual.len(), expected.len());
        for ((eid, ev), (aid, av)) in expected.iter().zip(actual.iter()) {
            assert_eq!(eid, aid);
            assert_eq!(ev.x.to_bits(), av.x.to_bits());
            assert_eq!(ev.y.to_bits(), av.y.to_bits());
            assert_eq!(ev.z.to_bits(), av.z.to_bits());
        }
    }
}
