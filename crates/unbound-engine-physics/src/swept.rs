use crate::determinism::det_sqrt;
use crate::types::{
    BatchCapsuleSweepQuery, BatchSweepResult, CapsuleCastQuery, ColliderShape,
    ContinuousSweepConfig, PhysicsError, QueryFilterConfig, SweepHit, SweptMotionOutcome,
};
use crate::world::PhysicsWorld;
use glam::{Quat, Vec3};
use unbound_engine_core::Entity;

impl PhysicsWorld {
    #[must_use]
    pub fn capsule_cast_query(&self, query: &CapsuleCastQuery) -> Option<SweepHit> {
        self.sweep_capsule(
            query.origin,
            query.rotation,
            query.half_height,
            query.radius,
            query.direction,
            query.max_distance,
            &query.filter,
        )
    }

    #[must_use]
    pub fn sweep_capsule_batch(&self, queries: &[BatchCapsuleSweepQuery]) -> Vec<BatchSweepResult> {
        let mut results = Vec::with_capacity(queries.len());
        self.sweep_capsule_batch_into(queries, &mut results);
        results
    }

    pub fn sweep_capsule_batch_into(
        &self,
        queries: &[BatchCapsuleSweepQuery],
        out: &mut Vec<BatchSweepResult>,
    ) {
        out.clear();
        if queries.is_empty() {
            return;
        }
        let sort_key = |idx: usize| {
            let q = &queries[idx];
            (
                q.query_id,
                canonical_vec3_bits(q.origin),
                canonical_quat_bits(q.rotation),
                canonical_f32_bits(q.half_height),
                canonical_f32_bits(q.radius),
                canonical_vec3_bits(q.direction),
                canonical_f32_bits(q.max_distance),
                query_filter_sort_key(&q.filter),
                idx,
            )
        };
        let mut push_query = |idx: usize| {
            let q = &queries[idx];
            let hit = self.sweep_capsule(
                q.origin,
                q.rotation,
                q.half_height,
                q.radius,
                q.direction,
                q.max_distance,
                &q.filter,
            );
            out.push(BatchSweepResult {
                query_id: q.query_id,
                hit,
            });
        };

        if queries.windows(2).all(|w| w[0].query_id < w[1].query_id) {
            for idx in 0..queries.len() {
                push_query(idx);
            }
            return;
        }
        if queries.len() <= 64 {
            let mut stack_order = [0_usize; 64];
            let order = &mut stack_order[..queries.len()];
            for (slot, idx) in order.iter_mut().enumerate() {
                *idx = slot;
            }
            order.sort_unstable_by_key(|&idx| sort_key(idx));
            for &idx in order.iter() {
                push_query(idx);
            }
            return;
        }
        let mut order: Vec<usize> = (0..queries.len()).collect();
        order.sort_unstable_by_key(|&idx| sort_key(idx));
        for idx in order {
            push_query(idx);
        }
    }

    #[must_use]
    pub fn advance_swept_sphere(
        &self,
        origin: Vec3,
        radius: f32,
        velocity: Vec3,
        dt: f32,
        config: &ContinuousSweepConfig,
        filter: &QueryFilterConfig,
    ) -> SweptMotionOutcome {
        self.advance_swept_shape(
            &ColliderShape::Ball { radius },
            origin,
            Quat::IDENTITY,
            velocity,
            dt,
            config,
            filter,
        )
    }

    #[must_use]
    #[expect(
        clippy::too_many_arguments,
        reason = "swept capsule motion requires explicit origin, orientation, dimensions, velocity, dt, config, and filter"
    )]
    pub fn advance_swept_capsule(
        &self,
        origin: Vec3,
        rotation: Quat,
        half_height: f32,
        radius: f32,
        velocity: Vec3,
        dt: f32,
        config: &ContinuousSweepConfig,
        filter: &QueryFilterConfig,
    ) -> SweptMotionOutcome {
        self.advance_swept_shape(
            &ColliderShape::CapsuleY {
                half_height,
                radius,
            },
            origin,
            rotation,
            velocity,
            dt,
            config,
            filter,
        )
    }

    #[must_use]
    #[expect(
        clippy::too_many_arguments,
        reason = "continuous shape sweep requires explicit shape, pose, velocity, dt, config, and filter"
    )]
    pub fn advance_swept_shape(
        &self,
        shape: &ColliderShape,
        origin: Vec3,
        rotation: Quat,
        velocity: Vec3,
        dt: f32,
        config: &ContinuousSweepConfig,
        filter: &QueryFilterConfig,
    ) -> SweptMotionOutcome {
        let safe_origin = if origin.is_finite() {
            origin
        } else {
            Vec3::ZERO
        };
        let safe_vel = if velocity.is_finite() {
            velocity
        } else {
            Vec3::ZERO
        };
        if !rotation.is_finite() || !dt.is_finite() || dt <= 0.0 {
            return SweptMotionOutcome {
                final_position: safe_origin,
                final_velocity: safe_vel,
                first_hit: None,
                toi_fraction: 1.0,
                hit_count: 0,
                traveled_distance: 0.0,
            };
        }

        let skin = if config.skin_width.is_finite() && config.skin_width >= 0.0 {
            config.skin_width
        } else {
            0.0
        };
        let restitution = if config.restitution.is_finite() {
            config.restitution.clamp(0.0, 1.0)
        } else {
            0.0
        };

        let mut pos = safe_origin;
        let mut vel = safe_vel;
        let mut remaining_dt = dt;
        let mut first_hit: Option<SweepHit> = None;
        let mut first_toi_fraction = 1.0_f32;
        let mut hit_count = 0_u8;
        let mut traveled = 0.0_f32;
        let max_iters = usize::from(config.max_bounces).saturating_add(1);

        for iter in 0..max_iters {
            let speed_sq = vel.length_squared();
            if !speed_sq.is_finite() || speed_sq <= 1.0e-12 || remaining_dt <= 1.0e-7 {
                break;
            }
            let speed = det_sqrt(speed_sq);
            let dir = vel / speed;
            let step_dist = speed * remaining_dt;
            if !step_dist.is_finite() || step_dist <= 1.0e-7 {
                break;
            }

            if let Some(hit) = self.sweep_shape(shape, pos, rotation, dir, step_dist, filter) {
                let safe_advance = (hit.distance - skin).max(0.0).min(step_dist);
                pos += dir * safe_advance;
                traveled += safe_advance;
                let frac_of_step = (hit.distance / step_dist).clamp(0.0, 1.0);
                let elapsed_this_iter = remaining_dt * frac_of_step;
                if first_hit.is_none() {
                    first_hit = Some(hit);
                    first_toi_fraction =
                        ((dt - remaining_dt + elapsed_this_iter) / dt).clamp(0.0, 1.0);
                }
                hit_count = hit_count.saturating_add(1);
                remaining_dt = (remaining_dt - elapsed_this_iter).max(0.0);

                if let Some(normal) = det_normalize_vec3(hit.normal) {
                    let vn = vel.dot(normal);
                    if vn < 0.0 {
                        if iter < usize::from(config.max_bounces) {
                            vel -= normal * ((1.0 + restitution) * vn);
                            pos += normal * skin;
                        } else {
                            vel = Vec3::ZERO;
                        }
                    } else if iter >= usize::from(config.max_bounces) {
                        vel = Vec3::ZERO;
                    }
                } else {
                    vel = Vec3::ZERO;
                    break;
                }
            } else {
                pos += dir * step_dist;
                traveled += step_dist;
                break;
            }
        }

        SweptMotionOutcome {
            final_position: pos,
            final_velocity: vel,
            first_hit,
            toi_fraction: first_toi_fraction,
            hit_count,
            traveled_distance: traveled,
        }
    }

    pub fn configure_projectile_ccd(
        &mut self,
        entity: Entity,
        enabled: bool,
        min_ccd_substeps: usize,
    ) -> Result<(), PhysicsError> {
        self.set_ccd_enabled(entity, enabled)?;
        if enabled && min_ccd_substeps > self.max_ccd_substeps() {
            self.set_max_ccd_substeps(min_ccd_substeps);
        }
        Ok(())
    }

    #[must_use]
    pub fn recommended_ccd_substeps(speed: f32, dt: f32, min_collider_extent: f32) -> usize {
        if !speed.is_finite()
            || !dt.is_finite()
            || !min_collider_extent.is_finite()
            || speed <= 0.0
            || dt <= 0.0
            || min_collider_extent <= 0.0
        {
            return 1;
        }
        let step_travel = speed * dt;
        let safe_extent = min_collider_extent.max(1.0e-3);
        let ratio = (step_travel / safe_extent).ceil();
        if !ratio.is_finite() || ratio <= 1.0 {
            1
        } else {
            (ratio as usize).clamp(1, 16)
        }
    }
}

fn det_normalize_vec3(v: Vec3) -> Option<Vec3> {
    if !v.is_finite() {
        return None;
    }
    let len_sq = v.length_squared();
    if !len_sq.is_finite() || len_sq <= 1.0e-12 {
        return None;
    }
    Some(v / det_sqrt(len_sq))
}

#[inline]
fn canonical_f32_bits(v: f32) -> u32 {
    if v.is_nan() {
        u32::MAX
    } else if v == 0.0 {
        0.0_f32.to_bits()
    } else {
        v.to_bits()
    }
}

#[inline]
fn canonical_vec3_bits(v: Vec3) -> [u32; 3] {
    [
        canonical_f32_bits(v.x),
        canonical_f32_bits(v.y),
        canonical_f32_bits(v.z),
    ]
}

#[inline]
fn canonical_quat_bits(q: Quat) -> [u32; 4] {
    [
        canonical_f32_bits(q.x),
        canonical_f32_bits(q.y),
        canonical_f32_bits(q.z),
        canonical_f32_bits(q.w),
    ]
}

#[inline]
fn query_filter_sort_key(filter: &QueryFilterConfig) -> (u64, u8, u64) {
    let exclude_bits = filter.exclude_entity.map_or(0, |e| e.to_bits().get());
    let flags = u8::from(filter.exclude_dynamic)
        | (u8::from(filter.exclude_fixed) << 1)
        | (u8::from(filter.exclude_kinematic) << 2)
        | (u8::from(filter.exclude_sensors) << 3)
        | (u8::from(filter.collision_groups.is_some()) << 4);
    let groups_bits = filter.collision_groups.map_or(0, |g| {
        (u64::from(g.memberships) << 32) | u64::from(g.filters)
    });
    (exclude_bits, flags, groups_bits)
}
