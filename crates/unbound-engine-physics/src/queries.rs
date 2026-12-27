use crate::determinism::{det_cos, det_sqrt};
use crate::types::{
    CapsuleCastQuery, ColliderShape, ContinuousSweepConfig, OverlapHit, QueryFilterConfig,
    RaycastHit, SurfaceProbeHit, SweepHit, SweptMotionOutcome,
};
use crate::world::PhysicsWorld;
use glam::{Quat, Vec3};

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct LineOfSightResult {
    pub clear: bool,
    pub obstruction: Option<RaycastHit>,
}

#[derive(Clone, Copy)]
pub struct SpatialQueryHelper<'a> {
    world: &'a PhysicsWorld,
}

impl<'a> SpatialQueryHelper<'a> {
    #[must_use]
    pub const fn new(world: &'a PhysicsWorld) -> Self {
        Self { world }
    }

    #[must_use]
    pub fn raycast_nearest(
        &self,
        origin: Vec3,
        direction: Vec3,
        max_distance: f32,
        solid: bool,
        filter: &QueryFilterConfig,
    ) -> Option<RaycastHit> {
        self.world
            .raycast_closest_deterministic(origin, direction, max_distance, solid, filter)
    }

    #[must_use]
    pub fn raycast_all(
        &self,
        origin: Vec3,
        direction: Vec3,
        max_distance: f32,
        solid: bool,
        filter: &QueryFilterConfig,
    ) -> Vec<RaycastHit> {
        self.world
            .raycast_all(origin, direction, max_distance, solid, filter)
    }

    pub fn raycast_all_into(
        &self,
        origin: Vec3,
        direction: Vec3,
        max_distance: f32,
        solid: bool,
        filter: &QueryFilterConfig,
        out: &mut Vec<RaycastHit>,
    ) {
        self.world
            .raycast_all_into(origin, direction, max_distance, solid, filter, out);
    }

    #[must_use]
    pub fn line_of_sight(
        &self,
        from: Vec3,
        to: Vec3,
        filter: &QueryFilterConfig,
    ) -> LineOfSightResult {
        if !from.is_finite() || !to.is_finite() {
            return LineOfSightResult {
                clear: false,
                obstruction: None,
            };
        }
        let delta = to - from;
        let dist_sq = delta.length_squared();
        if !dist_sq.is_finite() {
            return LineOfSightResult {
                clear: false,
                obstruction: None,
            };
        }
        if dist_sq <= 1.0e-12 {
            return LineOfSightResult {
                clear: true,
                obstruction: None,
            };
        }
        let distance = det_sqrt(dist_sq);
        let direction = delta / distance;
        let obstruction = self.raycast_nearest(from, direction, distance, true, filter);
        LineOfSightResult {
            clear: obstruction.is_none(),
            obstruction,
        }
    }

    #[must_use]
    pub fn cast_shape_nearest(
        &self,
        shape: &ColliderShape,
        origin: Vec3,
        rotation: Quat,
        direction: Vec3,
        max_distance: f32,
        filter: &QueryFilterConfig,
    ) -> Option<SweepHit> {
        self.world
            .sweep_shape(shape, origin, rotation, direction, max_distance, filter)
    }

    #[must_use]
    pub fn cast_shape_all(
        &self,
        shape: &ColliderShape,
        origin: Vec3,
        rotation: Quat,
        direction: Vec3,
        max_distance: f32,
        filter: &QueryFilterConfig,
    ) -> Vec<SweepHit> {
        self.world
            .sweep_shape_all(shape, origin, rotation, direction, max_distance, filter)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "shape cast helper requires explicit shape, pose, direction, max_distance, filter, and output buffer"
    )]
    pub fn cast_shape_all_into(
        &self,
        shape: &ColliderShape,
        origin: Vec3,
        rotation: Quat,
        direction: Vec3,
        max_distance: f32,
        filter: &QueryFilterConfig,
        out: &mut Vec<SweepHit>,
    ) {
        self.world.sweep_shape_all_into(
            shape,
            origin,
            rotation,
            direction,
            max_distance,
            filter,
            out,
        );
    }

    #[must_use]
    pub fn cast_sphere_nearest(
        &self,
        origin: Vec3,
        radius: f32,
        direction: Vec3,
        max_distance: f32,
        filter: &QueryFilterConfig,
    ) -> Option<SweepHit> {
        self.world
            .sweep_sphere(origin, radius, direction, max_distance, filter)
    }

    #[must_use]
    pub fn cast_sphere_all(
        &self,
        origin: Vec3,
        radius: f32,
        direction: Vec3,
        max_distance: f32,
        filter: &QueryFilterConfig,
    ) -> Vec<SweepHit> {
        self.world
            .sweep_sphere_all(origin, radius, direction, max_distance, filter)
    }

    pub fn cast_sphere_all_into(
        &self,
        origin: Vec3,
        radius: f32,
        direction: Vec3,
        max_distance: f32,
        filter: &QueryFilterConfig,
        out: &mut Vec<SweepHit>,
    ) {
        self.world
            .sweep_sphere_all_into(origin, radius, direction, max_distance, filter, out);
    }

    #[must_use]
    #[expect(
        clippy::too_many_arguments,
        reason = "capsule cast helper requires explicit origin, dimensions, rotation, direction, max_distance, and filter"
    )]
    pub fn cast_capsule_nearest(
        &self,
        origin: Vec3,
        half_height: f32,
        radius: f32,
        rotation: Quat,
        direction: Vec3,
        max_distance: f32,
        filter: &QueryFilterConfig,
    ) -> Option<SweepHit> {
        self.world.sweep_capsule(
            origin,
            rotation,
            half_height,
            radius,
            direction,
            max_distance,
            filter,
        )
    }

    #[must_use]
    #[expect(
        clippy::too_many_arguments,
        reason = "capsule cast helper requires explicit origin, dimensions, rotation, direction, max_distance, and filter"
    )]
    pub fn cast_capsule_all(
        &self,
        origin: Vec3,
        half_height: f32,
        radius: f32,
        rotation: Quat,
        direction: Vec3,
        max_distance: f32,
        filter: &QueryFilterConfig,
    ) -> Vec<SweepHit> {
        self.world.sweep_capsule_all(
            origin,
            rotation,
            half_height,
            radius,
            direction,
            max_distance,
            filter,
        )
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "capsule cast helper requires explicit origin, dimensions, rotation, direction, max_distance, filter, and output buffer"
    )]
    pub fn cast_capsule_all_into(
        &self,
        origin: Vec3,
        half_height: f32,
        radius: f32,
        rotation: Quat,
        direction: Vec3,
        max_distance: f32,
        filter: &QueryFilterConfig,
        out: &mut Vec<SweepHit>,
    ) {
        self.world.sweep_capsule_all_into(
            origin,
            rotation,
            half_height,
            radius,
            direction,
            max_distance,
            filter,
            out,
        );
    }

    #[must_use]
    pub fn cast_capsule_query(&self, query: &CapsuleCastQuery) -> Option<SweepHit> {
        self.world.capsule_cast_query(query)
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
        self.world
            .advance_swept_sphere(origin, radius, velocity, dt, config, filter)
    }

    #[must_use]
    #[expect(
        clippy::too_many_arguments,
        reason = "capsule swept motion requires explicit origin, orientation, dimensions, velocity, dt, config, and filter"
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
        self.world.advance_swept_capsule(
            origin,
            rotation,
            half_height,
            radius,
            velocity,
            dt,
            config,
            filter,
        )
    }

    #[must_use]
    pub fn cast_box_nearest(
        &self,
        origin: Vec3,
        half_extents: Vec3,
        rotation: Quat,
        direction: Vec3,
        max_distance: f32,
        filter: &QueryFilterConfig,
    ) -> Option<SweepHit> {
        self.world.sweep_shape(
            &ColliderShape::Cuboid { half_extents },
            origin,
            rotation,
            direction,
            max_distance,
            filter,
        )
    }

    #[must_use]
    pub fn cast_box_all(
        &self,
        origin: Vec3,
        half_extents: Vec3,
        rotation: Quat,
        direction: Vec3,
        max_distance: f32,
        filter: &QueryFilterConfig,
    ) -> Vec<SweepHit> {
        self.world.sweep_shape_all(
            &ColliderShape::Cuboid { half_extents },
            origin,
            rotation,
            direction,
            max_distance,
            filter,
        )
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "box cast helper requires explicit origin, extents, rotation, direction, max_distance, filter, and output buffer"
    )]
    pub fn cast_box_all_into(
        &self,
        origin: Vec3,
        half_extents: Vec3,
        rotation: Quat,
        direction: Vec3,
        max_distance: f32,
        filter: &QueryFilterConfig,
        out: &mut Vec<SweepHit>,
    ) {
        self.world.sweep_shape_all_into(
            &ColliderShape::Cuboid { half_extents },
            origin,
            rotation,
            direction,
            max_distance,
            filter,
            out,
        );
    }

    #[must_use]
    pub fn overlap_sphere(
        &self,
        center: Vec3,
        radius: f32,
        filter: &QueryFilterConfig,
    ) -> Vec<OverlapHit> {
        self.world.overlap_sphere(center, radius, filter)
    }

    pub fn overlap_sphere_into(
        &self,
        center: Vec3,
        radius: f32,
        filter: &QueryFilterConfig,
        out: &mut Vec<OverlapHit>,
    ) {
        self.world.overlap_sphere_into(center, radius, filter, out);
    }

    #[must_use]
    pub fn nearest_in_sphere(
        &self,
        center: Vec3,
        radius: f32,
        filter: &QueryFilterConfig,
    ) -> Option<OverlapHit> {
        self.world.nearest_in_sphere(center, radius, filter)
    }

    #[must_use]
    pub fn overlap_capsule(
        &self,
        center: Vec3,
        half_height: f32,
        radius: f32,
        rotation: Quat,
        filter: &QueryFilterConfig,
    ) -> Vec<OverlapHit> {
        self.world
            .overlap_capsule(center, rotation, half_height, radius, filter)
    }

    pub fn overlap_capsule_into(
        &self,
        center: Vec3,
        half_height: f32,
        radius: f32,
        rotation: Quat,
        filter: &QueryFilterConfig,
        out: &mut Vec<OverlapHit>,
    ) {
        self.world
            .overlap_capsule_into(center, rotation, half_height, radius, filter, out);
    }

    #[must_use]
    pub fn overlap_box(
        &self,
        center: Vec3,
        half_extents: Vec3,
        rotation: Quat,
        filter: &QueryFilterConfig,
    ) -> Vec<OverlapHit> {
        self.world.overlap_shape(
            &ColliderShape::Cuboid { half_extents },
            center,
            rotation,
            filter,
        )
    }

    pub fn overlap_box_into(
        &self,
        center: Vec3,
        half_extents: Vec3,
        rotation: Quat,
        filter: &QueryFilterConfig,
        out: &mut Vec<OverlapHit>,
    ) {
        self.world.overlap_shape_into(
            &ColliderShape::Cuboid { half_extents },
            center,
            rotation,
            filter,
            out,
        );
    }

    #[must_use]
    pub fn overlap_shape(
        &self,
        shape: &ColliderShape,
        position: Vec3,
        rotation: Quat,
        filter: &QueryFilterConfig,
    ) -> Vec<OverlapHit> {
        self.world.overlap_shape(shape, position, rotation, filter)
    }

    pub fn overlap_shape_into(
        &self,
        shape: &ColliderShape,
        position: Vec3,
        rotation: Quat,
        filter: &QueryFilterConfig,
        out: &mut Vec<OverlapHit>,
    ) {
        self.world
            .overlap_shape_into(shape, position, rotation, filter, out);
    }

    #[must_use]
    pub fn overlap_cone(
        &self,
        origin: Vec3,
        forward: Vec3,
        range: f32,
        half_angle_radians: f32,
        filter: &QueryFilterConfig,
    ) -> Vec<OverlapHit> {
        let mut hits = Vec::new();
        self.overlap_cone_into(
            origin,
            forward,
            range,
            half_angle_radians,
            filter,
            &mut hits,
        );
        hits
    }

    pub fn overlap_cone_into(
        &self,
        origin: Vec3,
        forward: Vec3,
        range: f32,
        half_angle_radians: f32,
        filter: &QueryFilterConfig,
        out: &mut Vec<OverlapHit>,
    ) {
        out.clear();
        if !origin.is_finite()
            || !forward.is_finite()
            || !range.is_finite()
            || range <= 0.0
            || !half_angle_radians.is_finite()
            || half_angle_radians < 0.0
        {
            return;
        }
        let fwd_len_sq = forward.length_squared();
        if !fwd_len_sq.is_finite() || fwd_len_sq <= 1.0e-12 {
            return;
        }
        let unit_forward = forward / det_sqrt(fwd_len_sq);
        let clamped_half = half_angle_radians.clamp(0.0, std::f32::consts::PI);
        let min_cos = det_cos(clamped_half);

        self.world.overlap_sphere_into(origin, range, filter, out);
        out.retain(|hit| {
            let to_hit = hit.closest_point - origin;
            let len_sq = to_hit.length_squared();
            if !len_sq.is_finite() {
                return false;
            }
            if len_sq <= 1.0e-12 {
                return true;
            }
            let dir = to_hit / det_sqrt(len_sq);
            dir.dot(unit_forward) >= min_cos
        });
    }

    #[must_use]
    pub fn probe_ground(
        &self,
        origin: Vec3,
        probe_radius: f32,
        max_distance: f32,
        up: Vec3,
        max_slope_angle: f32,
        filter: &QueryFilterConfig,
    ) -> Option<SurfaceProbeHit> {
        self.world.probe_ground(
            origin,
            probe_radius,
            max_distance,
            up,
            max_slope_angle,
            filter,
        )
    }

    #[must_use]
    #[expect(
        clippy::too_many_arguments,
        reason = "wall probe helper requires explicit origin, direction, radius, distance, up, min_wall_angle, and filter"
    )]
    pub fn probe_wall(
        &self,
        origin: Vec3,
        direction: Vec3,
        probe_radius: f32,
        max_distance: f32,
        up: Vec3,
        min_wall_angle: f32,
        filter: &QueryFilterConfig,
    ) -> Option<SurfaceProbeHit> {
        self.world.probe_wall(
            origin,
            direction,
            probe_radius,
            max_distance,
            up,
            min_wall_angle,
            filter,
        )
    }
}
