//! Deterministic CPU frustum plane extraction and coarse sphere/AABB culling.
//!
//! Uses the Gribb-Hartmann method for right-handed `[0, 1]` depth clip space
//! (matching WebGPU / `unbound-3d` projection matrices) with safe guards for
//! non-finite or degenerate inputs.

use unbound_3d_core::Aabb;
use unbound_engine_core::{Mat4, Vec3, Vec4};

/// Normalized frustum planes extracted from a right-handed `[0, 1]` depth
/// view-projection matrix.
///
/// Each plane is stored as `(nx, ny, nz, d)` with a unit inward-pointing normal
/// such that a point `p` lies inside the half-space when `n.dot(p) + d >= 0.0`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ViewFrustumPlanes {
    planes: [Vec4; 6],
    valid: bool,
}

/// Public alias for [`ViewFrustumPlanes`] providing Gribb-Hartmann frustum culling.
pub type FrustumPlanes = ViewFrustumPlanes;

impl Default for ViewFrustumPlanes {
    fn default() -> Self {
        Self::invalid()
    }
}

impl ViewFrustumPlanes {
    /// Index of the left clip plane (`x >= -w`).
    pub const PLANE_LEFT: usize = 0;
    /// Index of the right clip plane (`x <= w`).
    pub const PLANE_RIGHT: usize = 1;
    /// Index of the bottom clip plane (`y >= -w`).
    pub const PLANE_BOTTOM: usize = 2;
    /// Index of the top clip plane (`y <= w`).
    pub const PLANE_TOP: usize = 3;
    /// Index of the near clip plane (`z >= 0`, right-handed `[0, 1]` depth).
    pub const PLANE_NEAR: usize = 4;
    /// Index of the far clip plane (`z <= w`, right-handed `[0, 1]` depth).
    pub const PLANE_FAR: usize = 5;

    /// Returns an invalid frustum that safely rejects all culling queries.
    #[inline]
    #[must_use]
    pub const fn invalid() -> Self {
        Self {
            planes: [Vec4::ZERO; 6],
            valid: false,
        }
    }

    /// Extracts six normalized inward-pointing frustum planes from a right-handed
    /// `[0, 1]` depth `view_proj` matrix using the Gribb-Hartmann method.
    ///
    /// If `view_proj` contains any non-finite element or yields a degenerate plane
    /// with near-zero normal length, the returned frustum is marked invalid and all
    /// intersection queries safely return `false`.
    #[must_use]
    pub fn from_view_proj(view_proj: Mat4) -> Self {
        if !view_proj.is_finite() {
            return Self::invalid();
        }

        let row0 = view_proj.row(0);
        let row1 = view_proj.row(1);
        let row2 = view_proj.row(2);
        let row3 = view_proj.row(3);

        let raw_planes = [
            row3 + row0, // Left:   x >= -w
            row3 - row0, // Right:  x <=  w
            row3 + row1, // Bottom: y >= -w
            row3 - row1, // Top:    y <=  w
            row2,        // Near:   z >=  0
            row3 - row2, // Far:    z <=  w
        ];

        let mut normalized = [Vec4::ZERO; 6];
        for (dst, raw) in normalized.iter_mut().zip(raw_planes.iter()) {
            let Some(plane) = normalize_plane(*raw) else {
                return Self::invalid();
            };
            *dst = plane;
        }

        Self {
            planes: normalized,
            valid: true,
        }
    }

    /// Returns `true` when all six frustum planes are finite and unit-normalized.
    #[inline]
    #[must_use]
    pub const fn is_valid(&self) -> bool {
        self.valid
    }

    /// Returns the six normalized frustum planes in `[Left, Right, Bottom, Top, Near, Far]` order.
    #[inline]
    #[must_use]
    pub const fn planes(&self) -> &[Vec4; 6] {
        &self.planes
    }

    /// Returns `true` if `point` lies inside or on the boundary of the frustum.
    ///
    /// Returns `false` if the frustum is invalid or `point` contains non-finite values.
    #[inline]
    #[must_use]
    pub fn contains_point(&self, point: Vec3) -> bool {
        self.intersects_sphere(point, 0.0)
    }

    /// Tests whether a bounding sphere `(center, radius)` intersects or lies inside the frustum.
    ///
    /// Safely returns `false` if the frustum is invalid, `center` is non-finite,
    /// or `radius` is negative or non-finite.
    #[must_use]
    pub fn intersects_sphere(&self, center: Vec3, radius: f32) -> bool {
        if !self.valid || !center.is_finite() || !radius.is_finite() || radius < 0.0 {
            return false;
        }

        for plane in &self.planes {
            let signed_dist =
                plane.x * center.x + plane.y * center.y + plane.z * center.z + plane.w;
            if signed_dist < -radius {
                return false;
            }
        }
        true
    }

    /// Tests whether an axis-aligned bounding box intersects or lies inside the frustum.
    ///
    /// Uses the positive-vertex half-space test against all six normalized planes.
    /// Safely returns `false` if the frustum is invalid or any AABB coordinate is non-finite.
    #[must_use]
    pub fn intersects_aabb(&self, aabb: Aabb) -> bool {
        if !self.valid {
            return false;
        }
        if !aabb.min.iter().all(|v| v.is_finite()) || !aabb.max.iter().all(|v| v.is_finite()) {
            return false;
        }

        let min_x = aabb.min[0].min(aabb.max[0]);
        let min_y = aabb.min[1].min(aabb.max[1]);
        let min_z = aabb.min[2].min(aabb.max[2]);
        let max_x = aabb.min[0].max(aabb.max[0]);
        let max_y = aabb.min[1].max(aabb.max[1]);
        let max_z = aabb.min[2].max(aabb.max[2]);

        for plane in &self.planes {
            let px = if plane.x >= 0.0 { max_x } else { min_x };
            let py = if plane.y >= 0.0 { max_y } else { min_y };
            let pz = if plane.z >= 0.0 { max_z } else { min_z };
            if plane.x * px + plane.y * py + plane.z * pz + plane.w < 0.0 {
                return false;
            }
        }
        true
    }
}

fn normalize_plane(raw: Vec4) -> Option<Vec4> {
    if !raw.is_finite() {
        return None;
    }
    let normal_len_sq = raw.x * raw.x + raw.y * raw.y + raw.z * raw.z;
    if !normal_len_sq.is_finite() || normal_len_sq <= 1e-12 {
        return None;
    }
    let inv_len = normal_len_sq.sqrt().recip();
    let normalized = raw * inv_len;
    if normalized.is_finite() {
        Some(normalized)
    } else {
        None
    }
}
