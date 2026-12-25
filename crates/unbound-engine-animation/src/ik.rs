//! Deterministic analytic two-bone inverse kinematics (IK) solver.

use std::f32::consts::PI;

use glam::{Quat, Vec3};

use crate::skeleton::normalize_quat_safe;

/// Small epsilon guarding against division by zero and degenerate limb lengths.
const IK_EPSILON: f32 = 1e-6;

/// Squared-length epsilon for pole vector and axis orthogonality checks.
const AXIS_EPSILON_SQ: f32 = 1e-10;

/// Input specification for the analytic two-bone IK solver.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TwoBoneIkInput {
    /// Root joint position (e.g. hip or shoulder) in world or model space.
    pub root_pos: Vec3,
    /// Middle joint position (e.g. knee or elbow) in the same space as `root_pos`.
    pub mid_pos: Vec3,
    /// End-effector position (e.g. ankle or wrist) in the same space as `root_pos`.
    pub tip_pos: Vec3,
    /// Desired end-effector target position.
    pub target_pos: Vec3,
    /// Pole target position that defines the preferred bend plane and direction.
    pub pole_target: Vec3,
    /// Soft-extension safety margin subtracted from `(upper_len + lower_len)`.
    ///
    /// Negative or non-finite values are clamped to `0.0`, and excessively large
    /// values are clamped to half of total limb length.
    pub max_extension_margin: f32,
}

impl TwoBoneIkInput {
    /// Constructs a two-bone IK input with the specified positions and extension margin.
    #[must_use]
    pub const fn new(
        root_pos: Vec3,
        mid_pos: Vec3,
        tip_pos: Vec3,
        target_pos: Vec3,
        pole_target: Vec3,
        max_extension_margin: f32,
    ) -> Self {
        Self {
            root_pos,
            mid_pos,
            tip_pos,
            target_pos,
            pole_target,
            max_extension_margin,
        }
    }
}

/// Output of the deterministic analytic two-bone IK solver.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TwoBoneIkSolution {
    /// Unit delta rotation for the upper bone in the input coordinate space.
    ///
    /// Satisfies `root_pos + upper_rotation * (mid_pos - root_pos) == solved_mid_pos`.
    pub upper_rotation: Quat,
    /// Unit delta rotation for the lower bone in the input coordinate space.
    ///
    /// Satisfies `solved_mid_pos + lower_rotation * (tip_pos - mid_pos) == solved_tip_pos`.
    pub lower_rotation: Quat,
    /// Solved middle joint position after applying the IK bend.
    pub solved_mid_pos: Vec3,
    /// Solved end-effector position after reach clamping.
    pub solved_tip_pos: Vec3,
    /// True when target reach was clamped (over-extended, collapsed, or degenerate).
    pub clamped: bool,
}

impl TwoBoneIkSolution {
    /// Returns `true` if all rotations and positions in the solution are finite.
    #[must_use]
    pub fn is_finite(&self) -> bool {
        self.upper_rotation.is_finite()
            && self.lower_rotation.is_finite()
            && self.solved_mid_pos.is_finite()
            && self.solved_tip_pos.is_finite()
    }

    /// Returns the lower bone delta rotation expressed relative to `upper_rotation`.
    #[must_use]
    pub fn lower_local_delta(&self) -> Quat {
        normalize_quat_safe(self.upper_rotation.conjugate() * self.lower_rotation)
    }
}

/// Solves two-bone inverse kinematics analytically using the Law of Cosines.
///
/// Handles degenerate inputs deterministically without `NaN` or division by zero:
/// - Over-extended targets are clamped to `(upper_len + lower_len - margin)`.
/// - Targets coinciding with `root_pos` clamp to minimum reach along a deterministic axis.
/// - Collinear or zero-length pole vectors fall back to the input limb plane or a fixed axis.
#[must_use]
pub fn solve_two_bone_ik(input: TwoBoneIkInput) -> TwoBoneIkSolution {
    let root_pos = sanitize_vec3(input.root_pos, Vec3::ZERO);
    let mid_pos = sanitize_vec3(input.mid_pos, root_pos);
    let tip_pos = sanitize_vec3(input.tip_pos, mid_pos);
    let target_pos = sanitize_vec3(input.target_pos, tip_pos);
    let pole_target = sanitize_vec3(input.pole_target, mid_pos);

    let v_upper = mid_pos - root_pos;
    let v_lower = tip_pos - mid_pos;
    let len_a = v_upper.length();
    let len_b = v_lower.length();

    if !len_a.is_finite() || !len_b.is_finite() || len_a <= IK_EPSILON || len_b <= IK_EPSILON {
        return TwoBoneIkSolution {
            upper_rotation: Quat::IDENTITY,
            lower_rotation: Quat::IDENTITY,
            solved_mid_pos: mid_pos,
            solved_tip_pos: tip_pos,
            clamped: true,
        };
    }

    let orig_upper_dir = v_upper / len_a;
    let orig_lower_dir = v_lower / len_b;
    let total_len = len_a + len_b;

    let margin = if input.max_extension_margin.is_finite() && input.max_extension_margin > 0.0 {
        input.max_extension_margin.min(total_len * 0.5)
    } else {
        0.0
    };

    let min_reach = (len_a - len_b).abs() + IK_EPSILON;
    let max_reach = (total_len - margin).max(min_reach);

    let to_target = target_pos - root_pos;
    let raw_dist = to_target.length();

    let (target_dir, clamped_dist, clamped) = if !raw_dist.is_finite() || raw_dist <= IK_EPSILON {
        let fallback_to_tip = tip_pos - root_pos;
        let fallback_dir = if fallback_to_tip.length_squared() > AXIS_EPSILON_SQ {
            fallback_to_tip.normalize()
        } else {
            orig_upper_dir
        };
        (fallback_dir, min_reach, true)
    } else {
        let dir = to_target / raw_dist;
        let dist = raw_dist.clamp(min_reach, max_reach);
        let was_clamped = (dist - raw_dist).abs() > IK_EPSILON;
        (dir, dist, was_clamped)
    };

    let bend_dir = resolve_bend_direction(target_dir, pole_target - root_pos, v_upper);
    let plane_normal = safe_unit_or(target_dir.cross(bend_dir), orthogonal_axis(target_dir));

    let denom = 2.0 * len_a * clamped_dist;
    let cos_alpha = if denom > IK_EPSILON {
        ((len_a * len_a + clamped_dist * clamped_dist - len_b * len_b) / denom).clamp(-1.0, 1.0)
    } else {
        1.0
    };
    let sin_alpha = (1.0 - cos_alpha * cos_alpha).max(0.0).sqrt();

    let upper_dir = safe_unit_or(target_dir * cos_alpha + bend_dir * sin_alpha, target_dir);
    let solved_mid_pos = root_pos + upper_dir * len_a;
    let solved_tip_pos = root_pos + target_dir * clamped_dist;

    let lower_dir = safe_unit_or(solved_tip_pos - solved_mid_pos, target_dir);

    let upper_rotation = rotation_between_unit_vecs(orig_upper_dir, upper_dir, plane_normal);
    let lower_rotation = rotation_between_unit_vecs(orig_lower_dir, lower_dir, plane_normal);

    TwoBoneIkSolution {
        upper_rotation,
        lower_rotation,
        solved_mid_pos,
        solved_tip_pos,
        clamped,
    }
}

/// Replaces non-finite vector components with the corresponding fallback component.
fn sanitize_vec3(v: Vec3, fallback: Vec3) -> Vec3 {
    Vec3::new(
        if v.x.is_finite() { v.x } else { fallback.x },
        if v.y.is_finite() { v.y } else { fallback.y },
        if v.z.is_finite() { v.z } else { fallback.z },
    )
}

/// Normalizes a vector safely, returning `fallback` if length is degenerate or non-finite.
fn safe_unit_or(v: Vec3, fallback: Vec3) -> Vec3 {
    let len_sq = v.length_squared();
    if len_sq.is_finite() && len_sq > AXIS_EPSILON_SQ {
        v / len_sq.sqrt()
    } else {
        fallback
    }
}

/// Returns a deterministic unit vector orthogonal to `dir`.
fn orthogonal_axis(dir: Vec3) -> Vec3 {
    let reference = if dir.y.abs() < 0.9 { Vec3::Y } else { Vec3::X };
    safe_unit_or(dir.cross(reference), Vec3::Z)
}

/// Computes a unit bend direction perpendicular to `target_dir`, oriented toward `to_pole`.
fn resolve_bend_direction(target_dir: Vec3, to_pole: Vec3, fallback_upper: Vec3) -> Vec3 {
    let pole_proj = to_pole - target_dir * to_pole.dot(target_dir);
    if pole_proj.length_squared() > AXIS_EPSILON_SQ {
        return pole_proj.normalize();
    }

    let mid_proj = fallback_upper - target_dir * fallback_upper.dot(target_dir);
    if mid_proj.length_squared() > AXIS_EPSILON_SQ {
        return mid_proj.normalize();
    }

    orthogonal_axis(target_dir)
}

/// Computes the deterministic shortest-arc unit quaternion rotating `from` to `to`.
fn rotation_between_unit_vecs(from: Vec3, to: Vec3, fallback_axis: Vec3) -> Quat {
    let dot = from.dot(to).clamp(-1.0, 1.0);
    if dot >= 1.0 - IK_EPSILON {
        return Quat::IDENTITY;
    }
    if dot <= -1.0 + IK_EPSILON {
        let proj = fallback_axis - from * fallback_axis.dot(from);
        let axis = safe_unit_or(proj, orthogonal_axis(from));
        return normalize_quat_safe(Quat::from_axis_angle(axis, PI));
    }
    normalize_quat_safe(Quat::from_rotation_arc(from, to))
}

#[cfg(test)]
mod tests {
    use glam::Vec3;

    use super::{TwoBoneIkInput, solve_two_bone_ik};

    #[test]
    fn analytic_ik_reaches_target_and_respects_pole_direction() {
        let input = TwoBoneIkInput::new(
            Vec3::new(0.0, 2.0, 0.0),
            Vec3::new(0.0, 1.0, 0.0),
            Vec3::new(0.0, 0.0, 0.0),
            Vec3::new(0.0, 0.6, 0.4),
            Vec3::new(0.0, 1.2, 2.0),
            0.01,
        );
        let sol = solve_two_bone_ik(input);
        assert!(sol.is_finite());
        assert!(!sol.clamped);
        assert!((sol.solved_tip_pos - input.target_pos).length() <= 1e-4);

        // Verify rotations reproduce the solved joint positions.
        let rotated_mid = input.root_pos + sol.upper_rotation * (input.mid_pos - input.root_pos);
        let rotated_tip = rotated_mid + sol.lower_rotation * (input.tip_pos - input.mid_pos);
        assert!((rotated_mid - sol.solved_mid_pos).length() <= 1e-4);
        assert!((rotated_tip - sol.solved_tip_pos).length() <= 1e-4);

        // Knee should bend forward (+Z) toward the pole target.
        assert!(sol.solved_mid_pos.z > input.target_pos.z);
    }

    #[test]
    fn analytic_ik_handles_degenerate_zero_distance_and_nan_inputs() {
        let zero_dist = TwoBoneIkInput::new(
            Vec3::new(1.0, 2.0, 3.0),
            Vec3::new(1.0, 1.0, 3.0),
            Vec3::new(1.0, 0.0, 3.0),
            Vec3::new(1.0, 2.0, 3.0),
            Vec3::new(1.0, 2.0, 3.0),
            f32::NAN,
        );
        let sol = solve_two_bone_ik(zero_dist);
        assert!(sol.is_finite());
        assert!(sol.clamped);
        assert!((sol.upper_rotation.length() - 1.0).abs() <= 1e-5);
        assert!((sol.lower_rotation.length() - 1.0).abs() <= 1e-5);
    }
}
