use std::f32::consts::{FRAC_PI_2, PI};

use glam::{DVec3, Mat3, Quat, Vec3};
use unbound_engine_core::Blake3Hasher;

use crate::skeleton::{normalize_quat_safe, slerp_shortest_arc};

const IK_EPSILON: f32 = 1e-6;
const AXIS_EPSILON_SQ: f32 = 1e-12;

/// Default maximum FABRIK iteration count.
pub const DEFAULT_FABRIK_MAX_ITERATIONS: u32 = 16;

/// Hard upper bound on FABRIK iterations to guarantee bounded deterministic execution time.
pub const MAX_FABRIK_ITERATIONS_CAP: u32 = 128;

/// Default FABRIK convergence distance tolerance.
pub const DEFAULT_FABRIK_TOLERANCE: f32 = 1e-4;

/// Minimum allowed FABRIK convergence tolerance.
pub const MIN_FABRIK_TOLERANCE: f32 = 1e-6;

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TwoBoneIkInput {
    pub root_pos: Vec3,
    pub mid_pos: Vec3,
    pub tip_pos: Vec3,
    pub target_pos: Vec3,
    pub pole_target: Vec3,
    pub max_extension_margin: f32,
}

impl TwoBoneIkInput {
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

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TwoBoneIkSolution {
    pub upper_rotation: Quat,
    pub lower_rotation: Quat,
    pub solved_mid_pos: Vec3,
    pub solved_tip_pos: Vec3,
    pub clamped: bool,
}

impl TwoBoneIkSolution {
    #[must_use]
    pub fn is_finite(&self) -> bool {
        self.upper_rotation.is_finite()
            && self.lower_rotation.is_finite()
            && self.solved_mid_pos.is_finite()
            && self.solved_tip_pos.is_finite()
    }

    #[must_use]
    pub fn lower_local_delta(&self) -> Quat {
        normalize_quat_safe(self.upper_rotation.conjugate() * self.lower_rotation)
    }

    #[must_use]
    pub fn blake3_state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(b"unbound.anim.ik.two_bone.v1");
        hasher.write_quat(normalize_quat_safe(self.upper_rotation));
        hasher.write_quat(normalize_quat_safe(self.lower_rotation));
        hasher.write_vec3(sanitize_vec3(self.solved_mid_pos, Vec3::ZERO));
        hasher.write_vec3(sanitize_vec3(self.solved_tip_pos, Vec3::ZERO));
        hasher.write_bool(self.clamped);
        hasher.finalize()
    }
}

#[must_use]
pub fn solve_two_bone_ik(input: TwoBoneIkInput) -> TwoBoneIkSolution {
    let root_pos = sanitize_vec3(input.root_pos, Vec3::ZERO);
    let mid_pos = sanitize_vec3(input.mid_pos, root_pos);
    let tip_pos = sanitize_vec3(input.tip_pos, mid_pos);
    let target_pos = sanitize_vec3(input.target_pos, tip_pos);
    let pole_target = sanitize_vec3(input.pole_target, mid_pos);

    let root_d = root_pos.as_dvec3();
    let mid_d = mid_pos.as_dvec3();
    let tip_d = tip_pos.as_dvec3();
    let target_d = target_pos.as_dvec3();
    let pole_d = pole_target.as_dvec3();

    let v_upper_d = mid_d - root_d;
    let v_lower_d = tip_d - mid_d;
    let len_a_d = v_upper_d.length();
    let len_b_d = v_lower_d.length();

    if !len_a_d.is_finite()
        || !len_b_d.is_finite()
        || len_a_d <= f64::from(IK_EPSILON)
        || len_b_d <= f64::from(IK_EPSILON)
        || len_a_d > f64::from(f32::MAX) * 0.25
        || len_b_d > f64::from(f32::MAX) * 0.25
    {
        return TwoBoneIkSolution {
            upper_rotation: Quat::IDENTITY,
            lower_rotation: Quat::IDENTITY,
            solved_mid_pos: mid_pos,
            solved_tip_pos: tip_pos,
            clamped: true,
        };
    }

    let len_a = len_a_d as f32;
    let orig_upper_dir = safe_unit_from_dvec3(v_upper_d, Vec3::Y);
    let orig_lower_dir = safe_unit_from_dvec3(v_lower_d, orig_upper_dir);
    let total_len_d = len_a_d + len_b_d;

    let margin_d = if input.max_extension_margin.is_finite() && input.max_extension_margin > 0.0 {
        f64::from(input.max_extension_margin).min(total_len_d * 0.5)
    } else {
        0.0
    };

    let min_reach_d = (len_a_d - len_b_d).abs() + f64::from(IK_EPSILON);
    let max_reach_d = (total_len_d - margin_d).max(min_reach_d);

    let to_target_d = target_d - root_d;
    let raw_dist_d = to_target_d.length();

    let (target_dir, clamped_dist_d, clamped) =
        if !raw_dist_d.is_finite() || raw_dist_d <= f64::from(IK_EPSILON) {
            let fallback_to_tip_d = tip_d - root_d;
            let fallback_dir = safe_unit_from_dvec3(fallback_to_tip_d, orig_upper_dir);
            (fallback_dir, min_reach_d, true)
        } else {
            let dir = safe_unit_from_dvec3(to_target_d, orig_upper_dir);
            let dist = raw_dist_d.clamp(min_reach_d, max_reach_d);
            let was_clamped = (dist - raw_dist_d).abs() > f64::from(IK_EPSILON);
            (dir, dist, was_clamped)
        };

    let to_pole_unit = safe_unit_from_dvec3(pole_d - root_d, Vec3::ZERO);
    let bend_dir = resolve_bend_direction(target_dir, to_pole_unit, orig_upper_dir);
    let plane_normal = safe_unit_or(target_dir.cross(bend_dir), orthogonal_axis(target_dir));

    let denom_d = 2.0 * len_a_d * clamped_dist_d;
    let cos_alpha_d = if denom_d.is_finite() && denom_d > f64::from(IK_EPSILON) {
        let raw_cos =
            (len_a_d * len_a_d + clamped_dist_d * clamped_dist_d - len_b_d * len_b_d) / denom_d;
        if raw_cos.is_finite() {
            raw_cos.clamp(-1.0, 1.0)
        } else {
            1.0
        }
    } else {
        1.0
    };
    let sin_alpha_d = (1.0 - cos_alpha_d * cos_alpha_d).max(0.0).sqrt();

    let upper_dir = safe_unit_or(
        target_dir * (cos_alpha_d as f32) + bend_dir * (sin_alpha_d as f32),
        target_dir,
    );
    let solved_mid_pos = sanitize_vec3(root_pos + upper_dir * len_a, mid_pos);
    let solved_tip_pos = sanitize_vec3(root_pos + target_dir * (clamped_dist_d as f32), tip_pos);

    let lower_dir = safe_unit_from_dvec3(
        solved_tip_pos.as_dvec3() - solved_mid_pos.as_dvec3(),
        target_dir,
    );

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

/// Deterministic angular constraint applied to an IK joint segment.
#[derive(Debug, Default, Clone, Copy, PartialEq)]
pub enum JointAngleLimit {
    /// No angular restriction on this joint.
    #[default]
    None,
    /// Conical swing limit around the parent/reference bone direction.
    Cone { max_angle_radians: f32 },
    /// Planar hinge limit around `axis` with signed angular bounds `[min_angle_radians, max_angle_radians]`.
    Hinge {
        axis: Vec3,
        min_angle_radians: f32,
        max_angle_radians: f32,
    },
}

impl JointAngleLimit {
    /// Creates a conical angular limit with `max_angle_radians` clamped to `[0.0, PI]`.
    #[must_use]
    pub fn cone(max_angle_radians: f32) -> Self {
        Self::Cone {
            max_angle_radians: sanitize_angle(max_angle_radians, 0.0, PI, PI),
        }
    }

    /// Creates a hinge angular limit around `axis` with bounds clamped to `[-PI, PI]`.
    #[must_use]
    pub fn hinge(axis: Vec3, min_angle_radians: f32, max_angle_radians: f32) -> Self {
        let clean_axis = safe_unit_or(sanitize_vec3(axis, Vec3::X), Vec3::X);
        let a = sanitize_angle(min_angle_radians, -PI, PI, -PI);
        let b = sanitize_angle(max_angle_radians, -PI, PI, PI);
        let (min_ang, max_ang) = if a <= b { (a, b) } else { (b, a) };
        Self::Hinge {
            axis: clean_axis,
            min_angle_radians: min_ang,
            max_angle_radians: max_ang,
        }
    }

    /// Returns a sanitized version of this limit with all non-finite values replaced by safe defaults.
    #[must_use]
    pub fn sanitized(self) -> Self {
        match self {
            Self::None => Self::None,
            Self::Cone { max_angle_radians } => Self::cone(max_angle_radians),
            Self::Hinge {
                axis,
                min_angle_radians,
                max_angle_radians,
            } => Self::hinge(axis, min_angle_radians, max_angle_radians),
        }
    }

    /// Constrains `candidate_dir` relative to `reference_dir`, returning `(unit_dir, was_clamped)`.
    #[must_use]
    pub fn constrain_direction(self, reference_dir: Vec3, candidate_dir: Vec3) -> (Vec3, bool) {
        let ref_u = safe_unit_or(sanitize_vec3(reference_dir, Vec3::Y), Vec3::Y);
        let cand_u = safe_unit_or(sanitize_vec3(candidate_dir, ref_u), ref_u);

        match self.sanitized() {
            Self::None => (cand_u, false),
            Self::Cone { max_angle_radians } => {
                let dot = f64::from(ref_u.dot(cand_u)).clamp(-1.0, 1.0);
                let angle = dot.acos() as f32;
                if angle <= max_angle_radians + IK_EPSILON {
                    return (cand_u, false);
                }
                if max_angle_radians <= IK_EPSILON {
                    return (ref_u, true);
                }
                let perp = cand_u - ref_u * ref_u.dot(cand_u);
                let tangent = safe_unit_or(perp, orthogonal_axis(ref_u));
                let (sin_a, cos_a) = max_angle_radians.sin_cos();
                let clamped = safe_unit_or(ref_u * cos_a + tangent * sin_a, ref_u);
                (clamped, true)
            }
            Self::Hinge {
                axis,
                min_angle_radians,
                max_angle_radians,
            } => {
                let ref_proj = ref_u - axis * ref_u.dot(axis);
                let ref_in_plane = safe_unit_or(ref_proj, orthogonal_axis(axis));
                let ortho_in_plane = safe_unit_or(axis.cross(ref_in_plane), orthogonal_axis(axis));

                let cand_proj = cand_u - axis * cand_u.dot(axis);
                let off_plane = (cand_u - cand_proj).length_squared() > 1e-8;
                let cand_in_plane = safe_unit_or(cand_proj, ref_in_plane);

                let x = f64::from(cand_in_plane.dot(ref_in_plane));
                let y = f64::from(cand_in_plane.dot(ortho_in_plane));
                let raw_angle = y.atan2(x) as f32;
                let clamped_angle = raw_angle.clamp(min_angle_radians, max_angle_radians);
                let angle_clamped = (clamped_angle - raw_angle).abs() > IK_EPSILON;
                let (sin_a, cos_a) = clamped_angle.sin_cos();
                let out_dir =
                    safe_unit_or(ref_in_plane * cos_a + ortho_in_plane * sin_a, ref_in_plane);
                (out_dir, off_plane || angle_clamped)
            }
        }
    }

    fn write_hash(self, hasher: &mut Blake3Hasher) {
        match self.sanitized() {
            Self::None => {
                hasher.write_u32(0);
            }
            Self::Cone { max_angle_radians } => {
                hasher.write_u32(1);
                hasher.write_f32(max_angle_radians);
            }
            Self::Hinge {
                axis,
                min_angle_radians,
                max_angle_radians,
            } => {
                hasher.write_u32(2);
                hasher.write_vec3(axis);
                hasher.write_f32(min_angle_radians);
                hasher.write_f32(max_angle_radians);
            }
        }
    }
}

/// Input parameters for the deterministic Look-At bone constraint solver.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct LookAtInput {
    pub bone_pos: Vec3,
    pub current_rotation: Quat,
    pub reference_rotation: Quat,
    pub local_forward_axis: Vec3,
    pub local_up_axis: Vec3,
    pub world_up: Vec3,
    pub target_pos: Vec3,
    pub weight: f32,
    pub max_yaw_radians: f32,
    pub max_pitch_radians: f32,
    pub max_cone_angle_radians: f32,
}

impl LookAtInput {
    /// Creates a Look-At input with default local axes (`-Z` forward, `+Y` up) and unconstrained limits.
    #[must_use]
    pub fn new(bone_pos: Vec3, current_rotation: Quat, target_pos: Vec3) -> Self {
        let clean_rot = normalize_quat_safe(current_rotation);
        Self {
            bone_pos,
            current_rotation: clean_rot,
            reference_rotation: clean_rot,
            local_forward_axis: Vec3::NEG_Z,
            local_up_axis: Vec3::Y,
            world_up: Vec3::Y,
            target_pos,
            weight: 1.0,
            max_yaw_radians: PI,
            max_pitch_radians: FRAC_PI_2,
            max_cone_angle_radians: PI,
        }
    }

    #[must_use]
    pub const fn with_reference_rotation(mut self, reference_rotation: Quat) -> Self {
        self.reference_rotation = reference_rotation;
        self
    }

    #[must_use]
    pub const fn with_local_axes(mut self, forward: Vec3, up: Vec3) -> Self {
        self.local_forward_axis = forward;
        self.local_up_axis = up;
        self
    }

    #[must_use]
    pub const fn with_world_up(mut self, world_up: Vec3) -> Self {
        self.world_up = world_up;
        self
    }

    #[must_use]
    pub const fn with_weight(mut self, weight: f32) -> Self {
        self.weight = weight;
        self
    }

    #[must_use]
    pub const fn with_angle_limits(
        mut self,
        max_yaw_radians: f32,
        max_pitch_radians: f32,
        max_cone_angle_radians: f32,
    ) -> Self {
        self.max_yaw_radians = max_yaw_radians;
        self.max_pitch_radians = max_pitch_radians;
        self.max_cone_angle_radians = max_cone_angle_radians;
        self
    }
}

/// Output of [`solve_look_at`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct LookAtSolution {
    pub rotation: Quat,
    pub delta_rotation: Quat,
    pub aim_direction: Vec3,
    pub yaw_radians: f32,
    pub pitch_radians: f32,
    pub clamped: bool,
}

impl LookAtSolution {
    #[must_use]
    pub fn is_finite(&self) -> bool {
        self.rotation.is_finite()
            && self.delta_rotation.is_finite()
            && self.aim_direction.is_finite()
            && self.yaw_radians.is_finite()
            && self.pitch_radians.is_finite()
    }

    #[must_use]
    pub fn blake3_state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(b"unbound.anim.ik.look_at.v1");
        hasher.write_quat(canonical_quat(self.rotation));
        hasher.write_quat(canonical_quat(self.delta_rotation));
        hasher.write_vec3(sanitize_vec3(self.aim_direction, Vec3::NEG_Z));
        hasher.write_f32(if self.yaw_radians.is_finite() {
            self.yaw_radians
        } else {
            0.0
        });
        hasher.write_f32(if self.pitch_radians.is_finite() {
            self.pitch_radians
        } else {
            0.0
        });
        hasher.write_bool(self.clamped);
        hasher.finalize()
    }
}

/// Solves a deterministic Look-At bone constraint with yaw, pitch, and cone angle limits.
#[must_use]
pub fn solve_look_at(input: LookAtInput) -> LookAtSolution {
    let bone_pos = sanitize_vec3(input.bone_pos, Vec3::ZERO);
    let target_pos = sanitize_vec3(input.target_pos, bone_pos);
    let current_rot = canonical_quat(input.current_rotation);
    let ref_rot = canonical_quat(input.reference_rotation);
    let weight = sanitize_unit_interval(input.weight);

    let local_fwd = safe_unit_or(
        sanitize_vec3(input.local_forward_axis, Vec3::NEG_Z),
        Vec3::NEG_Z,
    );
    let raw_local_up = safe_unit_or(sanitize_vec3(input.local_up_axis, Vec3::Y), Vec3::Y);
    let local_up = orthonormalize_up(local_fwd, raw_local_up);
    let local_right = safe_unit_or(local_up.cross(local_fwd), orthogonal_axis(local_fwd));
    let local_basis = Mat3::from_cols(local_right, local_up, local_fwd);

    let world_up = safe_unit_or(sanitize_vec3(input.world_up, Vec3::Y), Vec3::Y);
    let max_yaw = sanitize_angle(input.max_yaw_radians, 0.0, PI, PI);
    let max_pitch = sanitize_angle(input.max_pitch_radians, 0.0, FRAC_PI_2, FRAC_PI_2);
    let max_cone = sanitize_angle(input.max_cone_angle_radians, 0.0, PI, PI);

    let current_aim = safe_unit_or(current_rot * local_fwd, Vec3::NEG_Z);
    let to_target_d = target_pos.as_dvec3() - bone_pos.as_dvec3();
    let dist_d = to_target_d.length();

    if !dist_d.is_finite() || dist_d <= f64::from(IK_EPSILON) {
        return LookAtSolution {
            rotation: current_rot,
            delta_rotation: Quat::IDENTITY,
            aim_direction: current_aim,
            yaw_radians: 0.0,
            pitch_radians: 0.0,
            clamped: true,
        };
    }

    let raw_world_dir = safe_unit_from_dvec3(to_target_d, current_aim);

    let ref_fwd = safe_unit_or(ref_rot * local_fwd, Vec3::NEG_Z);
    let ref_up = orthonormalize_up(ref_fwd, safe_unit_or(ref_rot * local_up, world_up));
    let ref_right = safe_unit_or(ref_up.cross(ref_fwd), orthogonal_axis(ref_fwd));

    let local_x = f64::from(raw_world_dir.dot(ref_right));
    let local_y = f64::from(raw_world_dir.dot(ref_up)).clamp(-1.0, 1.0);
    let local_z = f64::from(raw_world_dir.dot(ref_fwd));

    let raw_yaw = local_x.atan2(local_z) as f32;
    let raw_pitch = local_y.asin() as f32;

    let clamped_yaw = raw_yaw.clamp(-max_yaw, max_yaw);
    let clamped_pitch = raw_pitch.clamp(-max_pitch, max_pitch);
    let mut clamped = (clamped_yaw - raw_yaw).abs() > IK_EPSILON
        || (clamped_pitch - raw_pitch).abs() > IK_EPSILON;

    let (sin_y, cos_y) = clamped_yaw.sin_cos();
    let (sin_p, cos_p) = clamped_pitch.sin_cos();
    let mut constrained_dir = safe_unit_or(
        ref_right * (sin_y * cos_p) + ref_up * sin_p + ref_fwd * (cos_y * cos_p),
        ref_fwd,
    );

    let cone_limit = JointAngleLimit::cone(max_cone);
    let (cone_dir, cone_clamped) = cone_limit.constrain_direction(ref_fwd, constrained_dir);
    if cone_clamped {
        constrained_dir = cone_dir;
        clamped = true;
    }

    let final_yaw = f64::from(constrained_dir.dot(ref_right))
        .atan2(f64::from(constrained_dir.dot(ref_fwd))) as f32;
    let final_pitch = f64::from(constrained_dir.dot(ref_up))
        .clamp(-1.0, 1.0)
        .asin() as f32;

    let target_up = orthonormalize_up(constrained_dir, world_up);
    let target_right = safe_unit_or(
        target_up.cross(constrained_dir),
        orthogonal_axis(constrained_dir),
    );
    let world_basis = Mat3::from_cols(target_right, target_up, constrained_dir);
    let target_mat = world_basis * local_basis.transpose();
    let target_rot = canonical_quat(Quat::from_mat3(&target_mat));

    let solved_rot = if weight <= IK_EPSILON {
        current_rot
    } else if weight >= 1.0 - IK_EPSILON {
        target_rot
    } else {
        canonical_quat(slerp_shortest_arc(current_rot, target_rot, weight))
    };

    let delta_rotation = canonical_quat(solved_rot * current_rot.conjugate());
    let aim_direction = safe_unit_or(solved_rot * local_fwd, constrained_dir);

    LookAtSolution {
        rotation: solved_rot,
        delta_rotation,
        aim_direction,
        yaw_radians: if final_yaw.is_finite() {
            final_yaw
        } else {
            0.0
        },
        pitch_radians: if final_pitch.is_finite() {
            final_pitch
        } else {
            0.0
        },
        clamped,
    }
}

/// Configuration for the deterministic FABRIK IK chain solver.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FabrikConfig {
    pub max_iterations: u32,
    pub tolerance: f32,
    pub max_extension_margin: f32,
    pub pole_target: Option<Vec3>,
}

impl Default for FabrikConfig {
    fn default() -> Self {
        Self {
            max_iterations: DEFAULT_FABRIK_MAX_ITERATIONS,
            tolerance: DEFAULT_FABRIK_TOLERANCE,
            max_extension_margin: 0.0,
            pole_target: None,
        }
    }
}

impl FabrikConfig {
    #[must_use]
    pub const fn new(max_iterations: u32, tolerance: f32) -> Self {
        Self {
            max_iterations,
            tolerance,
            max_extension_margin: 0.0,
            pole_target: None,
        }
    }

    #[must_use]
    pub const fn with_pole_target(mut self, pole_target: Vec3) -> Self {
        self.pole_target = Some(pole_target);
        self
    }

    #[must_use]
    pub const fn with_max_extension_margin(mut self, margin: f32) -> Self {
        self.max_extension_margin = margin;
        self
    }

    #[must_use]
    pub fn sanitized(self) -> Self {
        let max_iterations = self.max_iterations.min(MAX_FABRIK_ITERATIONS_CAP);
        let tolerance = if self.tolerance.is_finite() && self.tolerance > 0.0 {
            self.tolerance.max(MIN_FABRIK_TOLERANCE)
        } else {
            DEFAULT_FABRIK_TOLERANCE
        };
        let max_extension_margin =
            if self.max_extension_margin.is_finite() && self.max_extension_margin > 0.0 {
                self.max_extension_margin
            } else {
                0.0
            };
        let pole_target = self.pole_target.filter(|p| p.is_finite());
        Self {
            max_iterations,
            tolerance,
            max_extension_margin,
            pole_target,
        }
    }
}

/// Solution produced by [`solve_fabrik`] or [`FabrikSolver::solve`].
#[derive(Debug, Clone, PartialEq)]
pub struct FabrikSolution {
    pub positions: Vec<Vec3>,
    pub rotations: Vec<Quat>,
    pub iterations: u32,
    pub residual_error: f32,
    pub converged: bool,
    pub unreachable: bool,
    pub limit_clamped: bool,
}

impl FabrikSolution {
    #[must_use]
    pub fn is_finite(&self) -> bool {
        self.residual_error.is_finite()
            && self.positions.iter().all(|p| p.is_finite())
            && self.rotations.iter().all(|q| q.is_finite())
    }

    #[must_use]
    pub fn blake3_state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(b"unbound.anim.ik.fabrik_solution.v1");
        hasher.write_u64(self.positions.len() as u64);
        for &pos in &self.positions {
            hasher.write_vec3(sanitize_vec3(pos, Vec3::ZERO));
        }
        hasher.write_u64(self.rotations.len() as u64);
        for &rot in &self.rotations {
            hasher.write_quat(canonical_quat(rot));
        }
        hasher.write_u32(self.iterations);
        hasher.write_f32(if self.residual_error.is_finite() {
            self.residual_error
        } else {
            0.0
        });
        hasher.write_bool(self.converged);
        hasher.write_bool(self.unreachable);
        hasher.write_bool(self.limit_clamped);
        hasher.finalize()
    }
}

/// Reusable deterministic FABRIK solver with persistent scratch buffers and state hashing.
#[derive(Debug, Clone)]
pub struct FabrikSolver {
    config: FabrikConfig,
    positions: Vec<Vec3>,
    rotations: Vec<Quat>,
    lengths: Vec<f64>,
    orig_dirs: Vec<Vec3>,
    last_limits: Vec<JointAngleLimit>,
    last_target: Vec3,
    last_iterations: u32,
    last_residual_error: f32,
    last_converged: bool,
    last_unreachable: bool,
    last_limit_clamped: bool,
}

impl Default for FabrikSolver {
    fn default() -> Self {
        Self::new(FabrikConfig::default())
    }
}

impl FabrikSolver {
    #[must_use]
    pub fn new(config: FabrikConfig) -> Self {
        Self {
            config: config.sanitized(),
            positions: Vec::new(),
            rotations: Vec::new(),
            lengths: Vec::new(),
            orig_dirs: Vec::new(),
            last_limits: Vec::new(),
            last_target: Vec3::ZERO,
            last_iterations: 0,
            last_residual_error: 0.0,
            last_converged: false,
            last_unreachable: false,
            last_limit_clamped: false,
        }
    }

    #[must_use]
    pub fn with_capacity(config: FabrikConfig, joint_count: usize) -> Self {
        let seg_count = joint_count.saturating_sub(1);
        Self {
            config: config.sanitized(),
            positions: Vec::with_capacity(joint_count),
            rotations: Vec::with_capacity(seg_count),
            lengths: Vec::with_capacity(seg_count),
            orig_dirs: Vec::with_capacity(seg_count),
            last_limits: Vec::with_capacity(seg_count),
            last_target: Vec3::ZERO,
            last_iterations: 0,
            last_residual_error: 0.0,
            last_converged: false,
            last_unreachable: false,
            last_limit_clamped: false,
        }
    }

    #[must_use]
    pub fn config(&self) -> FabrikConfig {
        self.config
    }

    pub fn set_config(&mut self, config: FabrikConfig) {
        self.config = config.sanitized();
    }

    #[must_use]
    pub fn last_positions(&self) -> &[Vec3] {
        &self.positions
    }

    #[must_use]
    pub fn last_rotations(&self) -> &[Quat] {
        &self.rotations
    }

    #[must_use]
    pub fn last_iterations(&self) -> u32 {
        self.last_iterations
    }

    #[must_use]
    pub fn last_residual_error(&self) -> f32 {
        self.last_residual_error
    }

    #[must_use]
    pub fn last_converged(&self) -> bool {
        self.last_converged
    }

    #[must_use]
    pub fn last_unreachable(&self) -> bool {
        self.last_unreachable
    }

    #[must_use]
    pub fn last_limit_clamped(&self) -> bool {
        self.last_limit_clamped
    }

    /// Solves the chain in-place using reusable buffers, updating internal state.
    pub fn solve_in_place(&mut self, positions: &[Vec3], target: Vec3, limits: &[JointAngleLimit]) {
        let cfg = self.config.sanitized();
        self.config = cfg;
        self.positions.clear();
        self.rotations.clear();
        self.lengths.clear();
        self.orig_dirs.clear();
        self.last_limits.clear();

        if positions.is_empty() {
            self.last_target = sanitize_vec3(target, Vec3::ZERO);
            self.last_iterations = 0;
            self.last_residual_error = 0.0;
            self.last_converged = true;
            self.last_unreachable = false;
            self.last_limit_clamped = false;
            return;
        }

        let mut prev = Vec3::ZERO;
        for &p in positions {
            let clean = sanitize_vec3(p, prev);
            self.positions.push(clean);
            prev = clean;
        }

        let tip_fallback = *self.positions.last().unwrap_or(&Vec3::ZERO);
        let clean_target = sanitize_vec3(target, tip_fallback);
        self.last_target = clean_target;

        if self.positions.len() == 1 {
            let err = (self.positions[0] - clean_target).length();
            self.last_iterations = 0;
            self.last_residual_error = if err.is_finite() { err } else { 0.0 };
            self.last_converged = self.last_residual_error <= cfg.tolerance;
            self.last_unreachable = !self.last_converged;
            self.last_limit_clamped = false;
            return;
        }

        let seg_count = self.positions.len() - 1;
        let mut total_length_d = 0.0_f64;
        for i in 0..seg_count {
            let delta = self.positions[i + 1].as_dvec3() - self.positions[i].as_dvec3();
            let raw_len = delta.length();
            let len = if raw_len.is_finite() && raw_len <= f64::from(f32::MAX) * 0.25 {
                raw_len
            } else {
                0.0
            };
            self.lengths.push(len);
            total_length_d += len;
            self.orig_dirs.push(safe_unit_from_dvec3(delta, Vec3::Y));
            let lim = limits
                .get(i)
                .copied()
                .unwrap_or(JointAngleLimit::None)
                .sanitized();
            self.last_limits.push(lim);
        }

        let root_pos = self.positions[0];
        let to_target_d = clean_target.as_dvec3() - root_pos.as_dvec3();
        let dist_to_target_d = to_target_d.length();
        let has_active_limits = self
            .last_limits
            .iter()
            .any(|lim| !matches!(lim, JointAngleLimit::None));

        if !total_length_d.is_finite() || total_length_d <= f64::from(IK_EPSILON) {
            self.rotations.resize(seg_count, Quat::IDENTITY);
            let err = (self.positions[seg_count] - clean_target).length();
            self.last_iterations = 0;
            self.last_residual_error = if err.is_finite() { err } else { 0.0 };
            self.last_converged = self.last_residual_error <= cfg.tolerance;
            self.last_unreachable = !self.last_converged;
            self.last_limit_clamped = false;
            return;
        }

        let margin_d = f64::from(cfg.max_extension_margin).min(total_length_d * 0.5);
        let max_reach_d = (total_length_d - margin_d).max(f64::from(IK_EPSILON));
        let unreachable = !dist_to_target_d.is_finite() || dist_to_target_d > max_reach_d;

        let effective_target = if unreachable
            && dist_to_target_d.is_finite()
            && dist_to_target_d > f64::from(IK_EPSILON)
        {
            let dir = safe_unit_from_dvec3(to_target_d, self.orig_dirs[0]);
            sanitize_vec3(root_pos + dir * (max_reach_d as f32), clean_target)
        } else {
            clean_target
        };

        let mut limit_clamped = false;
        let mut iterations = 0_u32;

        if unreachable && !has_active_limits && cfg.max_iterations > 0 {
            let stretch_dir = safe_unit_from_dvec3(to_target_d, self.orig_dirs[0]);
            self.positions[0] = root_pos;
            let mut acc_d = root_pos.as_dvec3();
            let dir_d = stretch_dir.as_dvec3();
            let scale_d = max_reach_d / total_length_d;
            for i in 0..seg_count {
                acc_d += dir_d * (self.lengths[i] * scale_d);
                self.positions[i + 1] = sanitize_vec3(acc_d.as_vec3(), self.positions[i]);
            }
            iterations = 1;
        } else if cfg.max_iterations > 0 {
            if let Some(pole) = cfg.pole_target {
                apply_collinear_pole_nudge(
                    &mut self.positions,
                    &self.lengths,
                    effective_target,
                    pole,
                );
            }

            let tol_d = f64::from(cfg.tolerance);
            for _ in 0..cfg.max_iterations {
                let err_d =
                    (self.positions[seg_count].as_dvec3() - effective_target.as_dvec3()).length();
                if err_d.is_finite() && err_d <= tol_d {
                    break;
                }

                // Forward reaching: tip -> root
                self.positions[seg_count] = effective_target;
                for i in (0..seg_count).rev() {
                    let next_d = self.positions[i + 1].as_dvec3();
                    let cur_d = self.positions[i].as_dvec3();
                    let dir = safe_unit_from_dvec3(cur_d - next_d, -self.orig_dirs[i]);
                    let moved = next_d + dir.as_dvec3() * self.lengths[i];
                    self.positions[i] = sanitize_vec3(moved.as_vec3(), self.positions[i + 1]);
                }

                // Backward reaching: root -> tip (with deterministic joint angle limits)
                self.positions[0] = root_pos;
                for i in 0..seg_count {
                    let cur_d = self.positions[i].as_dvec3();
                    let next_d = self.positions[i + 1].as_dvec3();
                    let raw_dir = safe_unit_from_dvec3(next_d - cur_d, self.orig_dirs[i]);
                    let ref_dir = if i == 0 {
                        self.orig_dirs[0]
                    } else {
                        safe_unit_from_dvec3(
                            self.positions[i].as_dvec3() - self.positions[i - 1].as_dvec3(),
                            self.orig_dirs[i - 1],
                        )
                    };
                    let (final_dir, clamped_now) =
                        self.last_limits[i].constrain_direction(ref_dir, raw_dir);
                    if clamped_now {
                        limit_clamped = true;
                    }
                    let moved = cur_d + final_dir.as_dvec3() * self.lengths[i];
                    self.positions[i + 1] = sanitize_vec3(moved.as_vec3(), self.positions[i]);
                }

                iterations += 1;
            }
        }

        // Compute world delta rotations for each bone segment.
        for i in 0..seg_count {
            let new_dir = safe_unit_from_dvec3(
                self.positions[i + 1].as_dvec3() - self.positions[i].as_dvec3(),
                self.orig_dirs[i],
            );
            let fallback_axis = orthogonal_axis(self.orig_dirs[i]);
            self.rotations
                .push(canonical_quat(rotation_between_unit_vecs(
                    self.orig_dirs[i],
                    new_dir,
                    fallback_axis,
                )));
        }

        let final_err_d = (self.positions[seg_count].as_dvec3() - clean_target.as_dvec3()).length();
        let residual_error = if final_err_d.is_finite() {
            final_err_d as f32
        } else {
            0.0
        };

        self.last_iterations = iterations;
        self.last_residual_error = residual_error;
        self.last_converged = residual_error <= cfg.tolerance;
        self.last_unreachable = unreachable;
        self.last_limit_clamped = limit_clamped;
    }

    /// Solves the chain and returns a cloned [`FabrikSolution`].
    #[must_use]
    pub fn solve(
        &mut self,
        positions: &[Vec3],
        target: Vec3,
        limits: &[JointAngleLimit],
    ) -> FabrikSolution {
        self.solve_in_place(positions, target, limits);
        FabrikSolution {
            positions: self.positions.clone(),
            rotations: self.rotations.clone(),
            iterations: self.last_iterations,
            residual_error: self.last_residual_error,
            converged: self.last_converged,
            unreachable: self.last_unreachable,
            limit_clamped: self.last_limit_clamped,
        }
    }

    /// Returns a deterministic BLAKE3 hash of the solver's full configuration and last solved state.
    #[must_use]
    pub fn blake3_state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(b"unbound.anim.ik.fabrik_solver.v1");
        hasher.write_u32(self.config.max_iterations);
        hasher.write_f32(self.config.tolerance);
        hasher.write_f32(self.config.max_extension_margin);
        match self.config.pole_target {
            Some(p) => {
                hasher.write_bool(true);
                hasher.write_vec3(sanitize_vec3(p, Vec3::ZERO));
            }
            None => {
                hasher.write_bool(false);
            }
        }
        hasher.write_vec3(sanitize_vec3(self.last_target, Vec3::ZERO));
        hasher.write_u64(self.positions.len() as u64);
        for &pos in &self.positions {
            hasher.write_vec3(sanitize_vec3(pos, Vec3::ZERO));
        }
        hasher.write_u64(self.rotations.len() as u64);
        for &rot in &self.rotations {
            hasher.write_quat(canonical_quat(rot));
        }
        hasher.write_u64(self.last_limits.len() as u64);
        for &lim in &self.last_limits {
            lim.write_hash(&mut hasher);
        }
        hasher.write_u32(self.last_iterations);
        hasher.write_f32(self.last_residual_error);
        hasher.write_bool(self.last_converged);
        hasher.write_bool(self.last_unreachable);
        hasher.write_bool(self.last_limit_clamped);
        hasher.finalize()
    }
}

/// Pure functional entry point for solving a 2-bone or multi-bone IK chain via deterministic FABRIK.
#[must_use]
pub fn solve_fabrik(
    positions: &[Vec3],
    target: Vec3,
    limits: &[JointAngleLimit],
    config: FabrikConfig,
) -> FabrikSolution {
    let mut solver = FabrikSolver::with_capacity(config, positions.len());
    solver.solve(positions, target, limits)
}

fn apply_collinear_pole_nudge(positions: &mut [Vec3], lengths: &[f64], target: Vec3, pole: Vec3) {
    if positions.len() < 3 {
        return;
    }
    let root = positions[0];
    let to_target = safe_unit_from_dvec3(target.as_dvec3() - root.as_dvec3(), Vec3::Y);
    let to_pole = safe_unit_from_dvec3(pole.as_dvec3() - root.as_dvec3(), Vec3::ZERO);
    let bend_dir = resolve_bend_direction(to_target, to_pole, orthogonal_axis(to_target));

    let mut max_off_axis_sq = 0.0_f32;
    for pos in positions.iter().skip(1) {
        let rel = *pos - root;
        let perp = rel - to_target * rel.dot(to_target);
        max_off_axis_sq = max_off_axis_sq.max(perp.length_squared());
    }

    // Only nudge when the chain is nearly collinear with the root->target line.
    if max_off_axis_sq <= 1e-6 {
        let mid_idx = positions.len() / 2;
        let nudge_scale = (lengths
            .get(mid_idx.saturating_sub(1))
            .copied()
            .unwrap_or(1.0) as f32)
            .max(0.01)
            * 0.05;
        positions[mid_idx] = sanitize_vec3(
            positions[mid_idx] + bend_dir * nudge_scale,
            positions[mid_idx],
        );
    }
}

fn sanitize_vec3(v: Vec3, fallback: Vec3) -> Vec3 {
    Vec3::new(
        if v.x.is_finite() { v.x } else { fallback.x },
        if v.y.is_finite() { v.y } else { fallback.y },
        if v.z.is_finite() { v.z } else { fallback.z },
    )
}

fn sanitize_angle(value: f32, min_val: f32, max_val: f32, fallback: f32) -> f32 {
    if value.is_finite() {
        value.clamp(min_val, max_val)
    } else {
        fallback.clamp(min_val, max_val)
    }
}

fn sanitize_unit_interval(value: f32) -> f32 {
    if value.is_finite() {
        value.clamp(0.0, 1.0)
    } else {
        0.0
    }
}

fn canonical_quat(q: Quat) -> Quat {
    let n = normalize_quat_safe(q);
    if n.w < 0.0 {
        Quat::from_xyzw(-n.x, -n.y, -n.z, -n.w)
    } else {
        n
    }
}

fn orthonormalize_up(forward: Vec3, up_hint: Vec3) -> Vec3 {
    let proj = up_hint - forward * up_hint.dot(forward);
    safe_unit_or(proj, orthogonal_axis(forward))
}

fn safe_unit_from_dvec3(v: DVec3, fallback: Vec3) -> Vec3 {
    let len = v.length();
    if len.is_finite() && len > 1e-12 {
        let unit = (v / len).as_vec3();
        if unit.is_finite() && unit.length_squared() > AXIS_EPSILON_SQ {
            return unit / unit.length();
        }
    }
    fallback
}

fn safe_unit_or(v: Vec3, fallback: Vec3) -> Vec3 {
    let len_sq = v.length_squared();
    if len_sq.is_finite() && len_sq > AXIS_EPSILON_SQ {
        let unit = v / len_sq.sqrt();
        if unit.is_finite() {
            return unit;
        }
    }
    fallback
}

fn orthogonal_axis(dir: Vec3) -> Vec3 {
    let reference = if dir.y.abs() < 0.9 { Vec3::Y } else { Vec3::X };
    safe_unit_or(dir.cross(reference), Vec3::Z)
}

fn resolve_bend_direction(target_dir: Vec3, to_pole: Vec3, fallback_upper: Vec3) -> Vec3 {
    let pole_proj = to_pole - target_dir * to_pole.dot(target_dir);
    let pole_len_sq = pole_proj.length_squared();
    if pole_len_sq.is_finite() && pole_len_sq > AXIS_EPSILON_SQ {
        return pole_proj / pole_len_sq.sqrt();
    }

    let mid_proj = fallback_upper - target_dir * fallback_upper.dot(target_dir);
    let mid_len_sq = mid_proj.length_squared();
    if mid_len_sq.is_finite() && mid_len_sq > AXIS_EPSILON_SQ {
        return mid_proj / mid_len_sq.sqrt();
    }

    orthogonal_axis(target_dir)
}

fn rotation_between_unit_vecs(from: Vec3, to: Vec3, fallback_axis: Vec3) -> Quat {
    let dot = from.dot(to).clamp(-1.0, 1.0);
    if !dot.is_finite() || dot >= 1.0 - IK_EPSILON {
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
    use std::f32::consts::{FRAC_PI_2, FRAC_PI_3, FRAC_PI_4, FRAC_PI_6};

    use glam::{Quat, Vec3};

    use super::{
        FabrikConfig, FabrikSolver, JointAngleLimit, LookAtInput, MAX_FABRIK_ITERATIONS_CAP,
        TwoBoneIkInput, solve_fabrik, solve_look_at, solve_two_bone_ik,
    };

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

        let rotated_mid = input.root_pos + sol.upper_rotation * (input.mid_pos - input.root_pos);
        let rotated_tip = rotated_mid + sol.lower_rotation * (input.tip_pos - input.mid_pos);
        assert!((rotated_mid - sol.solved_mid_pos).length() <= 1e-4);
        assert!((rotated_tip - sol.solved_tip_pos).length() <= 1e-4);

        assert!(sol.solved_mid_pos.z > input.target_pos.z);
        assert_eq!(
            sol.blake3_state_hash(),
            solve_two_bone_ik(input).blake3_state_hash()
        );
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

    #[test]
    fn look_at_aims_at_target_and_respects_weight_and_angle_limits() {
        let input = LookAtInput::new(Vec3::ZERO, Quat::IDENTITY, Vec3::new(2.0, 1.0, -3.0));
        let sol = solve_look_at(input);
        assert!(sol.is_finite());
        assert!(!sol.clamped);
        let expected_dir = (input.target_pos - input.bone_pos).normalize();
        assert!((sol.aim_direction - expected_dir).length() <= 1e-5);
        assert!((sol.rotation.length() - 1.0).abs() <= 1e-5);

        // Apply strict yaw/pitch limits so an extreme side target is clamped.
        let limited = LookAtInput::new(Vec3::ZERO, Quat::IDENTITY, Vec3::new(5.0, 4.0, -0.5))
            .with_angle_limits(FRAC_PI_4, FRAC_PI_6, FRAC_PI_3);
        let limited_sol = solve_look_at(limited);
        assert!(limited_sol.is_finite());
        assert!(limited_sol.clamped);
        assert!(limited_sol.yaw_radians.abs() <= FRAC_PI_4 + 1e-4);
        assert!(limited_sol.pitch_radians.abs() <= FRAC_PI_6 + 1e-4);
        let cone_angle = Vec3::NEG_Z
            .dot(limited_sol.aim_direction)
            .clamp(-1.0, 1.0)
            .acos();
        assert!(cone_angle <= FRAC_PI_3 + 1e-4);

        // Zero weight preserves current rotation exactly.
        let zero_weight = input.with_weight(0.0);
        let zero_sol = solve_look_at(zero_weight);
        assert_eq!(zero_sol.rotation, Quat::IDENTITY);
        assert_eq!(zero_sol.delta_rotation, Quat::IDENTITY);

        // Half weight interpolates between current and full aim.
        let half_sol = solve_look_at(input.with_weight(0.5));
        assert!(half_sol.is_finite());
        assert!(half_sol.aim_direction.dot(Vec3::NEG_Z) > sol.aim_direction.dot(Vec3::NEG_Z));
        assert!(half_sol.aim_direction.dot(expected_dir) > Vec3::NEG_Z.dot(expected_dir));
    }

    #[test]
    fn look_at_sanitizes_nan_inf_and_zero_distance_deterministically() {
        let bad = LookAtInput {
            bone_pos: Vec3::new(f32::NAN, 1.0, f32::INFINITY),
            current_rotation: Quat::from_xyzw(f32::NAN, 0.0, 0.0, 0.0),
            reference_rotation: Quat::from_xyzw(f32::INFINITY, f32::NEG_INFINITY, 0.0, 0.0),
            local_forward_axis: Vec3::ZERO,
            local_up_axis: Vec3::new(f32::NAN, f32::NAN, f32::NAN),
            world_up: Vec3::ZERO,
            target_pos: Vec3::new(0.0, 1.0, 0.0),
            weight: f32::NAN,
            max_yaw_radians: f32::NEG_INFINITY,
            max_pitch_radians: f32::NAN,
            max_cone_angle_radians: f32::INFINITY,
        };
        let sol_a = solve_look_at(bad);
        let sol_b = solve_look_at(bad);
        assert!(sol_a.is_finite());
        assert!(sol_a.clamped);
        assert_eq!(sol_a, sol_b);
        assert_eq!(sol_a.blake3_state_hash(), sol_b.blake3_state_hash());
    }

    #[test]
    fn fabrik_two_bone_and_multi_bone_chains_converge_preserving_lengths() {
        // 2-bone chain (3 joints)
        let two_bone = [
            Vec3::new(0.0, 0.0, 0.0),
            Vec3::new(0.0, 1.0, 0.0),
            Vec3::new(0.0, 2.0, 0.0),
        ];
        let target_2 = Vec3::new(1.0, 1.0, 0.3);
        let cfg = FabrikConfig::new(24, 1e-4).with_pole_target(Vec3::new(0.0, 1.0, 2.0));
        let sol_2 = solve_fabrik(&two_bone, target_2, &[], cfg);
        assert!(sol_2.is_finite());
        assert!(sol_2.converged);
        assert!(!sol_2.unreachable);
        assert!(sol_2.residual_error <= 1e-4);
        assert_eq!(sol_2.positions[0], two_bone[0]);
        assert!(((sol_2.positions[1] - sol_2.positions[0]).length() - 1.0).abs() <= 1e-4);
        assert!(((sol_2.positions[2] - sol_2.positions[1]).length() - 1.0).abs() <= 1e-4);
        assert_eq!(sol_2.rotations.len(), 2);

        // Multi-bone chain (5 joints, 4 bones)
        let multi_bone = [
            Vec3::new(0.0, 0.0, 0.0),
            Vec3::new(0.0, 1.0, 0.0),
            Vec3::new(0.0, 2.0, 0.0),
            Vec3::new(0.0, 3.0, 0.0),
            Vec3::new(0.0, 4.0, 0.0),
        ];
        let target_m = Vec3::new(1.8, 2.2, -1.1);
        let sol_m = solve_fabrik(&multi_bone, target_m, &[], cfg);
        assert!(sol_m.is_finite());
        assert!(sol_m.converged);
        assert!(!sol_m.unreachable);
        assert!(sol_m.residual_error <= 1e-4);
        assert_eq!(sol_m.positions[0], multi_bone[0]);
        for i in 0..4 {
            let seg_len = (sol_m.positions[i + 1] - sol_m.positions[i]).length();
            assert!(
                (seg_len - 1.0).abs() <= 1e-4,
                "segment {i} length drifted: {seg_len}"
            );
        }
    }

    #[test]
    fn fabrik_enforces_cone_and_hinge_joint_limits() {
        let chain = [
            Vec3::new(0.0, 0.0, 0.0),
            Vec3::new(0.0, 1.0, 0.0),
            Vec3::new(0.0, 2.0, 0.0),
            Vec3::new(0.0, 3.0, 0.0),
        ];

        // Cone limit: max 30 degrees per joint; target is far to +X so clamping must engage.
        let cone_limits = [
            JointAngleLimit::cone(FRAC_PI_6),
            JointAngleLimit::cone(FRAC_PI_6),
            JointAngleLimit::cone(FRAC_PI_6),
        ];
        let sol_cone = solve_fabrik(
            &chain,
            Vec3::new(3.0, 0.0, 0.0),
            &cone_limits,
            FabrikConfig::new(20, 1e-4),
        );
        assert!(sol_cone.is_finite());
        assert!(sol_cone.limit_clamped);
        let dir0 = (sol_cone.positions[1] - sol_cone.positions[0]).normalize();
        let dir1 = (sol_cone.positions[2] - sol_cone.positions[1]).normalize();
        let dir2 = (sol_cone.positions[3] - sol_cone.positions[2]).normalize();
        assert!(Vec3::Y.dot(dir0).clamp(-1.0, 1.0).acos() <= FRAC_PI_6 + 1e-3);
        assert!(dir0.dot(dir1).clamp(-1.0, 1.0).acos() <= FRAC_PI_6 + 1e-3);
        assert!(dir1.dot(dir2).clamp(-1.0, 1.0).acos() <= FRAC_PI_6 + 1e-3);

        // Hinge limit around Z axis (XY plane), bounds [0, FRAC_PI_2].
        let hinge_limits = [
            JointAngleLimit::hinge(Vec3::Z, 0.0, FRAC_PI_2),
            JointAngleLimit::hinge(Vec3::Z, 0.0, FRAC_PI_2),
            JointAngleLimit::hinge(Vec3::Z, 0.0, FRAC_PI_2),
        ];
        let sol_hinge = solve_fabrik(
            &chain,
            Vec3::new(1.5, 1.5, 2.0),
            &hinge_limits,
            FabrikConfig::new(20, 1e-4),
        );
        assert!(sol_hinge.is_finite());
        assert!(sol_hinge.limit_clamped);
        for p in &sol_hinge.positions {
            assert!(
                p.z.abs() <= 1e-4,
                "hinge around Z must stay in XY plane, got z={}",
                p.z
            );
        }
    }

    #[test]
    fn fabrik_handles_unreachable_target_iteration_cap_and_nan_inputs() {
        let chain = [
            Vec3::new(0.0, 0.0, 0.0),
            Vec3::new(0.0, 1.0, 0.0),
            Vec3::new(0.0, 2.0, 0.0),
        ];
        let far_target = Vec3::new(10.0, 0.0, 0.0);
        let sol = solve_fabrik(&chain, far_target, &[], FabrikConfig::new(u32::MAX, -5.0));
        assert!(sol.is_finite());
        assert!(sol.unreachable);
        assert!(sol.iterations <= MAX_FABRIK_ITERATIONS_CAP);
        assert!((sol.positions[2] - Vec3::new(2.0, 0.0, 0.0)).length() <= 1e-4);

        let bad_chain = [
            Vec3::new(f32::NAN, 0.0, f32::INFINITY),
            Vec3::new(0.0, 1.0, f32::NEG_INFINITY),
            Vec3::new(f32::NAN, 2.0, 0.0),
        ];
        let bad_limits = [
            JointAngleLimit::Cone {
                max_angle_radians: f32::NAN,
            },
            JointAngleLimit::Hinge {
                axis: Vec3::new(f32::NAN, 0.0, 0.0),
                min_angle_radians: f32::INFINITY,
                max_angle_radians: f32::NEG_INFINITY,
            },
        ];
        let bad_sol = solve_fabrik(
            &bad_chain,
            Vec3::new(f32::NAN, f32::INFINITY, 1.0),
            &bad_limits,
            FabrikConfig {
                max_iterations: 12,
                tolerance: f32::NAN,
                max_extension_margin: f32::INFINITY,
                pole_target: Some(Vec3::new(f32::NAN, 1.0, 0.0)),
            },
        );
        assert!(bad_sol.is_finite());
    }

    #[test]
    fn fabrik_double_run_blake3_state_hash_is_bit_identical() {
        let chain = [
            Vec3::new(0.0, 0.0, 0.0),
            Vec3::new(0.2, 0.9, 0.1),
            Vec3::new(0.4, 1.8, -0.2),
            Vec3::new(0.5, 2.7, 0.0),
        ];
        let limits = [
            JointAngleLimit::cone(FRAC_PI_3),
            JointAngleLimit::hinge(Vec3::X, -FRAC_PI_4, FRAC_PI_2),
            JointAngleLimit::None,
        ];
        let target = Vec3::new(1.1, 1.6, 0.9);
        let cfg = FabrikConfig::new(16, 1e-4).with_pole_target(Vec3::new(0.0, 1.5, 2.0));

        let mut solver_a = FabrikSolver::with_capacity(cfg, chain.len());
        let mut solver_b = FabrikSolver::with_capacity(cfg, chain.len());
        let sol_a = solver_a.solve(&chain, target, &limits);
        let sol_b = solver_b.solve(&chain, target, &limits);

        assert_eq!(sol_a, sol_b);
        assert_eq!(sol_a.blake3_state_hash(), sol_b.blake3_state_hash());
        assert_eq!(solver_a.blake3_state_hash(), solver_b.blake3_state_hash());
    }
}
