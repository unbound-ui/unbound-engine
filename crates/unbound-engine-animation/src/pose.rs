use std::collections::BTreeMap;

use glam::{Mat3, Mat4, Vec3};
use unbound_engine_core::{Blake3Hasher, DeterministicHasher};

use crate::error::AnimationError;
use crate::skeleton::{JointTransform, Skeleton};

#[must_use]
pub fn normal_matrix_from_mat4(matrix: Mat4) -> Mat3 {
    if !matrix.is_finite() {
        return Mat3::IDENTITY;
    }
    let upper = Mat3::from_mat4(matrix);
    let det = upper.determinant();
    if det.is_finite() && det.abs() > 1e-12 {
        let inv_t = upper.inverse().transpose();
        if inv_t.is_finite() {
            return inv_t;
        }
    }
    Mat3::IDENTITY
}

#[derive(Debug, Clone, PartialEq)]
pub struct SkeletonPose {
    prev_local: Vec<JointTransform>,
    cur_local: Vec<JointTransform>,
    local: Vec<JointTransform>,
    model_matrices: Vec<Mat4>,
    world_matrices: Vec<Mat4>,
    skin_matrices: Vec<Mat4>,
    normal_matrices: Vec<Mat3>,
}

impl SkeletonPose {
    #[must_use]
    pub fn from_skeleton(skeleton: &Skeleton) -> Self {
        let count = skeleton.joint_count();
        let default_poses = skeleton.default_local_poses();
        let mut pose = Self {
            prev_local: default_poses.clone(),
            cur_local: default_poses.clone(),
            local: default_poses,
            model_matrices: vec![Mat4::IDENTITY; count],
            world_matrices: vec![Mat4::IDENTITY; count],
            skin_matrices: vec![Mat4::IDENTITY; count],
            normal_matrices: vec![Mat3::IDENTITY; count],
        };
        pose.evaluate(skeleton, Mat4::IDENTITY);
        pose
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn restore_snapshot_parts(
        &mut self,
        prev_local: Vec<JointTransform>,
        cur_local: Vec<JointTransform>,
        local: Vec<JointTransform>,
        model_matrices: Vec<Mat4>,
        world_matrices: Vec<Mat4>,
        skin_matrices: Vec<Mat4>,
        normal_matrices: Vec<Mat3>,
    ) {
        self.prev_local = prev_local;
        self.cur_local = cur_local;
        self.local = local;
        self.model_matrices = model_matrices;
        self.world_matrices = world_matrices;
        self.skin_matrices = skin_matrices;
        self.normal_matrices = normal_matrices;
    }

    pub fn commit_fixed_local_poses(
        &mut self,
        skeleton: &Skeleton,
        poses: &[JointTransform],
    ) -> Result<(), AnimationError> {
        let count = skeleton.joint_count();
        if poses.len() != count {
            return Err(AnimationError::InvalidJointIndex {
                index: poses.len(),
                joint_count: count,
            });
        }
        self.prev_local.clone_from(&self.cur_local);
        self.cur_local.clear();
        self.cur_local.extend_from_slice(poses);
        self.local.clear();
        self.local.extend_from_slice(poses);
        Ok(())
    }

    pub fn reset_local_poses(
        &mut self,
        skeleton: &Skeleton,
        poses: &[JointTransform],
    ) -> Result<(), AnimationError> {
        let count = skeleton.joint_count();
        if poses.len() != count {
            return Err(AnimationError::InvalidJointIndex {
                index: poses.len(),
                joint_count: count,
            });
        }
        self.prev_local.clear();
        self.prev_local.extend_from_slice(poses);
        self.cur_local.clear();
        self.cur_local.extend_from_slice(poses);
        self.local.clear();
        self.local.extend_from_slice(poses);
        Ok(())
    }

    pub fn reset_to_bind_pose(&mut self, skeleton: &Skeleton, root_world: Mat4) {
        let default_poses = skeleton.default_local_poses();
        self.prev_local.clone_from(&default_poses);
        self.cur_local.clone_from(&default_poses);
        self.local = default_poses;
        self.evaluate(skeleton, root_world);
    }

    pub fn evaluate(&mut self, skeleton: &Skeleton, root_world: Mat4) {
        let count = skeleton.joint_count();
        self.ensure_capacity(count);
        let safe_root_world = if root_world.is_finite() {
            root_world
        } else {
            Mat4::IDENTITY
        };

        for &idx in skeleton.eval_order() {
            let Some(joint) = skeleton.joint(idx) else {
                continue;
            };
            let local_mat = self
                .local
                .get(idx)
                .copied()
                .unwrap_or(joint.default_local)
                .to_matrix();
            let raw_model_mat = match joint.parent {
                Some(parent_idx) => {
                    let parent_mat = self
                        .model_matrices
                        .get(parent_idx)
                        .copied()
                        .unwrap_or(Mat4::IDENTITY);
                    parent_mat * local_mat
                }
                None => local_mat,
            };
            let model_mat = if raw_model_mat.is_finite() {
                raw_model_mat
            } else {
                Mat4::IDENTITY
            };
            let safe_ibm = if joint.inverse_bind_matrix.is_finite() {
                joint.inverse_bind_matrix
            } else {
                Mat4::IDENTITY
            };
            let raw_skin_mat = model_mat * safe_ibm;
            let skin_mat = if raw_skin_mat.is_finite() {
                raw_skin_mat
            } else {
                Mat4::IDENTITY
            };
            let raw_world_mat = safe_root_world * model_mat;
            let world_mat = if raw_world_mat.is_finite() {
                raw_world_mat
            } else {
                Mat4::IDENTITY
            };
            let normal_mat = normal_matrix_from_mat4(skin_mat);

            self.model_matrices[idx] = model_mat;
            self.world_matrices[idx] = world_mat;
            self.skin_matrices[idx] = skin_mat;
            self.normal_matrices[idx] = normal_mat;
        }
    }

    pub fn evaluate_interpolated(&mut self, skeleton: &Skeleton, alpha: f32, root_world: Mat4) {
        let count = skeleton.joint_count();
        self.ensure_capacity(count);
        let t = if alpha.is_nan() {
            0.0
        } else {
            alpha.clamp(0.0, 1.0)
        };
        for idx in 0..count {
            let prev = self.prev_local.get(idx).copied().unwrap_or_default();
            let cur = self.cur_local.get(idx).copied().unwrap_or_default();
            self.local[idx] = prev.blend(cur, t);
        }
        self.evaluate(skeleton, root_world);
    }

    #[must_use]
    pub fn local_poses(&self) -> &[JointTransform] {
        &self.local
    }

    #[must_use]
    pub fn prev_local_poses(&self) -> &[JointTransform] {
        &self.prev_local
    }

    #[must_use]
    pub fn cur_local_poses(&self) -> &[JointTransform] {
        &self.cur_local
    }

    #[must_use]
    pub fn model_matrices(&self) -> &[Mat4] {
        &self.model_matrices
    }

    #[must_use]
    pub fn world_matrices(&self) -> &[Mat4] {
        &self.world_matrices
    }

    #[must_use]
    pub fn skin_matrices(&self) -> &[Mat4] {
        &self.skin_matrices
    }

    #[must_use]
    pub fn normal_matrices(&self) -> &[Mat3] {
        &self.normal_matrices
    }

    #[must_use]
    pub fn joint_model_matrix(&self, joint_index: usize) -> Option<Mat4> {
        self.model_matrices.get(joint_index).copied()
    }

    #[must_use]
    pub fn joint_world_matrix(&self, joint_index: usize) -> Option<Mat4> {
        self.world_matrices.get(joint_index).copied()
    }

    #[must_use]
    pub fn joint_skin_matrix(&self, joint_index: usize) -> Option<Mat4> {
        self.skin_matrices.get(joint_index).copied()
    }

    #[must_use]
    pub fn joint_normal_matrix(&self, joint_index: usize) -> Option<Mat3> {
        self.normal_matrices.get(joint_index).copied()
    }

    #[must_use]
    pub fn skin_vertex(
        &self,
        position: Vec3,
        normal: Vec3,
        joints: [usize; 4],
        weights: [f32; 4],
    ) -> (Vec3, Vec3) {
        let safe_pos = if position.is_finite() {
            position
        } else {
            Vec3::ZERO
        };
        let safe_norm = if normal.is_finite() {
            normal
        } else {
            Vec3::ZERO
        };
        let mut blended = Mat4::ZERO;
        let mut weight_sum = 0.0_f32;
        for i in 0..4 {
            let w = weights[i];
            if w.is_finite() && w > 0.0 {
                let raw_mat = self
                    .skin_matrices
                    .get(joints[i])
                    .copied()
                    .unwrap_or(Mat4::IDENTITY);
                let mat = if raw_mat.is_finite() {
                    raw_mat
                } else {
                    Mat4::IDENTITY
                };
                blended += mat * w;
                weight_sum += w;
            }
        }
        if !weight_sum.is_finite() || weight_sum <= 1e-12 || !blended.is_finite() {
            return (safe_pos, safe_norm.normalize_or_zero());
        }
        let raw_pos = blended.transform_point3(safe_pos);
        let skinned_pos = if raw_pos.is_finite() {
            raw_pos
        } else {
            safe_pos
        };
        let normal_mat = normal_matrix_from_mat4(blended);
        let raw_norm = normal_mat * safe_norm;
        let skinned_normal = if raw_norm.is_finite() {
            raw_norm.normalize_or_zero()
        } else {
            safe_norm.normalize_or_zero()
        };
        (skinned_pos, skinned_normal)
    }

    pub fn pack_skin_matrices_mat3x4_into(&self, out: &mut Vec<[[f32; 4]; 3]>) {
        out.clear();
        for mat in &self.skin_matrices {
            let r0 = mat.row(0).to_array();
            let r1 = mat.row(1).to_array();
            let r2 = mat.row(2).to_array();
            out.push([r0, r1, r2]);
        }
    }

    #[must_use]
    pub fn pack_skin_matrices_mat3x4(&self) -> Vec<[[f32; 4]; 3]> {
        let mut out = Vec::with_capacity(self.skin_matrices.len());
        self.pack_skin_matrices_mat3x4_into(&mut out);
        out
    }

    #[must_use]
    pub fn joint_world_aabb(&self) -> Option<(Vec3, Vec3)> {
        let mut iter = self
            .world_matrices
            .iter()
            .map(|m| m.col(3).truncate())
            .filter(|pt| pt.is_finite());
        let first = iter.next()?;
        let mut min_pt = first;
        let mut max_pt = first;
        for pt in iter {
            min_pt = min_pt.min(pt);
            max_pt = max_pt.max(pt);
        }
        Some((min_pt, max_pt))
    }

    #[must_use]
    pub fn state_hash(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        hasher.write_u64(self.skin_matrices.len() as u64);
        for mat in &self.skin_matrices {
            for val in mat.to_cols_array() {
                hasher.write_f32(val);
            }
        }
        hasher.finish()
    }

    #[must_use]
    pub fn blake3_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        for slice in [&self.prev_local, &self.cur_local, &self.local] {
            hasher.write_u64(slice.len() as u64);
            for jt in slice {
                for v in jt.translation.to_array() {
                    hasher.write_f32(v);
                }
                for v in jt.rotation.to_array() {
                    hasher.write_f32(v);
                }
                for v in jt.scale.to_array() {
                    hasher.write_f32(v);
                }
            }
        }
        for slice in [
            &self.model_matrices,
            &self.world_matrices,
            &self.skin_matrices,
        ] {
            hasher.write_u64(slice.len() as u64);
            for mat in slice {
                for v in mat.to_cols_array() {
                    hasher.write_f32(v);
                }
            }
        }
        hasher.write_u64(self.normal_matrices.len() as u64);
        for mat in &self.normal_matrices {
            for v in mat.to_cols_array() {
                hasher.write_f32(v);
            }
        }
        hasher.finalize()
    }

    fn ensure_capacity(&mut self, count: usize) {
        if self.local.len() != count {
            self.local.resize(count, JointTransform::IDENTITY);
        }
        if self.prev_local.len() != count {
            self.prev_local.resize(count, JointTransform::IDENTITY);
        }
        if self.cur_local.len() != count {
            self.cur_local.resize(count, JointTransform::IDENTITY);
        }
        if self.model_matrices.len() != count {
            self.model_matrices.resize(count, Mat4::IDENTITY);
        }
        if self.world_matrices.len() != count {
            self.world_matrices.resize(count, Mat4::IDENTITY);
        }
        if self.skin_matrices.len() != count {
            self.skin_matrices.resize(count, Mat4::IDENTITY);
        }
        if self.normal_matrices.len() != count {
            self.normal_matrices.resize(count, Mat3::IDENTITY);
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct BoneSocket {
    pub name: String,
    pub bone_name: String,
    bone_index: Option<usize>,
    pub local_offset: JointTransform,
    world_matrix: Mat4,
}

impl BoneSocket {
    #[must_use]
    pub fn new(
        name: impl Into<String>,
        bone_name: impl Into<String>,
        local_offset: JointTransform,
    ) -> Self {
        Self {
            name: name.into(),
            bone_name: bone_name.into(),
            bone_index: None,
            local_offset,
            world_matrix: Mat4::IDENTITY,
        }
    }

    pub fn reset_runtime(&mut self) {
        self.bone_index = None;
        self.world_matrix = Mat4::IDENTITY;
    }

    pub(crate) fn restore_runtime_parts(&mut self, bone_index: Option<usize>, world_matrix: Mat4) {
        self.bone_index = bone_index;
        self.world_matrix = if world_matrix.is_finite() {
            world_matrix
        } else {
            Mat4::IDENTITY
        };
    }

    pub fn resolve(&mut self, skeleton: &Skeleton) -> Result<usize, AnimationError> {
        if let Some(idx) = self.bone_index
            && skeleton
                .joint(idx)
                .is_some_and(|j| j.name == self.bone_name)
        {
            return Ok(idx);
        }
        let idx = skeleton
            .joint_index(&self.bone_name)
            .ok_or_else(|| AnimationError::BoneNotFound(self.bone_name.clone()))?;
        self.bone_index = Some(idx);
        Ok(idx)
    }

    pub fn update(
        &mut self,
        skeleton: &Skeleton,
        pose: &SkeletonPose,
    ) -> Result<Mat4, AnimationError> {
        let idx = self.resolve(skeleton)?;
        let bone_world = pose
            .joint_world_matrix(idx)
            .ok_or(AnimationError::InvalidJointIndex {
                index: idx,
                joint_count: skeleton.joint_count(),
            })?;
        self.world_matrix = bone_world * self.local_offset.to_matrix();
        Ok(self.world_matrix)
    }

    #[must_use]
    pub const fn world_matrix(&self) -> Mat4 {
        self.world_matrix
    }

    #[must_use]
    pub fn world_position(&self) -> Vec3 {
        self.world_matrix.col(3).truncate()
    }

    #[must_use]
    pub const fn resolved_bone_index(&self) -> Option<usize> {
        self.bone_index
    }
}

#[derive(Debug, Default, Clone, PartialEq)]
pub struct BoneSocketSet {
    sockets: BTreeMap<String, BoneSocket>,
}

impl BoneSocketSet {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            sockets: BTreeMap::new(),
        }
    }

    pub fn attach(&mut self, socket: BoneSocket) {
        self.sockets.insert(socket.name.clone(), socket);
    }

    pub fn remove(&mut self, name: &str) -> Option<BoneSocket> {
        self.sockets.remove(name)
    }

    #[must_use]
    pub fn get(&self, name: &str) -> Option<&BoneSocket> {
        self.sockets.get(name)
    }

    #[must_use]
    pub fn sockets(&self) -> &BTreeMap<String, BoneSocket> {
        &self.sockets
    }

    pub(crate) fn sockets_mut(&mut self) -> &mut BTreeMap<String, BoneSocket> {
        &mut self.sockets
    }

    #[must_use]
    pub fn world_matrix(&self, name: &str) -> Option<Mat4> {
        self.sockets.get(name).map(BoneSocket::world_matrix)
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.sockets.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.sockets.is_empty()
    }

    pub fn reset_runtime(&mut self) {
        for socket in self.sockets.values_mut() {
            socket.reset_runtime();
        }
    }

    pub fn update_all(
        &mut self,
        skeleton: &Skeleton,
        pose: &SkeletonPose,
    ) -> Result<(), AnimationError> {
        for socket in self.sockets.values_mut() {
            socket.update(skeleton, pose)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use glam::{Mat4, Quat, Vec3};

    use crate::skeleton::{Joint, JointTransform, Skeleton};

    use super::{BoneSocket, BoneSocketSet, SkeletonPose, normal_matrix_from_mat4};

    #[test]
    fn pitfall_ibm_never_double_multiplies_bind_pose() {
        let root_local = JointTransform::from_trs(
            Vec3::new(1.0, 2.0, 3.0),
            Quat::from_rotation_y(0.785),
            Vec3::ONE,
        );
        let child_local = JointTransform::from_trs(
            Vec3::new(0.0, 2.0, 0.0),
            Quat::from_rotation_x(0.4),
            Vec3::ONE,
        );

        let root_bind = root_local.to_matrix();
        let child_bind = root_bind * child_local.to_matrix();

        let skeleton = match Skeleton::new(vec![
            Joint::new("root", None, root_local, root_bind.inverse()),
            Joint::new("child", Some(0), child_local, child_bind.inverse()),
        ]) {
            Ok(s) => s,
            Err(err) => panic!("expected valid skeleton: {err}"),
        };

        let pose = SkeletonPose::from_skeleton(&skeleton);
        for (idx, skin_mat) in pose.skin_matrices().iter().enumerate() {
            let diff = (*skin_mat - Mat4::IDENTITY)
                .to_cols_array()
                .into_iter()
                .map(f32::abs)
                .fold(0.0_f32, f32::max);
            assert!(
                diff <= 1e-5,
                "joint {idx} bind pose skin matrix deviated from identity by {diff}"
            );
        }
    }

    #[test]
    fn pitfall_non_uniform_scale_normal_uses_inverse_transpose() {
        let non_uniform = JointTransform::from_trs(
            Vec3::new(1.0, 0.0, 0.0),
            Quat::IDENTITY,
            Vec3::new(2.0, 0.5, 1.0),
        );
        let skeleton = match Skeleton::new(vec![Joint::new(
            "scaled",
            None,
            non_uniform,
            Mat4::IDENTITY,
        )]) {
            Ok(s) => s,
            Err(err) => panic!("expected valid skeleton: {err}"),
        };

        let pose = SkeletonPose::from_skeleton(&skeleton);
        let tangent = Vec3::new(1.0, 1.0, 0.0).normalize();
        let normal = Vec3::new(-1.0, 1.0, 0.0).normalize();
        assert!(tangent.dot(normal).abs() < 1e-6);

        let skin_mat = pose.skin_matrices()[0];
        let transformed_tangent = skin_mat.transform_vector3(tangent).normalize();
        let (_, skinned_normal) = pose.skin_vertex(
            Vec3::new(1.0, 1.0, 0.0),
            normal,
            [0, 0, 0, 0],
            [1.0, 0.0, 0.0, 0.0],
        );

        assert!(
            transformed_tangent.dot(skinned_normal).abs() < 1e-5,
            "transformed normal is not orthogonal to tangent"
        );
        let nmat = normal_matrix_from_mat4(skin_mat);
        let direct_normal = (nmat * normal).normalize();
        assert!((direct_normal - skinned_normal).length() < 1e-5);
    }

    #[test]
    fn bone_socket_world_matrix_matches_interpolated_pose_without_lag() {
        let root_default =
            JointTransform::from_trs(Vec3::new(0.0, 1.0, 0.0), Quat::IDENTITY, Vec3::ONE);
        let hand_default =
            JointTransform::from_trs(Vec3::new(1.0, 0.0, 0.0), Quat::IDENTITY, Vec3::ONE);
        let skeleton = match Skeleton::new(vec![
            Joint::new("root", None, root_default, Mat4::IDENTITY),
            Joint::new("right_hand", Some(0), hand_default, Mat4::IDENTITY),
        ]) {
            Ok(s) => s,
            Err(err) => panic!("expected valid skeleton: {err}"),
        };

        let mut pose = SkeletonPose::from_skeleton(&skeleton);
        let next_poses = vec![
            root_default,
            JointTransform::from_trs(Vec3::new(3.0, 0.0, 0.0), Quat::IDENTITY, Vec3::ONE),
        ];
        assert!(
            pose.commit_fixed_local_poses(&skeleton, &next_poses)
                .is_ok()
        );

        let entity_world = Mat4::from_translation(Vec3::new(10.0, 0.0, 0.0));
        pose.evaluate_interpolated(&skeleton, 0.5, entity_world);

        let mut sockets = BoneSocketSet::new();
        sockets.attach(BoneSocket::new(
            "right_hand_weapon",
            "right_hand",
            JointTransform::from_trs(Vec3::new(0.0, 0.5, 0.0), Quat::IDENTITY, Vec3::ONE),
        ));
        assert!(sockets.update_all(&skeleton, &pose).is_ok());

        let weapon_mat = sockets.world_matrix("right_hand_weapon");
        assert!(weapon_mat.is_some());
        if let Some(mat) = weapon_mat {
            let pos = mat.col(3).truncate();
            assert!((pos - Vec3::new(12.0, 1.5, 0.0)).length() < 1e-5);
        }
    }
}
