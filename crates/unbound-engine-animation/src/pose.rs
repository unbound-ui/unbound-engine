//! 紧凑骨骼姿态缓冲 `SkeletonPose`、非均匀缩放法线矩阵与命名 `BoneSocket` 挂点。

use std::collections::BTreeMap;

use glam::{Mat3, Mat4, Vec3};
use unbound_engine_core::DeterministicHasher;

use crate::error::AnimationError;
use crate::skeleton::{JointTransform, Skeleton};

/// 由 4x4 变换矩阵安全计算法线矩阵（左上 3x3 的逆转置矩阵，封死非均匀缩放法线坑五）。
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

/// 紧凑骨骼姿态组件，收口整棵骨骼树的局部 TRS、模型/世界矩阵、蒙皮矩阵与法线矩阵。
///
/// 维护 `prev_local` 与 `cur_local` 两份局部姿态，使 `Update` / `RenderExtract` 阶段
/// 能用同一组按 `alpha` 插值的关节世界矩阵同时产出 GPU 蒙皮矩阵与 `BoneSocket` 世界矩阵，
/// 彻底消除 1-frame lag。
#[derive(Debug, Clone, PartialEq)]
pub struct SkeletonPose {
    /// 上一固定步长的局部 TRS（用于高刷插值）。
    prev_local: Vec<JointTransform>,
    /// 当前固定步长的局部 TRS。
    cur_local: Vec<JointTransform>,
    /// 最近一次求值使用的局部 TRS（可能是插值结果）。
    local: Vec<JointTransform>,
    /// 模型空间关节矩阵（`parent_model * local`）。
    model_matrices: Vec<Mat4>,
    /// 世界空间关节矩阵（`root_world * model_matrices[i]`）。
    world_matrices: Vec<Mat4>,
    /// 最终蒙皮矩阵（`model_matrices[i] * inverse_bind_matrix[i]`，绝不重复乘 bind pose）。
    skin_matrices: Vec<Mat4>,
    /// 对应每个关节蒙皮矩阵的逆转置法线矩阵（处理非均匀缩放）。
    normal_matrices: Vec<Mat3>,
}

impl SkeletonPose {
    /// 基于骨骼默认 bind pose 初始化紧凑姿态缓冲。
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

    /// 写入新的固定步长局部姿态（滚动 `cur_local -> prev_local`），不立即触发矩阵求值。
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

    /// 直接覆写当前与上一帧局部姿态（常用于重置或初始态设定）。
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

    /// 将前后两帧局部姿态与全部派生矩阵重置为骨骼默认 bind pose（供 PIE 退出复位使用）。
    pub fn reset_to_bind_pose(&mut self, skeleton: &Skeleton, root_world: Mat4) {
        let default_poses = skeleton.default_local_poses();
        self.prev_local.clone_from(&default_poses);
        self.cur_local.clone_from(&default_poses);
        self.local = default_poses;
        self.evaluate(skeleton, root_world);
    }

    /// 使用当前 `local` 姿态执行一次确定性正向运动学（FK），更新模型/世界/蒙皮/法线矩阵。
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
            // 封死经典坑一：蒙皮矩阵严格为 joint_model_matrix * inverse_bind_matrix，绝不重乘 bind pose。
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
            // 封死经典坑五：法线矩阵取蒙皮矩阵左上 3x3 的逆转置。
            let normal_mat = normal_matrix_from_mat4(skin_mat);

            self.model_matrices[idx] = model_mat;
            self.world_matrices[idx] = world_mat;
            self.skin_matrices[idx] = skin_mat;
            self.normal_matrices[idx] = normal_mat;
        }
    }

    /// 在 `Update` / `RenderExtract` 阶段按 `alpha ∈ [0, 1]` 插值 `prev_local` 与 `cur_local`，
    /// 并同源求值模型/世界/蒙皮/法线矩阵，确保 GPU 蒙皮与 `BoneSocket` 零 1-frame lag。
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

    /// 返回当前求值使用的局部 TRS 切片。
    #[must_use]
    pub fn local_poses(&self) -> &[JointTransform] {
        &self.local
    }

    /// 返回上一固定步长局部 TRS 切片。
    #[must_use]
    pub fn prev_local_poses(&self) -> &[JointTransform] {
        &self.prev_local
    }

    /// 返回当前固定步长局部 TRS 切片。
    #[must_use]
    pub fn cur_local_poses(&self) -> &[JointTransform] {
        &self.cur_local
    }

    /// 返回所有关节的模型空间矩阵切片。
    #[must_use]
    pub fn model_matrices(&self) -> &[Mat4] {
        &self.model_matrices
    }

    /// 返回所有关节的世界空间矩阵切片。
    #[must_use]
    pub fn world_matrices(&self) -> &[Mat4] {
        &self.world_matrices
    }

    /// 返回所有关节的最终蒙皮矩阵切片（供 CPU 蒙皮或下游 #65 GPU SSBO 打包）。
    #[must_use]
    pub fn skin_matrices(&self) -> &[Mat4] {
        &self.skin_matrices
    }

    /// 返回所有关节的逆转置法线矩阵切片。
    #[must_use]
    pub fn normal_matrices(&self) -> &[Mat3] {
        &self.normal_matrices
    }

    /// 查询指定关节的模型空间矩阵。
    #[must_use]
    pub fn joint_model_matrix(&self, joint_index: usize) -> Option<Mat4> {
        self.model_matrices.get(joint_index).copied()
    }

    /// 查询指定关节的世界空间矩阵。
    #[must_use]
    pub fn joint_world_matrix(&self, joint_index: usize) -> Option<Mat4> {
        self.world_matrices.get(joint_index).copied()
    }

    /// 查询指定关节的蒙皮矩阵。
    #[must_use]
    pub fn joint_skin_matrix(&self, joint_index: usize) -> Option<Mat4> {
        self.skin_matrices.get(joint_index).copied()
    }

    /// 查询指定关节的逆转置法线矩阵。
    #[must_use]
    pub fn joint_normal_matrix(&self, joint_index: usize) -> Option<Mat3> {
        self.normal_matrices.get(joint_index).copied()
    }

    /// 纯 CPU 线性混合蒙皮（LBS）：同时返回蒙皮后的顶点位置与逆转置变换后的单位法线。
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

    /// 将蒙皮矩阵打包为 48 字节行主序 `Mat3x4` 数组（供 Wave-1d #65 GPU SSBO 零重乘上传）。
    #[must_use]
    pub fn pack_skin_matrices_mat3x4(&self) -> Vec<[[f32; 4]; 3]> {
        self.skin_matrices
            .iter()
            .map(|mat| {
                let r0 = mat.row(0).to_array();
                let r1 = mat.row(1).to_array();
                let r2 = mat.row(2).to_array();
                [r0, r1, r2]
            })
            .collect()
    }

    /// 计算当前所有关节世界位置的紧致轴对齐包围盒 `(min, max)`（供 `BoundsMode::PerJointUnion`）。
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

    /// 计算当前姿态的确定性状态哈希（可用于无头回放校验）。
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

    /// 确保内部紧凑数组与骨骼关节数量一致。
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

/// 命名骨骼挂点（如右手武器挂点、头顶特效挂点），缓存最新世界空间变换。
#[derive(Debug, Clone, PartialEq)]
pub struct BoneSocket {
    /// 挂点逻辑名（英文标识，如 `"right_hand_weapon"`）。
    pub name: String,
    /// 绑定的骨骼名称。
    pub bone_name: String,
    /// 已解析的骨骼索引缓存。
    bone_index: Option<usize>,
    /// 相对骨骼局部空间的附加偏移。
    pub local_offset: JointTransform,
    /// 最近一次更新的世界空间变换矩阵。
    world_matrix: Mat4,
}

impl BoneSocket {
    /// 创建命名骨骼挂点。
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

    /// 清空挂点运行态缓存矩阵与索引（保留名称、绑定骨骼名与局部偏移，供 PIE 退出复位使用）。
    pub fn reset_runtime(&mut self) {
        self.bone_index = None;
        self.world_matrix = Mat4::IDENTITY;
    }

    /// 解析并缓存挂点对应的骨骼索引。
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

    /// 基于当前 `SkeletonPose` 确定性更新挂点世界矩阵并返回。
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

    /// 返回最近一次更新的世界矩阵。
    #[must_use]
    pub const fn world_matrix(&self) -> Mat4 {
        self.world_matrix
    }

    /// 返回挂点当前世界空间位置。
    #[must_use]
    pub fn world_position(&self) -> Vec3 {
        self.world_matrix.col(3).truncate()
    }

    /// 返回已解析的骨骼索引（若尚未解析则为 `None`）。
    #[must_use]
    pub const fn resolved_bone_index(&self) -> Option<usize> {
        self.bone_index
    }
}

/// 挂点集合组件，基于 `BTreeMap` 按挂点名确定性管理多个 `BoneSocket`。
#[derive(Debug, Default, Clone, PartialEq)]
pub struct BoneSocketSet {
    /// 挂点名称到挂点实例的确定性映射。
    sockets: BTreeMap<String, BoneSocket>,
}

impl BoneSocketSet {
    /// 创建空挂点集合。
    #[must_use]
    pub const fn new() -> Self {
        Self {
            sockets: BTreeMap::new(),
        }
    }

    /// 注册或覆盖一个命名挂点。
    pub fn attach(&mut self, socket: BoneSocket) {
        self.sockets.insert(socket.name.clone(), socket);
    }

    /// 移除指定名称的挂点。
    pub fn remove(&mut self, name: &str) -> Option<BoneSocket> {
        self.sockets.remove(name)
    }

    /// 查询指定名称的挂点。
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&BoneSocket> {
        self.sockets.get(name)
    }

    /// 查询全部挂点的确定性有序映射。
    #[must_use]
    pub fn sockets(&self) -> &BTreeMap<String, BoneSocket> {
        &self.sockets
    }

    /// 查询指定挂点的最新世界矩阵。
    #[must_use]
    pub fn world_matrix(&self, name: &str) -> Option<Mat4> {
        self.sockets.get(name).map(BoneSocket::world_matrix)
    }

    /// 返回挂点总数。
    #[must_use]
    pub fn len(&self) -> usize {
        self.sockets.len()
    }

    /// 返回集合是否为空。
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.sockets.is_empty()
    }

    /// 重置集合内全部挂点的运行态缓存（保留挂点配置，供 PIE 退出复位使用）。
    pub fn reset_runtime(&mut self) {
        for socket in self.sockets.values_mut() {
            socket.reset_runtime();
        }
    }

    /// 按确定性顺序更新集合内全部挂点的世界矩阵。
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
        // 构造两级骨骼：root 在 (1, 2, 3) 旋转 45°，child 相对偏移 (0, 2, 0)。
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
        // 静止 bind pose 下，skin_matrix = bind_model * IBM 必须严格为单位矩阵（误差 <= 1e-5）。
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
        // 非均匀缩放 (2.0, 0.5, 1.0) 下，若直接用原 3x3 乘以法线将破坏切线与法线的正交性。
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

        // 逆转置法线矩阵必须保持变换后的法线与切线严格正交。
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

        // root=(10,1,0), hand 局部插值 x=(1+3)/2=2 -> hand world=(12,1,0), weapon offset=(0,0.5,0) -> (12,1.5,0)。
        let weapon_mat = sockets.world_matrix("right_hand_weapon");
        assert!(weapon_mat.is_some());
        if let Some(mat) = weapon_mat {
            let pos = mat.col(3).truncate();
            assert!((pos - Vec3::new(12.0, 1.5, 0.0)).length() < 1e-5);
        }
    }
}
