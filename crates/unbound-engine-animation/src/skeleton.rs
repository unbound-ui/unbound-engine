//! 骨骼层级、默认节点 TRS、Inverse Bind Matrices 与剔除包围盒模式定义。

use std::collections::{BTreeMap, BTreeSet};

use glam::{Mat4, Quat, Vec3};
use unbound_engine_core::Transform;

use crate::error::AnimationError;

/// 蒙皮网格视锥剔除包围盒模式（供下游 GPU 蒙皮桥接与剔除契约使用）。
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BoundsMode {
    /// 保守静态包围盒加外扩余量（适合大群共享矩阵池）。
    #[default]
    ConservativeStatic,
    /// 按当前姿态所有关节世界位置动态并集计算紧致包围盒（适合主角与挂点）。
    PerJointUnion,
    /// 禁用视锥剔除。
    Disabled,
}

/// 单个关节的局部 TRS 变换。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct JointTransform {
    /// 局部平移。
    pub translation: Vec3,
    /// 局部旋转（单位四元数）。
    pub rotation: Quat,
    /// 局部缩放。
    pub scale: Vec3,
}

impl JointTransform {
    /// 单位局部变换。
    pub const IDENTITY: Self = Self {
        translation: Vec3::ZERO,
        rotation: Quat::IDENTITY,
        scale: Vec3::ONE,
    };

    /// 由平移、旋转与缩放构造局部变换，并自动归一化旋转四元数。
    #[must_use]
    pub fn from_trs(translation: Vec3, rotation: Quat, scale: Vec3) -> Self {
        Self {
            translation: sanitize_vec3(translation, Vec3::ZERO),
            rotation: normalize_quat_safe(rotation),
            scale: sanitize_vec3(scale, Vec3::ONE),
        }
    }

    /// 判断当前局部变换的平移、旋转与缩放分量是否全部有限。
    #[must_use]
    pub fn is_finite(&self) -> bool {
        self.translation.is_finite() && self.rotation.is_finite() && self.scale.is_finite()
    }

    /// 返回清洗后的局部变换（非有限平移回退零向量、非有限缩放回退单位缩放、旋转强制单位化）。
    #[must_use]
    pub fn sanitized(self) -> Self {
        Self::from_trs(self.translation, self.rotation, self.scale)
    }

    /// 转换为 4x4 局部矩阵（`T * R * S`），自动清洗非有限分量防止 `NaN`/`Inf` 传播。
    #[must_use]
    pub fn to_matrix(self) -> Mat4 {
        let clean = self.sanitized();
        let mat =
            Mat4::from_scale_rotation_translation(clean.scale, clean.rotation, clean.translation);
        if mat.is_finite() { mat } else { Mat4::IDENTITY }
    }

    /// 从核心引擎的 `Transform` 转换。
    #[must_use]
    pub fn from_core_transform(transform: Transform) -> Self {
        Self::from_trs(transform.translation, transform.rotation, transform.scale)
    }

    /// 转换为核心引擎的 `Transform`。
    #[must_use]
    pub fn to_core_transform(self) -> Transform {
        let clean = self.sanitized();
        Transform {
            translation: clean.translation,
            rotation: clean.rotation,
            scale: clean.scale,
        }
    }

    /// 确定性混合两个局部 TRS（旋转强制最短弧四元数并归一化，防坑二）。
    #[must_use]
    pub fn blend(self, other: Self, weight: f32) -> Self {
        let t = sanitize_unit_factor(weight);
        let a = self.sanitized();
        let b = other.sanitized();
        Self {
            translation: sanitize_vec3(a.translation.lerp(b.translation, t), a.translation),
            rotation: slerp_shortest_arc(a.rotation, b.rotation, t),
            scale: sanitize_vec3(a.scale.lerp(b.scale, t), a.scale),
        }
    }
}

impl Default for JointTransform {
    fn default() -> Self {
        Self::IDENTITY
    }
}

/// 将 `Vec3` 中的非有限分量替换为回退值。
#[inline]
fn sanitize_vec3(v: Vec3, fallback: Vec3) -> Vec3 {
    Vec3::new(
        if v.x.is_finite() { v.x } else { fallback.x },
        if v.y.is_finite() { v.y } else { fallback.y },
        if v.z.is_finite() { v.z } else { fallback.z },
    )
}

/// 安全归一化四元数，零长度或非有限值时回退单位四元数。
#[must_use]
pub fn normalize_quat_safe(q: Quat) -> Quat {
    if !q.is_finite() {
        return Quat::IDENTITY;
    }
    let len_sq = q.length_squared();
    if len_sq.is_finite() && len_sq > 1e-12 {
        let inv = 1.0 / len_sq.sqrt();
        let out = q * inv;
        if out.is_finite() {
            out
        } else {
            Quat::IDENTITY
        }
    } else {
        Quat::IDENTITY
    }
}

/// Sanitizes an interpolation factor into `[0.0, 1.0]`, mapping `NaN` to `0.0`.
#[inline]
fn sanitize_unit_factor(value: f32) -> f32 {
    if value.is_nan() {
        0.0
    } else {
        value.clamp(0.0, 1.0)
    }
}

/// 最短弧四元数球面线性插值（`dot < 0` 时取反并归一化，封死经典四元数翻滚坑）。
#[must_use]
pub fn slerp_shortest_arc(a: Quat, b: Quat, t: f32) -> Quat {
    let qa = normalize_quat_safe(a);
    let mut qb = normalize_quat_safe(b);
    if qa.dot(qb) < 0.0 {
        qb = -qb;
    }
    normalize_quat_safe(qa.slerp(qb, sanitize_unit_factor(t)))
}

/// 单个骨骼关节定义。
#[derive(Debug, Clone, PartialEq)]
pub struct Joint {
    /// 关节名称（glTF 节点名或回退名 `joint_{index}`）。
    pub name: String,
    /// 父关节在 `Skeleton::joints` 中的索引；根关节为 `None`。
    pub parent: Option<usize>,
    /// 节点默认局部 TRS（动画通道缺失时必须回退至此值，而非单位矩阵）。
    pub default_local: JointTransform,
    /// Inverse Bind Matrix（将顶点从网格空间变换至关节局部空间）。
    pub inverse_bind_matrix: Mat4,
}

impl Joint {
    /// 创建关节定义。
    #[must_use]
    pub fn new(
        name: impl Into<String>,
        parent: Option<usize>,
        default_local: JointTransform,
        inverse_bind_matrix: Mat4,
    ) -> Self {
        Self {
            name: name.into(),
            parent,
            default_local: default_local.sanitized(),
            inverse_bind_matrix: if inverse_bind_matrix.is_finite() {
                inverse_bind_matrix
            } else {
                Mat4::IDENTITY
            },
        }
    }
}

/// 静态骨骼资产定义，保持与 glTF `skin.joints` 一致的关节索引顺序并缓存确定性拓扑求值序。
#[derive(Debug, Clone, PartialEq)]
pub struct Skeleton {
    /// 按蒙皮关节索引排列的关节数组。
    joints: Vec<Joint>,
    /// 保证父关节先于子关节的确定性拓扑求值顺序。
    eval_order: Vec<usize>,
    /// 关节名称到索引的确定性映射（严禁使用 `HashMap`）。
    name_to_index: BTreeMap<String, usize>,
}

impl Skeleton {
    /// 校验关节父子关系无环并构造骨骼定义。
    pub fn new(joints: Vec<Joint>) -> Result<Self, AnimationError> {
        if joints.is_empty() {
            return Err(AnimationError::EmptySkeleton);
        }

        let count = joints.len();
        let mut children: Vec<Vec<usize>> = vec![Vec::new(); count];
        let mut in_degree: Vec<usize> = vec![0; count];

        for (idx, joint) in joints.iter().enumerate() {
            if let Some(parent) = joint.parent {
                if parent >= count || parent == idx {
                    return Err(AnimationError::InvalidParentIndex { joint: idx, parent });
                }
                children[parent].push(idx);
                in_degree[idx] = 1;
            }
        }

        // 使用 BTreeSet 执行确定性 Kahn 拓扑排序，确保父关节总在子关节之前求值。
        let mut ready: BTreeSet<usize> = BTreeSet::new();
        for (idx, &deg) in in_degree.iter().enumerate() {
            if deg == 0 {
                ready.insert(idx);
            }
        }

        let mut eval_order = Vec::with_capacity(count);
        while let Some(curr) = ready.pop_first() {
            eval_order.push(curr);
            for &child in &children[curr] {
                in_degree[child] = in_degree[child].saturating_sub(1);
                if in_degree[child] == 0 {
                    ready.insert(child);
                }
            }
        }

        if eval_order.len() != count {
            let cycle_joint = in_degree.iter().position(|&deg| deg > 0).unwrap_or(0);
            return Err(AnimationError::CycleInSkeleton { joint: cycle_joint });
        }

        let mut name_to_index = BTreeMap::new();
        for (idx, joint) in joints.iter().enumerate() {
            name_to_index.entry(joint.name.clone()).or_insert(idx);
        }

        Ok(Self {
            joints,
            eval_order,
            name_to_index,
        })
    }

    /// 返回关节总数。
    #[must_use]
    pub fn joint_count(&self) -> usize {
        self.joints.len()
    }

    /// 返回全部关节切片。
    #[must_use]
    pub fn joints(&self) -> &[Joint] {
        &self.joints
    }

    /// 按索引查询关节。
    #[must_use]
    pub fn joint(&self, index: usize) -> Option<&Joint> {
        self.joints.get(index)
    }

    /// 按关节名称确定性查询关节索引。
    #[must_use]
    pub fn joint_index(&self, name: &str) -> Option<usize> {
        self.name_to_index.get(name).copied()
    }

    /// 返回父先于子的确定性求值顺序切片。
    #[must_use]
    pub fn eval_order(&self) -> &[usize] {
        &self.eval_order
    }

    /// 提取所有关节的默认局部 TRS 列表（用于缺失通道回退）。
    #[must_use]
    pub fn default_local_poses(&self) -> Vec<JointTransform> {
        self.joints.iter().map(|j| j.default_local).collect()
    }

    /// 判断 `joint_index` 是否属于以 `ancestor_index` 为根的子树（包含自身）。
    #[must_use]
    pub fn is_descendant_of(&self, joint_index: usize, ancestor_index: usize) -> bool {
        if joint_index >= self.joints.len() || ancestor_index >= self.joints.len() {
            return false;
        }
        let mut cursor = Some(joint_index);
        while let Some(idx) = cursor {
            if idx == ancestor_index {
                return true;
            }
            cursor = self.joints[idx].parent;
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use glam::{Mat4, Quat, Vec3};

    use crate::error::AnimationError;

    use super::{Joint, JointTransform, Skeleton, slerp_shortest_arc};

    #[test]
    fn skeleton_accepts_child_before_parent_and_sorts_eval_order() {
        let joints = vec![
            Joint::new("child", Some(1), JointTransform::IDENTITY, Mat4::IDENTITY),
            Joint::new("root", None, JointTransform::IDENTITY, Mat4::IDENTITY),
        ];
        let skeleton = match Skeleton::new(joints) {
            Ok(s) => s,
            Err(err) => panic!("expected valid skeleton: {err}"),
        };
        assert_eq!(skeleton.eval_order(), &[1, 0]);
        assert_eq!(skeleton.joint_index("root"), Some(1));
        assert_eq!(skeleton.joint_index("child"), Some(0));
        assert!(skeleton.is_descendant_of(0, 1));
        assert!(!skeleton.is_descendant_of(1, 0));
    }

    #[test]
    fn skeleton_rejects_cycles_and_empty() {
        assert_eq!(
            Skeleton::new(Vec::new()),
            Err(AnimationError::EmptySkeleton)
        );
        let cyclic = vec![
            Joint::new("a", Some(1), JointTransform::IDENTITY, Mat4::IDENTITY),
            Joint::new("b", Some(0), JointTransform::IDENTITY, Mat4::IDENTITY),
        ];
        assert!(matches!(
            Skeleton::new(cyclic),
            Err(AnimationError::CycleInSkeleton { .. })
        ));
    }

    #[test]
    fn shortest_arc_slerp_negates_opposite_hemisphere_quaternion() {
        let a = Quat::from_rotation_y(0.1);
        // 取反后代表同一旋转的另一半球四元数，点积为负。
        let b_negated = -Quat::from_rotation_y(0.3);
        assert!(a.dot(b_negated) < 0.0);

        let mid = slerp_shortest_arc(a, b_negated, 0.5);
        let expected = Quat::from_rotation_y(0.2);
        assert!((mid.dot(expected).abs() - 1.0).abs() < 1e-5);
        assert!((mid.length() - 1.0).abs() < 1e-5);

        let blended = JointTransform::from_trs(Vec3::ZERO, a, Vec3::ONE).blend(
            JointTransform::from_trs(Vec3::new(2.0, 0.0, 0.0), b_negated, Vec3::ONE),
            0.5,
        );
        assert!((blended.translation - Vec3::new(1.0, 0.0, 0.0)).length() < 1e-5);
        assert!((blended.rotation.dot(expected).abs() - 1.0).abs() < 1e-5);
    }
}
