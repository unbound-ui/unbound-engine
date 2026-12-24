//! `unbound-3d` GPU 蒙皮 SSBO 48B [`Mat3x4`] 骨骼矩阵池与 [`Unbound3dBoundsMode`] 三态桥接模块。
//!
//! 仅依赖纯 CPU 的 `unbound-3d-core` 数据契约与 `bytemuck`，保持零 Vulkan / 窗口 / GPU 强依赖，
//! 100% 支持无头确定性打包与数值回归校验。

use std::collections::BTreeMap;
use std::ops::Range;

use glam::{Mat4, Vec3};
use unbound_3d_core::{compute_per_joint_union_aabb, expand_aabb, resolve_instance_world_bounds};
use unbound_engine_core::{Entity, GlobalTransform, Transform, World};

use crate::error::AnimationError;
use crate::plugin::AnimatedSkeleton;
use crate::pose::SkeletonPose;
use crate::skeleton::BoundsMode;

pub use unbound_3d_core::{
    Aabb as SkinAabb, BoundsMode as Unbound3dBoundsMode, Mat3x4, SkinVertex,
};

/// 单个 `std430` 仿射骨骼矩阵的字节大小（严格 48 字节）。
pub const MAT3X4_BYTE_SIZE: usize = core::mem::size_of::<Mat3x4>();

const _: () = assert!(MAT3X4_BYTE_SIZE == 48);
const _: () = assert!(core::mem::align_of::<Mat3x4>() == 16);

/// 全局 SSBO 骨骼矩阵池中的连续分段句柄（可供单实体独享或大群多实例共享）。
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SkinPaletteAllocation {
    /// 该骨骼姿态在全局 SSBO [`Mat3x4`] 池中的起始矩阵索引（对应 `SceneInstance::skin_palette_offset`）。
    pub offset: u32,
    /// 该骨骼姿态占用的连续 [`Mat3x4`] 矩阵数量。
    pub joint_count: u32,
}

impl SkinPaletteAllocation {
    /// 返回该分段在 SSBO 字节流中的起始字节偏移（`offset * 48`）。
    #[inline]
    #[must_use]
    pub const fn byte_offset(self) -> usize {
        (self.offset as usize).saturating_mul(MAT3X4_BYTE_SIZE)
    }

    /// 返回该分段在 SSBO 字节流中的总字节长度（`joint_count * 48`）。
    #[inline]
    #[must_use]
    pub const fn byte_len(self) -> usize {
        (self.joint_count as usize).saturating_mul(MAT3X4_BYTE_SIZE)
    }

    /// 返回分段是否为空。
    #[inline]
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.joint_count == 0
    }

    /// 返回分段在矩阵切片中的索引范围。
    #[inline]
    #[must_use]
    pub const fn range(self) -> Range<usize> {
        let start = self.offset as usize;
        start..start.saturating_add(self.joint_count as usize)
    }
}

/// 蒙皮实体剔除包围盒附加配置（可选作为 ECS 组件挂在实体上覆写默认策略）。
#[derive(Debug, Default, Clone, PartialEq)]
pub struct SkinBoundsConfig {
    /// `BoundsMode::ConservativeStatic` 模式下的三轴对称外扩边距（米）。
    pub conservative_padding: f32,
    /// `BoundsMode::PerJointUnion` 按关节世界位置求包围盒时的外扩边距（米，用于覆盖骨骼蒙皮厚度）。
    pub joint_padding: f32,
    /// 可选的每骨骼局部静态 AABB（若提供，则 `PerJointUnion` 直接委托 `unbound_3d_core::compute_per_joint_union_aabb`）。
    pub joint_local_bounds: Option<Vec<SkinAabb>>,
}

impl SkinBoundsConfig {
    /// 构造默认配置（边距均为 `0.0`，按关节世界位置求并集）。
    #[must_use]
    pub const fn new() -> Self {
        Self {
            conservative_padding: 0.0,
            joint_padding: 0.0,
            joint_local_bounds: None,
        }
    }

    /// 设置 `ConservativeStatic` 模式的局部空间对称外扩边距（米）。
    #[must_use]
    pub const fn with_conservative_padding(mut self, padding: f32) -> Self {
        self.conservative_padding = padding;
        self
    }

    /// 设置 `PerJointUnion` 按关节世界位置求包围盒时的外扩边距（米）。
    #[must_use]
    pub const fn with_joint_padding(mut self, padding: f32) -> Self {
        self.joint_padding = padding;
        self
    }

    /// 设置每骨骼局部静态 AABB 列表，用于精确骨骼局部盒世界并集计算。
    #[must_use]
    pub fn with_joint_local_bounds(mut self, bounds: Vec<SkinAabb>) -> Self {
        self.joint_local_bounds = Some(bounds);
        self
    }
}

/// 单个蒙皮实体本帧同步至 `unbound-3d` 渲染实例的提交描述。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SkinnedEntitySubmission {
    /// 对应 ECS 实体。
    pub entity: Entity,
    /// 实体在全局 SSBO 骨骼矩阵池中的偏移与长度。
    pub palette: SkinPaletteAllocation,
    /// 已解析完成的 `unbound-3d` 三态剔除包围盒模式（可直接传入 `SceneInstance::with_bounds_mode`）。
    pub bounds_mode: Unbound3dBoundsMode,
}

/// 全局 SSBO 48B [`Mat3x4`] 骨骼矩阵池接收端抽象，用于解耦渲染后端与纯 CPU 无头测试。
pub trait SkinningPaletteSink {
    /// 提交本帧全局连续 48B [`Mat3x4`] 骨骼矩阵切片。
    fn submit_skin_matrices(&mut self, matrices: &[Mat3x4]);
}

/// 轻量纯 CPU 记录型接收端，用于在无头测试或离屏管线中捕获本帧提交的 SSBO 矩阵切片。
#[derive(Debug, Default, Clone, PartialEq)]
pub struct RecordingSkinningSink {
    /// 最近一次提交的完整 48B [`Mat3x4`] 矩阵池副本。
    last_matrices: Vec<Mat3x4>,
    /// 累计提交次数。
    submit_count: u64,
}

impl RecordingSkinningSink {
    /// 创建空的无头接收端。
    #[must_use]
    pub const fn new() -> Self {
        Self {
            last_matrices: Vec::new(),
            submit_count: 0,
        }
    }

    /// 返回最近一次提交的 [`Mat3x4`] 切片。
    #[must_use]
    pub fn last_matrices(&self) -> &[Mat3x4] {
        &self.last_matrices
    }

    /// 返回最近一次提交的零拷贝 SSBO 原始字节切片。
    #[must_use]
    pub fn last_bytes(&self) -> &[u8] {
        matrices_as_ssbo_bytes(&self.last_matrices)
    }

    /// 返回累计提交次数。
    #[must_use]
    pub const fn submit_count(&self) -> u64 {
        self.submit_count
    }
}

impl SkinningPaletteSink for RecordingSkinningSink {
    fn submit_skin_matrices(&mut self, matrices: &[Mat3x4]) {
        self.last_matrices.clear();
        self.last_matrices.extend_from_slice(matrices);
        self.submit_count = self.submit_count.saturating_add(1);
    }
}

/// 将非负有限外扩边距消毒为安全值（负数或 `NaN`/`Inf` 归零）。
#[inline]
fn sanitize_padding(padding: f32) -> f32 {
    if padding.is_finite() && padding > 0.0 {
        padding
    } else {
        0.0
    }
}

/// 将 [`SkeletonPose`] 产出的最终蒙皮矩阵（已乘 IBM 且不重复乘 bind pose）直接打包为 48B [`Mat3x4`] 列表。
#[must_use]
pub fn pack_pose_mat3x4(pose: &SkeletonPose) -> Vec<Mat3x4> {
    let mut out = Vec::with_capacity(pose.skin_matrices().len());
    for &mat in pose.skin_matrices() {
        out.push(Mat3x4::from_mat4(mat).sanitized());
    }
    out
}

/// 将 [`SkeletonPose`] 零额外分配地追加打包至全局 [`Mat3x4`] 池末尾，返回分段句柄。
pub fn pack_pose_mat3x4_into(
    pose: &SkeletonPose,
    out: &mut Vec<Mat3x4>,
) -> Result<SkinPaletteAllocation, AnimationError> {
    let offset_usize = out.len();
    let count_usize = pose.skin_matrices().len();
    let Some(end_usize) = offset_usize.checked_add(count_usize) else {
        return Err(AnimationError::PaletteOverflow {
            offset: offset_usize,
            count: count_usize,
        });
    };
    let Ok(offset) = u32::try_from(offset_usize) else {
        return Err(AnimationError::PaletteOverflow {
            offset: offset_usize,
            count: count_usize,
        });
    };
    let Ok(joint_count) = u32::try_from(count_usize) else {
        return Err(AnimationError::PaletteOverflow {
            offset: offset_usize,
            count: count_usize,
        });
    };
    if u32::try_from(end_usize).is_err() {
        return Err(AnimationError::PaletteOverflow {
            offset: offset_usize,
            count: count_usize,
        });
    }

    out.reserve(count_usize);
    for &mat in pose.skin_matrices() {
        out.push(Mat3x4::from_mat4(mat).sanitized());
    }

    Ok(SkinPaletteAllocation {
        offset,
        joint_count,
    })
}

/// 将 48B [`Mat3x4`] 切片零拷贝转换为 `std430` 兼容的原始 SSBO 字节切片。
#[inline]
#[must_use]
pub fn matrices_as_ssbo_bytes(matrices: &[Mat3x4]) -> &[u8] {
    bytemuck::cast_slice(matrices)
}

/// 基于 [`SkeletonPose`] 当前所有关节世界位置计算紧致世界空间 [`SkinAabb`]（支持可选外扩边距）。
#[must_use]
pub fn pose_joint_world_aabb(pose: &SkeletonPose, padding: f32) -> Option<SkinAabb> {
    let (min_pt, max_pt) = pose.joint_world_aabb()?;
    if !min_pt.is_finite() || !max_pt.is_finite() {
        return None;
    }
    let raw = SkinAabb::new(min_pt.to_array(), max_pt.to_array());
    if !raw.is_valid() {
        return None;
    }
    Some(expand_aabb(raw, sanitize_padding(padding)))
}

/// 将动画层三态 [`BoundsMode`] 与当前 [`SkeletonPose`] 联立解析为 `unbound-3d` 渲染剔除契约 [`Unbound3dBoundsMode`]。
///
/// - `BoundsMode::ConservativeStatic`：透传 `config.conservative_padding` 构造保守静态扩展模式；
/// - `BoundsMode::PerJointUnion`：若 `config.joint_local_bounds` 已提供则调用
///   [`unbound_3d_core::compute_per_joint_union_aabb`] 计算每骨骼局部包围盒世界并集，否则直接基于
///   [`SkeletonPose::joint_world_aabb`] 计算当前姿态关节世界位置紧致包围盒并外扩 `config.joint_padding`；
/// - `BoundsMode::Disabled`：映射为 `Unbound3dBoundsMode::Disabled`（免视锥剔除直通）。
#[must_use]
pub fn resolve_unbound3d_bounds_mode(
    mode: BoundsMode,
    pose: &SkeletonPose,
    packed_matrices: &[Mat3x4],
    root_world: Mat4,
    config: &SkinBoundsConfig,
) -> Unbound3dBoundsMode {
    match mode {
        BoundsMode::ConservativeStatic => {
            Unbound3dBoundsMode::conservative_static(sanitize_padding(config.conservative_padding))
        }
        BoundsMode::PerJointUnion => {
            let world_bounds = if let Some(local_bounds) = config.joint_local_bounds.as_deref() {
                compute_per_joint_union_aabb(packed_matrices, local_bounds, root_world)
                    .map(|aabb| expand_aabb(aabb, sanitize_padding(config.joint_padding)))
                    .or_else(|| pose_joint_world_aabb(pose, config.joint_padding))
            } else {
                pose_joint_world_aabb(pose, config.joint_padding)
            };
            Unbound3dBoundsMode::PerJointUnion { world_bounds }
        }
        BoundsMode::Disabled => Unbound3dBoundsMode::Disabled,
    }
}

/// 委托 `unbound-3d-core` 根据 [`Unbound3dBoundsMode`] 解析实例最终用于视锥/阴影剔除的世界空间 AABB。
///
/// 返回 `None` 表示 `Disabled` 免剔除直通（或静态局部包围盒无效）。
#[inline]
#[must_use]
pub fn resolve_world_culling_bounds(
    mode: Unbound3dBoundsMode,
    local_aabb: SkinAabb,
    root_world: Mat4,
) -> Option<SkinAabb> {
    resolve_instance_world_bounds(mode, local_aabb, root_world)
}

/// 使用打包后的 48B [`Mat3x4`] 全局 SSBO 池与 24B [`SkinVertex`] 执行纯 CPU 线性混合蒙皮（LBS），
/// 与 `unbound-3d` GPU 顶点着色器蒙皮公式保持逐分量数值等价。
#[must_use]
pub fn skin_vertex_mat3x4(
    palette: &[Mat3x4],
    palette_offset: u32,
    position: Vec3,
    normal: Vec3,
    vertex: SkinVertex,
) -> (Vec3, Vec3) {
    let mut row0 = [0.0_f32; 4];
    let mut row1 = [0.0_f32; 4];
    let mut row2 = [0.0_f32; 4];
    let mut weight_sum = 0.0_f32;

    for i in 0..4 {
        let weight = vertex.weights[i];
        if weight.is_finite() && weight > 0.0 {
            let idx = (palette_offset as usize).saturating_add(usize::from(vertex.joints[i]));
            let mat = palette.get(idx).copied().unwrap_or(Mat3x4::IDENTITY);
            for col in 0..4 {
                row0[col] += mat.row0[col] * weight;
                row1[col] += mat.row1[col] * weight;
                row2[col] += mat.row2[col] * weight;
            }
            weight_sum += weight;
        }
    }

    if weight_sum <= 1e-12 {
        return (position, normal.normalize_or_zero());
    }

    let blended = Mat3x4::from_rows(row0, row1, row2);
    let skinned_pos = blended.transform_point3(position);
    let skinned_normal = blended.transform_normal3(normal);
    (skinned_pos, skinned_normal)
}

/// 帧级可复用全局 SSBO 48B [`Mat3x4`] 骨骼矩阵池打包器。
///
/// 按实体 ID 升序确定性收集所有 [`AnimatedSkeleton`] 的当前（或插值后）[`SkeletonPose`]，
/// 打包为单一连续 48B [`Mat3x4`] 缓冲，并为每个实体同步解析 [`Unbound3dBoundsMode`] 剔除契约。
#[derive(Debug, Default, Clone, PartialEq)]
pub struct SkinningBatch {
    /// 本帧全局连续 48B [`Mat3x4`] 骨骼矩阵池。
    matrices: Vec<Mat3x4>,
    /// 本帧按确定性顺序记录的实体提交描述。
    submissions: Vec<SkinnedEntitySubmission>,
    /// 实体到 `submissions` 索引的确定性映射（严禁使用 `HashMap`）。
    entity_index: BTreeMap<Entity, usize>,
}

impl SkinningBatch {
    /// 创建空的帧级骨骼打包批次。
    #[must_use]
    pub const fn new() -> Self {
        Self {
            matrices: Vec::new(),
            submissions: Vec::new(),
            entity_index: BTreeMap::new(),
        }
    }

    /// 预分配指定关节数与实体数的可复用打包批次，避免热路径反复扩容。
    #[must_use]
    pub fn with_capacity(joint_capacity: usize, entity_capacity: usize) -> Self {
        Self {
            matrices: Vec::with_capacity(joint_capacity),
            submissions: Vec::with_capacity(entity_capacity),
            entity_index: BTreeMap::new(),
        }
    }

    /// 清空本帧数据并保留已分配的底层容量。
    pub fn clear(&mut self) {
        self.matrices.clear();
        self.submissions.clear();
        self.entity_index.clear();
    }

    /// 返回当前矩阵池是否为空。
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.matrices.is_empty()
    }

    /// 返回本帧已打包的骨骼矩阵总数。
    #[must_use]
    pub fn joint_count(&self) -> usize {
        self.matrices.len()
    }

    /// 返回本帧 SSBO 原始字节总长度（`joint_count * 48`）。
    #[must_use]
    pub fn byte_len(&self) -> usize {
        self.matrices.len().saturating_mul(MAT3X4_BYTE_SIZE)
    }

    /// 仅打包一份 [`SkeletonPose`] 到全局池末尾并返回分段句柄（适用于大群共享矩阵池）。
    pub fn push_pose(
        &mut self,
        pose: &SkeletonPose,
    ) -> Result<SkinPaletteAllocation, AnimationError> {
        pack_pose_mat3x4_into(pose, &mut self.matrices)
    }

    /// 打包单个 [`AnimatedSkeleton`] 实体并同步计算其 [`Unbound3dBoundsMode`]。
    pub fn push_animated_skeleton(
        &mut self,
        entity: Entity,
        animated: &AnimatedSkeleton,
        config: &SkinBoundsConfig,
        root_world: Mat4,
    ) -> Result<SkinnedEntitySubmission, AnimationError> {
        let palette = pack_pose_mat3x4_into(&animated.pose, &mut self.matrices)?;
        let packed_slice = &self.matrices[palette.range()];
        let bounds_mode = resolve_unbound3d_bounds_mode(
            animated.bounds_mode,
            &animated.pose,
            packed_slice,
            root_world,
            config,
        );
        let submission = SkinnedEntitySubmission {
            entity,
            palette,
            bounds_mode,
        };
        let sub_idx = self.submissions.len();
        self.submissions.push(submission);
        self.entity_index.insert(entity, sub_idx);
        Ok(submission)
    }

    /// 从 ECS [`World`] 中按实体 ID 升序确定性提取全部 [`AnimatedSkeleton`] 到本帧打包批次。
    ///
    /// 若实体额外挂载了 [`SkinBoundsConfig`] 组件，则优先使用实体级配置；否则回退至 `default_config`。
    pub fn extract_from_world(
        &mut self,
        world: &World,
        default_config: &SkinBoundsConfig,
    ) -> Result<usize, AnimationError> {
        self.clear();
        let entities = world.query_entities_sorted::<&AnimatedSkeleton>();
        for entity in entities {
            let root_world = resolve_world_matrix(world, entity);
            let entity_config = world
                .get::<SkinBoundsConfig>(entity)
                .ok()
                .map(|cfg| (*cfg).clone());
            let effective_config = entity_config.as_ref().unwrap_or(default_config);

            if let Ok(animated) = world.get::<AnimatedSkeleton>(entity) {
                self.push_animated_skeleton(entity, &animated, effective_config, root_world)?;
            }
        }
        Ok(self.submissions.len())
    }

    /// 返回本帧全局连续 48B [`Mat3x4`] 矩阵切片。
    #[must_use]
    pub fn matrices(&self) -> &[Mat3x4] {
        &self.matrices
    }

    /// 返回本帧零拷贝 `std430` SSBO 原始字节切片。
    #[must_use]
    pub fn as_ssbo_bytes(&self) -> &[u8] {
        matrices_as_ssbo_bytes(&self.matrices)
    }

    /// 返回按确定性顺序排列的全部实体提交描述。
    #[must_use]
    pub fn submissions(&self) -> &[SkinnedEntitySubmission] {
        &self.submissions
    }

    /// 按实体 ID 查询对应提交描述。
    #[must_use]
    pub fn submission_for(&self, entity: Entity) -> Option<&SkinnedEntitySubmission> {
        self.entity_index
            .get(&entity)
            .and_then(|&idx| self.submissions.get(idx))
    }

    /// 将本帧全局 48B [`Mat3x4`] 骨骼矩阵池提交至实现 [`SkinningPaletteSink`] 的接收端。
    pub fn submit_to<S: SkinningPaletteSink>(&self, sink: &mut S) {
        sink.submit_skin_matrices(&self.matrices);
    }

    /// 消费本批次并交出底层 `Vec<Mat3x4>`（便于零额外拷贝直接提交至 `Viewport3DHostController::set_skin_matrices`）。
    #[must_use]
    pub fn into_matrices(self) -> Vec<Mat3x4> {
        self.matrices
    }
}

/// 解析实体世界矩阵（优先 `GlobalTransform`，其次 `Transform`，否则单位矩阵）。
fn resolve_world_matrix(world: &World, entity: Entity) -> Mat4 {
    if let Ok(global) = world.get::<GlobalTransform>(entity) {
        return global.matrix();
    }
    if let Ok(local) = world.get::<Transform>(entity) {
        return local.to_matrix();
    }
    Mat4::IDENTITY
}

#[cfg(test)]
mod tests {
    use glam::{Mat4, Quat, Vec3};
    use unbound_3d_core::Frustum;
    use unbound_engine_core::{Transform, World};

    use crate::mixer::AnimationPlayer;
    use crate::plugin::AnimatedSkeleton;
    use crate::pose::SkeletonPose;
    use crate::skeleton::{BoundsMode, Joint, JointTransform, Skeleton};

    use super::{
        MAT3X4_BYTE_SIZE, Mat3x4, RecordingSkinningSink, SkinAabb, SkinBoundsConfig, SkinVertex,
        SkinningBatch, Unbound3dBoundsMode, matrices_as_ssbo_bytes, pack_pose_mat3x4,
        resolve_unbound3d_bounds_mode, resolve_world_culling_bounds, skin_vertex_mat3x4,
    };

    fn make_two_bone_arm_skeleton() -> Skeleton {
        let root_local =
            JointTransform::from_trs(Vec3::new(0.0, 1.0, 0.0), Quat::IDENTITY, Vec3::ONE);
        let arm_local =
            JointTransform::from_trs(Vec3::new(1.0, 0.0, 0.0), Quat::IDENTITY, Vec3::ONE);
        let root_bind = root_local.to_matrix();
        let arm_bind = root_bind * arm_local.to_matrix();
        match Skeleton::new(vec![
            Joint::new("root", None, root_local, root_bind.inverse()),
            Joint::new("arm", Some(0), arm_local, arm_bind.inverse()),
        ]) {
            Ok(s) => s,
            Err(err) => panic!("expected valid arm skeleton: {err}"),
        }
    }

    #[test]
    fn mat3x4_ssbo_packing_is_numerically_equivalent_to_mat4_skinning() {
        let skeleton = make_two_bone_arm_skeleton();
        let mut pose = SkeletonPose::from_skeleton(&skeleton);

        // 施加旋转、平移与非均匀缩放，验证 48B Mat3x4 与 Mat4 蒙皮结果误差严格小于 1e-5。
        let animated_poses = vec![
            JointTransform::from_trs(
                Vec3::new(0.25, 1.2, -0.4),
                Quat::from_rotation_y(0.65),
                Vec3::new(1.5, 0.75, 1.25),
            ),
            JointTransform::from_trs(
                Vec3::new(1.8, 0.35, -0.2),
                Quat::from_rotation_z(-0.5),
                Vec3::new(1.0, 1.2, 0.8),
            ),
        ];
        assert!(pose.reset_local_poses(&skeleton, &animated_poses).is_ok());
        pose.evaluate(&skeleton, Mat4::from_translation(Vec3::new(3.0, 0.0, 0.0)));

        let packed = pack_pose_mat3x4(&pose);
        assert_eq!(packed.len(), 2);
        assert_eq!(MAT3X4_BYTE_SIZE, 48);
        let raw_bytes = matrices_as_ssbo_bytes(&packed);
        assert_eq!(raw_bytes.len(), 96);
        let roundtrip: &[Mat3x4] = bytemuck::cast_slice(raw_bytes);
        assert_eq!(roundtrip, packed.as_slice());

        let test_cases = [
            (
                Vec3::new(0.4, 1.1, 0.2),
                Vec3::new(0.3, 0.8, -0.5).normalize(),
                [0_u16, 1, 0, 0],
                [0.65_f32, 0.35, 0.0, 0.0],
            ),
            (
                Vec3::new(1.2, 0.9, -0.3),
                Vec3::new(-0.7, 0.4, 0.6).normalize(),
                [1_u16, 0, 0, 0],
                [1.0_f32, 0.0, 0.0, 0.0],
            ),
        ];

        for (pos, normal, joints_u16, weights) in test_cases {
            let joints_usize = [
                usize::from(joints_u16[0]),
                usize::from(joints_u16[1]),
                usize::from(joints_u16[2]),
                usize::from(joints_u16[3]),
            ];
            let (mat4_pos, mat4_norm) = pose.skin_vertex(pos, normal, joints_usize, weights);
            let skin_vert = SkinVertex::new(joints_u16, weights).normalized();
            let (m34_pos, m34_norm) = skin_vertex_mat3x4(roundtrip, 0, pos, normal, skin_vert);

            assert!(
                (mat4_pos - m34_pos).length() < 1e-5,
                "position error exceeded 1e-5: mat4={mat4_pos:?}, mat3x4={m34_pos:?}"
            );
            assert!(
                (mat4_norm - m34_norm).length() < 1e-5,
                "normal error exceeded 1e-5: mat4={mat4_norm:?}, mat3x4={m34_norm:?}"
            );
        }
    }

    #[test]
    fn bounds_mode_three_states_bridge_to_unbound3d_culling_and_expand_on_stretch() {
        let skeleton = make_two_bone_arm_skeleton();
        let mut pose = SkeletonPose::from_skeleton(&skeleton);
        let root_world = Mat4::from_translation(Vec3::new(2.0, 0.0, 0.0));
        pose.evaluate(&skeleton, root_world);

        // 构造覆盖 x ∈ [-1, 1], y ∈ [-1, 2], z ∈ [-5, 5] 的正交视锥。
        let eye = Vec3::new(0.0, 0.5, 5.0);
        let proj = glam::camera::rh::proj::directx::orthographic(-1.0, 1.0, -1.5, 1.5, 0.1, 10.0);
        let view = glam::camera::rh::view::look_at_mat4(eye, Vec3::new(0.0, 0.5, 0.0), Vec3::Y);
        let frustum = Frustum::from_view_proj(proj * view);

        let local_aabb = SkinAabb::new([-0.2, -0.2, -0.2], [0.2, 0.2, 0.2]);
        let packed_rest = pack_pose_mat3x4(&pose);

        // 1) ConservativeStatic：padding=0 在视锥外被剔除；padding=1.2 外扩进入视锥。
        let tight_mode = resolve_unbound3d_bounds_mode(
            BoundsMode::ConservativeStatic,
            &pose,
            &packed_rest,
            root_world,
            &SkinBoundsConfig::new().with_conservative_padding(0.0),
        );
        let tight_aabb = resolve_world_culling_bounds(tight_mode, local_aabb, root_world);
        assert!(tight_aabb.is_some());
        if let Some(aabb) = tight_aabb {
            assert!(!frustum.intersects_aabb(aabb));
        }

        let padded_mode = resolve_unbound3d_bounds_mode(
            BoundsMode::ConservativeStatic,
            &pose,
            &packed_rest,
            root_world,
            &SkinBoundsConfig::new().with_conservative_padding(1.2),
        );
        let padded_aabb = resolve_world_culling_bounds(padded_mode, local_aabb, root_world);
        assert!(padded_aabb.is_some());
        if let Some(aabb) = padded_aabb {
            assert!(frustum.intersects_aabb(aabb));
        }

        // 2) PerJointUnion：静止时关节位于 x ∈ [2.0, 3.0]（视锥外）；大幅向左伸展后同步扩张进入视锥。
        let rest_union_mode = resolve_unbound3d_bounds_mode(
            BoundsMode::PerJointUnion,
            &pose,
            &packed_rest,
            root_world,
            &SkinBoundsConfig::new(),
        );
        let rest_union = resolve_world_culling_bounds(rest_union_mode, local_aabb, root_world);
        assert!(rest_union.is_some());
        if let Some(aabb) = rest_union {
            assert!(!frustum.intersects_aabb(aabb));
        }

        let stretched = vec![
            JointTransform::from_trs(Vec3::new(0.0, 1.0, 0.0), Quat::IDENTITY, Vec3::ONE),
            JointTransform::from_trs(Vec3::new(-2.5, 0.0, 0.0), Quat::IDENTITY, Vec3::ONE),
        ];
        assert!(pose.reset_local_poses(&skeleton, &stretched).is_ok());
        pose.evaluate(&skeleton, root_world);
        let packed_stretched = pack_pose_mat3x4(&pose);

        let stretched_union_mode = resolve_unbound3d_bounds_mode(
            BoundsMode::PerJointUnion,
            &pose,
            &packed_stretched,
            root_world,
            &SkinBoundsConfig::new().with_joint_padding(0.1),
        );
        let stretched_union =
            resolve_world_culling_bounds(stretched_union_mode, local_aabb, root_world);
        assert!(stretched_union.is_some());
        if let (Some(before), Some(after)) = (rest_union, stretched_union) {
            assert!(after.min[0] < before.min[0]);
            assert!(frustum.intersects_aabb(after));
        }

        // 3) Disabled：映射为免剔除逃生舱（返回 None）。
        let disabled_mode = resolve_unbound3d_bounds_mode(
            BoundsMode::Disabled,
            &pose,
            &packed_stretched,
            root_world,
            &SkinBoundsConfig::new(),
        );
        assert_eq!(disabled_mode, Unbound3dBoundsMode::Disabled);
        assert!(resolve_world_culling_bounds(disabled_mode, local_aabb, root_world).is_none());
    }

    #[test]
    fn skinning_batch_extracts_world_deterministically_and_submits_to_sink() {
        let skeleton = make_two_bone_arm_skeleton();
        let mut world = World::new();

        let mut hero = AnimatedSkeleton::new(skeleton.clone(), AnimationPlayer::new(Vec::new()));
        hero.bounds_mode = BoundsMode::PerJointUnion;
        hero.pose.evaluate(
            &hero.skeleton,
            Mat4::from_translation(Vec3::new(1.0, 0.0, 0.0)),
        );
        let e1 = world.spawn((
            Transform::from_translation(Vec3::new(1.0, 0.0, 0.0)),
            SkinBoundsConfig::new().with_joint_padding(0.25),
            hero,
        ));

        let mut mob = AnimatedSkeleton::new(skeleton, AnimationPlayer::new(Vec::new()));
        mob.bounds_mode = BoundsMode::ConservativeStatic;
        let e2 = world.spawn((Transform::IDENTITY, mob));

        let mut batch = SkinningBatch::with_capacity(8, 2);
        let count = match batch.extract_from_world(
            &world,
            &SkinBoundsConfig::new().with_conservative_padding(0.5),
        ) {
            Ok(c) => c,
            Err(err) => panic!("extract_from_world failed: {err}"),
        };
        assert_eq!(count, 2);
        assert_eq!(batch.joint_count(), 4);
        assert_eq!(batch.byte_len(), 4 * 48);
        assert_eq!(batch.as_ssbo_bytes().len(), 192);

        let sub1 = batch.submission_for(e1);
        let sub2 = batch.submission_for(e2);
        assert!(sub1.is_some());
        assert!(sub2.is_some());
        if let (Some(s1), Some(s2)) = (sub1, sub2) {
            assert_eq!(s1.palette.joint_count, 2);
            assert_eq!(s2.palette.joint_count, 2);
            assert_ne!(s1.palette.offset, s2.palette.offset);
            assert!(matches!(
                s1.bounds_mode,
                Unbound3dBoundsMode::PerJointUnion {
                    world_bounds: Some(_)
                }
            ));
            assert_eq!(
                s2.bounds_mode,
                Unbound3dBoundsMode::ConservativeStatic { padding: 0.5 }
            );
        }

        let mut sink = RecordingSkinningSink::new();
        batch.submit_to(&mut sink);
        assert_eq!(sink.submit_count(), 1);
        assert_eq!(sink.last_matrices(), batch.matrices());
        assert_eq!(sink.last_bytes(), batch.as_ssbo_bytes());
    }
}
