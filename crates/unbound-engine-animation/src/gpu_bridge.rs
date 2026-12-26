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

pub const MAT3X4_BYTE_SIZE: usize = core::mem::size_of::<Mat3x4>();

const _: () = assert!(MAT3X4_BYTE_SIZE == 48);
const _: () = assert!(core::mem::align_of::<Mat3x4>() == 16);

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SkinPaletteAllocation {
    pub offset: u32,
    pub joint_count: u32,
}

impl SkinPaletteAllocation {
    #[inline]
    #[must_use]
    pub const fn byte_offset(self) -> usize {
        (self.offset as usize).saturating_mul(MAT3X4_BYTE_SIZE)
    }

    #[inline]
    #[must_use]
    pub const fn byte_len(self) -> usize {
        (self.joint_count as usize).saturating_mul(MAT3X4_BYTE_SIZE)
    }

    #[inline]
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.joint_count == 0
    }

    #[inline]
    #[must_use]
    pub const fn range(self) -> Range<usize> {
        let start = self.offset as usize;
        start..start.saturating_add(self.joint_count as usize)
    }
}

#[derive(Debug, Default, Clone, PartialEq)]
pub struct SkinBoundsConfig {
    pub conservative_padding: f32,
    pub joint_padding: f32,
    pub joint_local_bounds: Option<Vec<SkinAabb>>,
}

impl SkinBoundsConfig {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            conservative_padding: 0.0,
            joint_padding: 0.0,
            joint_local_bounds: None,
        }
    }

    #[must_use]
    pub const fn with_conservative_padding(mut self, padding: f32) -> Self {
        self.conservative_padding = padding;
        self
    }

    #[must_use]
    pub const fn with_joint_padding(mut self, padding: f32) -> Self {
        self.joint_padding = padding;
        self
    }

    #[must_use]
    pub fn with_joint_local_bounds(mut self, bounds: Vec<SkinAabb>) -> Self {
        self.joint_local_bounds = Some(bounds);
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SkinnedEntitySubmission {
    pub entity: Entity,
    pub palette: SkinPaletteAllocation,
    pub bounds_mode: Unbound3dBoundsMode,
}

pub trait SkinningPaletteSink {
    fn submit_skin_matrices(&mut self, matrices: &[Mat3x4]);
}

#[derive(Debug, Default, Clone, PartialEq)]
pub struct RecordingSkinningSink {
    last_matrices: Vec<Mat3x4>,
    submit_count: u64,
}

impl RecordingSkinningSink {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            last_matrices: Vec::new(),
            submit_count: 0,
        }
    }

    #[must_use]
    pub fn last_matrices(&self) -> &[Mat3x4] {
        &self.last_matrices
    }

    #[must_use]
    pub fn last_bytes(&self) -> &[u8] {
        matrices_as_ssbo_bytes(&self.last_matrices)
    }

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

#[inline]
fn sanitize_padding(padding: f32) -> f32 {
    if padding.is_finite() && padding > 0.0 {
        padding
    } else {
        0.0
    }
}

#[must_use]
pub fn pack_pose_mat3x4(pose: &SkeletonPose) -> Vec<Mat3x4> {
    let mut out = Vec::with_capacity(pose.skin_matrices().len());
    for &mat in pose.skin_matrices() {
        out.push(Mat3x4::from_mat4(mat).sanitized());
    }
    out
}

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

#[inline]
#[must_use]
pub fn matrices_as_ssbo_bytes(matrices: &[Mat3x4]) -> &[u8] {
    bytemuck::cast_slice(matrices)
}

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

#[inline]
#[must_use]
pub fn resolve_world_culling_bounds(
    mode: Unbound3dBoundsMode,
    local_aabb: SkinAabb,
    root_world: Mat4,
) -> Option<SkinAabb> {
    resolve_instance_world_bounds(mode, local_aabb, root_world)
}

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

#[derive(Debug, Default, Clone)]
pub struct SkinningBatch {
    matrices: Vec<Mat3x4>,
    submissions: Vec<SkinnedEntitySubmission>,
    entity_index: BTreeMap<Entity, usize>,
    entity_scratch: Vec<Entity>,
}

impl PartialEq for SkinningBatch {
    fn eq(&self, other: &Self) -> bool {
        self.matrices == other.matrices
            && self.submissions == other.submissions
            && self.entity_index == other.entity_index
    }
}

impl SkinningBatch {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            matrices: Vec::new(),
            submissions: Vec::new(),
            entity_index: BTreeMap::new(),
            entity_scratch: Vec::new(),
        }
    }

    #[must_use]
    pub fn with_capacity(joint_capacity: usize, entity_capacity: usize) -> Self {
        Self {
            matrices: Vec::with_capacity(joint_capacity),
            submissions: Vec::with_capacity(entity_capacity),
            entity_index: BTreeMap::new(),
            entity_scratch: Vec::with_capacity(entity_capacity),
        }
    }

    pub fn clear(&mut self) {
        self.matrices.clear();
        self.submissions.clear();
        self.entity_index.clear();
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.matrices.is_empty()
    }

    #[must_use]
    pub fn joint_count(&self) -> usize {
        self.matrices.len()
    }

    #[must_use]
    pub fn byte_len(&self) -> usize {
        self.matrices.len().saturating_mul(MAT3X4_BYTE_SIZE)
    }

    pub fn push_pose(
        &mut self,
        pose: &SkeletonPose,
    ) -> Result<SkinPaletteAllocation, AnimationError> {
        pack_pose_mat3x4_into(pose, &mut self.matrices)
    }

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

    pub fn extract_from_world(
        &mut self,
        world: &World,
        default_config: &SkinBoundsConfig,
    ) -> Result<usize, AnimationError> {
        self.clear();
        let entities = world.query_entities_sorted::<&AnimatedSkeleton>();
        for entity in entities {
            let root_world = resolve_world_matrix(world, entity);
            let entity_config = world.get::<SkinBoundsConfig>(entity).ok();
            let effective_config = entity_config.as_deref().unwrap_or(default_config);

            if let Ok(animated) = world.get::<AnimatedSkeleton>(entity) {
                self.push_animated_skeleton(entity, &animated, effective_config, root_world)?;
            }
        }
        Ok(self.submissions.len())
    }

    pub fn extract_from_world_cached(
        &mut self,
        world: &mut World,
        default_config: &SkinBoundsConfig,
    ) -> Result<usize, AnimationError> {
        self.clear();
        self.entity_scratch.clear();
        let entities = world.query_entities_cached::<&AnimatedSkeleton>();
        self.entity_scratch.extend_from_slice(entities);
        for idx in 0..self.entity_scratch.len() {
            let entity = self.entity_scratch[idx];
            let root_world = resolve_world_matrix(world, entity);
            let entity_config = world.get::<SkinBoundsConfig>(entity).ok();
            let effective_config = entity_config.as_deref().unwrap_or(default_config);

            if let Ok(animated) = world.get::<AnimatedSkeleton>(entity) {
                self.push_animated_skeleton(entity, &animated, effective_config, root_world)?;
            }
        }
        Ok(self.submissions.len())
    }

    #[must_use]
    pub fn matrices(&self) -> &[Mat3x4] {
        &self.matrices
    }

    #[must_use]
    pub fn as_ssbo_bytes(&self) -> &[u8] {
        matrices_as_ssbo_bytes(&self.matrices)
    }

    #[must_use]
    pub fn submissions(&self) -> &[SkinnedEntitySubmission] {
        &self.submissions
    }

    #[must_use]
    pub fn submission_for(&self, entity: Entity) -> Option<&SkinnedEntitySubmission> {
        self.entity_index
            .get(&entity)
            .and_then(|&idx| self.submissions.get(idx))
    }

    pub fn submit_to<S: SkinningPaletteSink>(&self, sink: &mut S) {
        sink.submit_skin_matrices(&self.matrices);
    }

    #[must_use]
    pub fn into_matrices(self) -> Vec<Mat3x4> {
        self.matrices
    }
}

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

        let eye = Vec3::new(0.0, 0.5, 5.0);
        let proj = glam::camera::rh::proj::directx::orthographic(-1.0, 1.0, -1.5, 1.5, 0.1, 10.0);
        let view = glam::camera::rh::view::look_at_mat4(eye, Vec3::new(0.0, 0.5, 0.0), Vec3::Y);
        let frustum = Frustum::from_view_proj(proj * view);

        let local_aabb = SkinAabb::new([-0.2, -0.2, -0.2], [0.2, 0.2, 0.2]);
        let packed_rest = pack_pose_mat3x4(&pose);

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
