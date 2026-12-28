use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use glam::{Quat, Vec3};
use unbound_engine_core::Blake3Hasher;

use crate::mixer::{BoneMask, LayerBlendMode};
use crate::skeleton::{JointTransform, Skeleton, normalize_quat_safe, slerp_shortest_arc};

pub const MAX_WEIGHT_BPS: u16 = 10_000;
pub const LAYERED_BLEND_SNAPSHOT_VERSION: u32 = 1;

#[inline]
fn canonical_f32(value: f32, fallback: f32) -> f32 {
    if value.is_finite() {
        if value == 0.0 { 0.0 } else { value }
    } else if fallback == 0.0 {
        0.0
    } else {
        fallback
    }
}

#[inline]
fn sanitize_vec3(v: Vec3, fallback: Vec3) -> Vec3 {
    Vec3::new(
        canonical_f32(v.x, fallback.x),
        canonical_f32(v.y, fallback.y),
        canonical_f32(v.z, fallback.z),
    )
}

#[must_use]
pub fn sanitize_weight_f32(weight: f32) -> f32 {
    if !weight.is_finite() {
        0.0
    } else {
        let clamped = weight.clamp(0.0, 1.0);
        if clamped == 0.0 { 0.0 } else { clamped }
    }
}

#[must_use]
pub fn weight_f32_to_bps(weight: f32) -> u16 {
    let clean = sanitize_weight_f32(weight);
    let scaled = (clean * f32::from(MAX_WEIGHT_BPS)).round();
    if !scaled.is_finite() || scaled <= 0.0 {
        0
    } else if scaled >= f32::from(MAX_WEIGHT_BPS) {
        MAX_WEIGHT_BPS
    } else {
        scaled as u16
    }
}

#[must_use]
pub fn weight_bps_to_f32(bps: u16) -> f32 {
    let clamped = bps.min(MAX_WEIGHT_BPS);
    if clamped == 0 {
        0.0
    } else {
        f32::from(clamped) / f32::from(MAX_WEIGHT_BPS)
    }
}

#[must_use]
pub fn canonicalize_hemisphere_quat(q: Quat) -> Quat {
    let n = normalize_quat_safe(q);
    let neg = n.w < 0.0
        || (n.w == 0.0 && (n.x < 0.0 || (n.x == 0.0 && (n.y < 0.0 || (n.y == 0.0 && n.z < 0.0)))));
    let signed = if neg { -n } else { n };
    Quat::from_xyzw(
        canonical_f32(signed.x, 0.0),
        canonical_f32(signed.y, 0.0),
        canonical_f32(signed.z, 0.0),
        canonical_f32(signed.w, 1.0),
    )
}

#[must_use]
pub fn align_quat_hemisphere(reference: Quat, target: Quat) -> Quat {
    let ref_n = normalize_quat_safe(reference);
    let mut tgt_n = normalize_quat_safe(target);
    if ref_n.dot(tgt_n) < 0.0 {
        tgt_n = -tgt_n;
    }
    Quat::from_xyzw(
        canonical_f32(tgt_n.x, 0.0),
        canonical_f32(tgt_n.y, 0.0),
        canonical_f32(tgt_n.z, 0.0),
        canonical_f32(tgt_n.w, 1.0),
    )
}

#[inline]
fn sanitize_joint_transform(jt: JointTransform) -> JointTransform {
    JointTransform {
        translation: sanitize_vec3(jt.translation, Vec3::ZERO),
        rotation: canonicalize_hemisphere_quat(jt.rotation),
        scale: sanitize_vec3(jt.scale, Vec3::ONE),
    }
}

#[inline]
fn hash_joint_transform(hasher: &mut Blake3Hasher, jt: JointTransform) {
    let clean = sanitize_joint_transform(jt);
    hasher.write_f32(clean.translation.x);
    hasher.write_f32(clean.translation.y);
    hasher.write_f32(clean.translation.z);
    hasher.write_f32(clean.rotation.x);
    hasher.write_f32(clean.rotation.y);
    hasher.write_f32(clean.rotation.z);
    hasher.write_f32(clean.rotation.w);
    hasher.write_f32(clean.scale.x);
    hasher.write_f32(clean.scale.y);
    hasher.write_f32(clean.scale.z);
}

#[inline]
fn push_joint_transform_bytes(out: &mut Vec<u8>, jt: JointTransform) {
    let clean = sanitize_joint_transform(jt);
    for v in [
        clean.translation.x,
        clean.translation.y,
        clean.translation.z,
        clean.rotation.x,
        clean.rotation.y,
        clean.rotation.z,
        clean.rotation.w,
        clean.scale.x,
        clean.scale.y,
        clean.scale.z,
    ] {
        out.extend_from_slice(&v.to_le_bytes());
    }
}

#[must_use]
pub fn blake3_layered_pose_hash(pose: &[JointTransform]) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_u64(pose.len() as u64);
    for &jt in pose {
        hash_joint_transform(&mut hasher, jt);
    }
    hasher.finalize()
}

#[must_use]
pub fn stable_bone_id_from_name(name: &str) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &byte in name.as_bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdditiveBlendMaskError {
    EmptyBoneHierarchy,
    BoneIdCountMismatch {
        parent_count: usize,
        bone_id_count: usize,
    },
    InvalidParentIndex {
        bone_index: usize,
        parent_index: usize,
        bone_count: usize,
    },
    SelfParentReference {
        bone_index: usize,
    },
    CycleInBoneHierarchy {
        bone_index: usize,
    },
    DuplicateBoneId {
        bone_id: u64,
        first_index: usize,
        duplicate_index: usize,
    },
    BoneIndexOutOfBounds {
        bone_index: usize,
        bone_count: usize,
    },
    UnknownBoneId {
        bone_id: u64,
    },
    PoseLengthMismatch {
        expected: usize,
        actual: usize,
    },
    MaskLengthMismatch {
        expected: usize,
        actual: usize,
    },
    SnapshotVersionMismatch {
        expected: u32,
        actual: u32,
    },
    SnapshotBoneCountMismatch {
        expected: usize,
        actual: usize,
    },
}

impl fmt::Display for AdditiveBlendMaskError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyBoneHierarchy => write!(f, "bone hierarchy must contain at least one bone"),
            Self::BoneIdCountMismatch {
                parent_count,
                bone_id_count,
            } => write!(
                f,
                "bone_id count ({bone_id_count}) does not match parent table length ({parent_count})"
            ),
            Self::InvalidParentIndex {
                bone_index,
                parent_index,
                bone_count,
            } => write!(
                f,
                "bone {bone_index} references out-of-bounds parent {parent_index} (bone_count={bone_count})"
            ),
            Self::SelfParentReference { bone_index } => {
                write!(f, "bone {bone_index} cannot reference itself as parent")
            }
            Self::CycleInBoneHierarchy { bone_index } => {
                write!(
                    f,
                    "cyclic parent reference detected in bone hierarchy involving bone {bone_index}"
                )
            }
            Self::DuplicateBoneId {
                bone_id,
                first_index,
                duplicate_index,
            } => write!(
                f,
                "duplicate bone_id {bone_id} at indices {first_index} and {duplicate_index}"
            ),
            Self::BoneIndexOutOfBounds {
                bone_index,
                bone_count,
            } => write!(
                f,
                "bone index {bone_index} out of bounds for hierarchy of length {bone_count}"
            ),
            Self::UnknownBoneId { bone_id } => write!(f, "unknown bone_id {bone_id}"),
            Self::PoseLengthMismatch { expected, actual } => {
                write!(f, "pose length mismatch: expected {expected}, got {actual}")
            }
            Self::MaskLengthMismatch { expected, actual } => {
                write!(f, "mask length mismatch: expected {expected}, got {actual}")
            }
            Self::SnapshotVersionMismatch { expected, actual } => write!(
                f,
                "snapshot version mismatch: expected {expected}, got {actual}"
            ),
            Self::SnapshotBoneCountMismatch { expected, actual } => write!(
                f,
                "snapshot bone count mismatch: expected {expected}, got {actual}"
            ),
        }
    }
}

impl std::error::Error for AdditiveBlendMaskError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoneHierarchyTable {
    parents: Vec<Option<usize>>,
    bone_ids: Vec<u64>,
    id_to_index: BTreeMap<u64, usize>,
    topo_order: Vec<usize>,
}

impl BoneHierarchyTable {
    pub fn from_parents(parents: Vec<Option<usize>>) -> Result<Self, AdditiveBlendMaskError> {
        let bone_ids: Vec<u64> = (0..parents.len()).map(|idx| idx as u64).collect();
        Self::from_parents_and_ids(parents, bone_ids)
    }

    pub fn from_parents_and_ids(
        parents: Vec<Option<usize>>,
        bone_ids: Vec<u64>,
    ) -> Result<Self, AdditiveBlendMaskError> {
        if parents.is_empty() {
            return Err(AdditiveBlendMaskError::EmptyBoneHierarchy);
        }
        if parents.len() != bone_ids.len() {
            return Err(AdditiveBlendMaskError::BoneIdCountMismatch {
                parent_count: parents.len(),
                bone_id_count: bone_ids.len(),
            });
        }

        let count = parents.len();
        let mut id_to_index = BTreeMap::new();
        for (idx, &bone_id) in bone_ids.iter().enumerate() {
            if let Some(&first_index) = id_to_index.get(&bone_id) {
                return Err(AdditiveBlendMaskError::DuplicateBoneId {
                    bone_id,
                    first_index,
                    duplicate_index: idx,
                });
            }
            id_to_index.insert(bone_id, idx);
        }

        let mut children: Vec<Vec<usize>> = vec![Vec::new(); count];
        let mut in_degree: Vec<usize> = vec![0; count];

        for (idx, &parent_opt) in parents.iter().enumerate() {
            if let Some(parent_idx) = parent_opt {
                if parent_idx == idx {
                    return Err(AdditiveBlendMaskError::SelfParentReference { bone_index: idx });
                }
                if parent_idx >= count {
                    return Err(AdditiveBlendMaskError::InvalidParentIndex {
                        bone_index: idx,
                        parent_index: parent_idx,
                        bone_count: count,
                    });
                }
                children[parent_idx].push(idx);
                in_degree[idx] = 1;
            }
        }

        let mut ready: BTreeSet<usize> = BTreeSet::new();
        for (idx, &deg) in in_degree.iter().enumerate() {
            if deg == 0 {
                ready.insert(idx);
            }
        }

        let mut topo_order = Vec::with_capacity(count);
        while let Some(curr) = ready.pop_first() {
            topo_order.push(curr);
            for &child in &children[curr] {
                in_degree[child] = in_degree[child].saturating_sub(1);
                if in_degree[child] == 0 {
                    ready.insert(child);
                }
            }
        }

        if topo_order.len() != count {
            let cycle_bone = in_degree.iter().position(|&deg| deg > 0).unwrap_or(0);
            return Err(AdditiveBlendMaskError::CycleInBoneHierarchy {
                bone_index: cycle_bone,
            });
        }

        Ok(Self {
            parents,
            bone_ids,
            id_to_index,
            topo_order,
        })
    }

    pub fn from_skeleton(skeleton: &Skeleton) -> Result<Self, AdditiveBlendMaskError> {
        let parents: Vec<Option<usize>> = skeleton.joints().iter().map(|j| j.parent).collect();
        let bone_ids: Vec<u64> = skeleton
            .joints()
            .iter()
            .enumerate()
            .map(|(idx, _)| idx as u64)
            .collect();
        Self::from_parents_and_ids(parents, bone_ids)
    }

    pub fn from_skeleton_named_ids(skeleton: &Skeleton) -> Result<Self, AdditiveBlendMaskError> {
        let parents: Vec<Option<usize>> = skeleton.joints().iter().map(|j| j.parent).collect();
        let bone_ids: Vec<u64> = skeleton
            .joints()
            .iter()
            .map(|j| stable_bone_id_from_name(&j.name))
            .collect();
        Self::from_parents_and_ids(parents, bone_ids)
    }

    #[must_use]
    pub fn bone_count(&self) -> usize {
        self.parents.len()
    }

    #[must_use]
    pub fn parents(&self) -> &[Option<usize>] {
        &self.parents
    }

    #[must_use]
    pub fn bone_ids(&self) -> &[u64] {
        &self.bone_ids
    }

    #[must_use]
    pub fn topo_order(&self) -> &[usize] {
        &self.topo_order
    }

    #[must_use]
    pub fn index_of_bone_id(&self, bone_id: u64) -> Option<usize> {
        self.id_to_index.get(&bone_id).copied()
    }

    #[must_use]
    pub fn bone_id_of_index(&self, bone_index: usize) -> Option<u64> {
        self.bone_ids.get(bone_index).copied()
    }

    #[must_use]
    pub fn is_descendant_of(&self, bone_index: usize, ancestor_index: usize) -> bool {
        if bone_index >= self.parents.len() || ancestor_index >= self.parents.len() {
            return false;
        }
        let mut cursor = Some(bone_index);
        while let Some(idx) = cursor {
            if idx == ancestor_index {
                return true;
            }
            cursor = self.parents[idx];
        }
        false
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HierarchicalBoneMask {
    weights_bps: Vec<u16>,
    bone_ids: Vec<u64>,
    id_to_index: BTreeMap<u64, usize>,
}

impl HierarchicalBoneMask {
    #[must_use]
    pub fn all(bone_count: usize) -> Self {
        Self::from_weights_bps(vec![MAX_WEIGHT_BPS; bone_count])
    }

    #[must_use]
    pub fn none(bone_count: usize) -> Self {
        Self::from_weights_bps(vec![0; bone_count])
    }

    #[must_use]
    pub fn from_weights_bps(weights_bps: Vec<u16>) -> Self {
        let clamped: Vec<u16> = weights_bps
            .into_iter()
            .map(|w| w.min(MAX_WEIGHT_BPS))
            .collect();
        let bone_ids: Vec<u64> = (0..clamped.len()).map(|idx| idx as u64).collect();
        let mut id_to_index = BTreeMap::new();
        for (idx, &bone_id) in bone_ids.iter().enumerate() {
            id_to_index.insert(bone_id, idx);
        }
        Self {
            weights_bps: clamped,
            bone_ids,
            id_to_index,
        }
    }

    #[must_use]
    pub fn from_weights_f32(weights: &[f32]) -> Self {
        let bps: Vec<u16> = weights.iter().copied().map(weight_f32_to_bps).collect();
        Self::from_weights_bps(bps)
    }

    #[must_use]
    pub fn bone_count(&self) -> usize {
        self.weights_bps.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.weights_bps.is_empty()
    }

    #[must_use]
    pub fn weights_bps(&self) -> &[u16] {
        &self.weights_bps
    }

    #[must_use]
    pub fn bone_ids(&self) -> &[u64] {
        &self.bone_ids
    }

    #[must_use]
    pub fn weight_bps(&self, bone_index: usize) -> u16 {
        self.weights_bps
            .get(bone_index)
            .copied()
            .unwrap_or(0)
            .min(MAX_WEIGHT_BPS)
    }

    #[must_use]
    pub fn weight_f32(&self, bone_index: usize) -> f32 {
        weight_bps_to_f32(self.weight_bps(bone_index))
    }

    #[must_use]
    pub fn weight_bps_by_id(&self, bone_id: u64) -> Option<u16> {
        let idx = self.id_to_index.get(&bone_id).copied()?;
        Some(self.weight_bps(idx))
    }

    #[must_use]
    pub fn weight_f32_by_id(&self, bone_id: u64) -> Option<f32> {
        self.weight_bps_by_id(bone_id).map(weight_bps_to_f32)
    }

    #[must_use]
    pub fn to_bone_mask(&self) -> BoneMask {
        let weights: Vec<f32> = self
            .weights_bps
            .iter()
            .copied()
            .map(weight_bps_to_f32)
            .collect();
        BoneMask::from_weights(weights)
    }

    #[must_use]
    pub fn blake3_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_u64(self.weights_bps.len() as u64);
        for (&w, &bone_id) in self.weights_bps.iter().zip(self.bone_ids.iter()) {
            hasher.write_u64(bone_id);
            hasher.write_u32(u32::from(w.min(MAX_WEIGHT_BPS)));
        }
        hasher.finalize()
    }

    fn write_hash(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.weights_bps.len() as u64);
        for (&w, &bone_id) in self.weights_bps.iter().zip(self.bone_ids.iter()) {
            hasher.write_u64(bone_id);
            hasher.write_u32(u32::from(w.min(MAX_WEIGHT_BPS)));
        }
    }

    fn push_bytes(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&(self.weights_bps.len() as u64).to_le_bytes());
        for (&w, &bone_id) in self.weights_bps.iter().zip(self.bone_ids.iter()) {
            out.extend_from_slice(&bone_id.to_le_bytes());
            out.extend_from_slice(&w.min(MAX_WEIGHT_BPS).to_le_bytes());
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoneMaskBuilder {
    hierarchy: BoneHierarchyTable,
    default_weight_bps: u16,
    subtree_weights_bps: BTreeMap<usize, u16>,
    explicit_weights_bps: BTreeMap<usize, u16>,
}

impl BoneMaskBuilder {
    #[must_use]
    pub fn new(hierarchy: BoneHierarchyTable) -> Self {
        Self {
            hierarchy,
            default_weight_bps: 0,
            subtree_weights_bps: BTreeMap::new(),
            explicit_weights_bps: BTreeMap::new(),
        }
    }

    #[must_use]
    pub fn with_default_weight_bps(mut self, weight_bps: u16) -> Self {
        self.default_weight_bps = weight_bps.min(MAX_WEIGHT_BPS);
        self
    }

    #[must_use]
    pub fn with_default_weight_f32(mut self, weight: f32) -> Self {
        self.default_weight_bps = weight_f32_to_bps(weight);
        self
    }

    pub fn set_bone_weight_bps(
        &mut self,
        bone_index: usize,
        weight_bps: u16,
    ) -> Result<&mut Self, AdditiveBlendMaskError> {
        if bone_index >= self.hierarchy.bone_count() {
            return Err(AdditiveBlendMaskError::BoneIndexOutOfBounds {
                bone_index,
                bone_count: self.hierarchy.bone_count(),
            });
        }
        self.explicit_weights_bps
            .insert(bone_index, weight_bps.min(MAX_WEIGHT_BPS));
        Ok(self)
    }

    pub fn set_bone_weight_f32(
        &mut self,
        bone_index: usize,
        weight: f32,
    ) -> Result<&mut Self, AdditiveBlendMaskError> {
        self.set_bone_weight_bps(bone_index, weight_f32_to_bps(weight))
    }

    pub fn set_bone_id_weight_bps(
        &mut self,
        bone_id: u64,
        weight_bps: u16,
    ) -> Result<&mut Self, AdditiveBlendMaskError> {
        let bone_index = self
            .hierarchy
            .index_of_bone_id(bone_id)
            .ok_or(AdditiveBlendMaskError::UnknownBoneId { bone_id })?;
        self.set_bone_weight_bps(bone_index, weight_bps)
    }

    pub fn set_bone_id_weight_f32(
        &mut self,
        bone_id: u64,
        weight: f32,
    ) -> Result<&mut Self, AdditiveBlendMaskError> {
        self.set_bone_id_weight_bps(bone_id, weight_f32_to_bps(weight))
    }

    pub fn set_subtree_weight_bps(
        &mut self,
        root_bone_index: usize,
        weight_bps: u16,
    ) -> Result<&mut Self, AdditiveBlendMaskError> {
        if root_bone_index >= self.hierarchy.bone_count() {
            return Err(AdditiveBlendMaskError::BoneIndexOutOfBounds {
                bone_index: root_bone_index,
                bone_count: self.hierarchy.bone_count(),
            });
        }
        self.subtree_weights_bps
            .insert(root_bone_index, weight_bps.min(MAX_WEIGHT_BPS));
        Ok(self)
    }

    pub fn set_subtree_weight_f32(
        &mut self,
        root_bone_index: usize,
        weight: f32,
    ) -> Result<&mut Self, AdditiveBlendMaskError> {
        self.set_subtree_weight_bps(root_bone_index, weight_f32_to_bps(weight))
    }

    pub fn set_subtree_bone_id_weight_bps(
        &mut self,
        root_bone_id: u64,
        weight_bps: u16,
    ) -> Result<&mut Self, AdditiveBlendMaskError> {
        let root_bone_index = self.hierarchy.index_of_bone_id(root_bone_id).ok_or(
            AdditiveBlendMaskError::UnknownBoneId {
                bone_id: root_bone_id,
            },
        )?;
        self.set_subtree_weight_bps(root_bone_index, weight_bps)
    }

    pub fn set_subtree_bone_id_weight_f32(
        &mut self,
        root_bone_id: u64,
        weight: f32,
    ) -> Result<&mut Self, AdditiveBlendMaskError> {
        self.set_subtree_bone_id_weight_bps(root_bone_id, weight_f32_to_bps(weight))
    }

    #[must_use]
    pub fn build(&self) -> HierarchicalBoneMask {
        let count = self.hierarchy.bone_count();
        let mut inherited: Vec<Option<u16>> = vec![None; count];
        let mut weights_bps: Vec<u16> = vec![self.default_weight_bps; count];

        for &bone_idx in self.hierarchy.topo_order() {
            let subtree_w = if let Some(&override_w) = self.subtree_weights_bps.get(&bone_idx) {
                Some(override_w)
            } else if let Some(parent_idx) = self.hierarchy.parents()[bone_idx] {
                inherited[parent_idx]
            } else {
                None
            };
            inherited[bone_idx] = subtree_w;

            weights_bps[bone_idx] =
                if let Some(&explicit_w) = self.explicit_weights_bps.get(&bone_idx) {
                    explicit_w
                } else if let Some(inherited_w) = subtree_w {
                    inherited_w
                } else {
                    self.default_weight_bps
                };
        }

        let bone_ids = self.hierarchy.bone_ids().to_vec();
        let mut id_to_index = BTreeMap::new();
        for (idx, &bone_id) in bone_ids.iter().enumerate() {
            id_to_index.insert(bone_id, idx);
        }

        HierarchicalBoneMask {
            weights_bps,
            bone_ids,
            id_to_index,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LayeredBlendOrderKey {
    pub priority: i32,
    pub layer_id: u64,
}

impl LayeredBlendOrderKey {
    #[must_use]
    pub const fn new(priority: i32, layer_id: u64) -> Self {
        Self { priority, layer_id }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct PoseBlendLayer {
    pub layer_id: u64,
    pub priority: i32,
    pub blend_mode: LayerBlendMode,
    pub weight_bps: u16,
    pub mask: Option<HierarchicalBoneMask>,
    pub pose: Vec<JointTransform>,
    pub reference_pose: Option<Vec<JointTransform>>,
}

impl PoseBlendLayer {
    #[must_use]
    pub fn new_override(
        layer_id: u64,
        priority: i32,
        weight_bps: u16,
        pose: Vec<JointTransform>,
    ) -> Self {
        Self {
            layer_id,
            priority,
            blend_mode: LayerBlendMode::Override,
            weight_bps: weight_bps.min(MAX_WEIGHT_BPS),
            mask: None,
            pose: pose.into_iter().map(sanitize_joint_transform).collect(),
            reference_pose: None,
        }
    }

    #[must_use]
    pub fn new_additive(
        layer_id: u64,
        priority: i32,
        weight_bps: u16,
        pose: Vec<JointTransform>,
        reference_pose: Option<Vec<JointTransform>>,
    ) -> Self {
        Self {
            layer_id,
            priority,
            blend_mode: LayerBlendMode::Additive,
            weight_bps: weight_bps.min(MAX_WEIGHT_BPS),
            mask: None,
            pose: pose.into_iter().map(sanitize_joint_transform).collect(),
            reference_pose: reference_pose
                .map(|r| r.into_iter().map(sanitize_joint_transform).collect()),
        }
    }

    #[must_use]
    pub fn with_weight_f32(mut self, weight: f32) -> Self {
        self.weight_bps = weight_f32_to_bps(weight);
        self
    }

    #[must_use]
    pub fn with_mask(mut self, mask: HierarchicalBoneMask) -> Self {
        self.mask = Some(mask);
        self
    }

    #[must_use]
    pub fn with_reference_pose(mut self, reference_pose: Vec<JointTransform>) -> Self {
        self.reference_pose = Some(
            reference_pose
                .into_iter()
                .map(sanitize_joint_transform)
                .collect(),
        );
        self
    }

    #[must_use]
    pub const fn order_key(&self) -> LayeredBlendOrderKey {
        LayeredBlendOrderKey::new(self.priority, self.layer_id)
    }

    fn sanitized(self) -> Self {
        Self {
            layer_id: self.layer_id,
            priority: self.priority,
            blend_mode: self.blend_mode,
            weight_bps: self.weight_bps.min(MAX_WEIGHT_BPS),
            mask: self.mask,
            pose: self
                .pose
                .into_iter()
                .map(sanitize_joint_transform)
                .collect(),
            reference_pose: self
                .reference_pose
                .map(|r| r.into_iter().map(sanitize_joint_transform).collect()),
        }
    }

    fn write_hash(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.layer_id);
        hasher.write_i32(self.priority);
        hasher.write_u32(match self.blend_mode {
            LayerBlendMode::Override => 0,
            LayerBlendMode::Additive => 1,
        });
        hasher.write_u32(u32::from(self.weight_bps.min(MAX_WEIGHT_BPS)));
        match &self.mask {
            Some(mask) => {
                hasher.write_bool(true);
                mask.write_hash(hasher);
            }
            None => {
                hasher.write_bool(false);
            }
        }
        hasher.write_u64(self.pose.len() as u64);
        for &jt in &self.pose {
            hash_joint_transform(hasher, jt);
        }
        match &self.reference_pose {
            Some(ref_pose) => {
                hasher.write_bool(true);
                hasher.write_u64(ref_pose.len() as u64);
                for &jt in ref_pose {
                    hash_joint_transform(hasher, jt);
                }
            }
            None => {
                hasher.write_bool(false);
            }
        }
    }

    fn push_bytes(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.layer_id.to_le_bytes());
        out.extend_from_slice(&self.priority.to_le_bytes());
        out.push(match self.blend_mode {
            LayerBlendMode::Override => 0,
            LayerBlendMode::Additive => 1,
        });
        out.extend_from_slice(&self.weight_bps.min(MAX_WEIGHT_BPS).to_le_bytes());
        match &self.mask {
            Some(mask) => {
                out.push(1);
                mask.push_bytes(out);
            }
            None => out.push(0),
        }
        out.extend_from_slice(&(self.pose.len() as u64).to_le_bytes());
        for &jt in &self.pose {
            push_joint_transform_bytes(out, jt);
        }
        match &self.reference_pose {
            Some(ref_pose) => {
                out.push(1);
                out.extend_from_slice(&(ref_pose.len() as u64).to_le_bytes());
                for &jt in ref_pose {
                    push_joint_transform_bytes(out, jt);
                }
            }
            None => out.push(0),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct LayeredPoseBlendOutput {
    pub pose: Vec<JointTransform>,
    pub pose_hash: [u8; 32],
    pub state_hash: [u8; 32],
    pub active_layer_count: usize,
    pub solve_count: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct LayeredPoseBlendSnapshot {
    pub version: u32,
    pub bone_count: usize,
    pub base_pose: Vec<JointTransform>,
    pub default_reference_pose: Vec<JointTransform>,
    pub layers: Vec<PoseBlendLayer>,
    pub last_solved_pose: Vec<JointTransform>,
    pub last_pose_hash: [u8; 32],
    pub solve_count: u64,
    pub state_hash: [u8; 32],
}

impl LayeredPoseBlendSnapshot {
    #[must_use]
    pub fn to_canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&self.version.to_le_bytes());
        out.extend_from_slice(&(self.bone_count as u64).to_le_bytes());
        out.extend_from_slice(&(self.base_pose.len() as u64).to_le_bytes());
        for &jt in &self.base_pose {
            push_joint_transform_bytes(&mut out, jt);
        }
        out.extend_from_slice(&(self.default_reference_pose.len() as u64).to_le_bytes());
        for &jt in &self.default_reference_pose {
            push_joint_transform_bytes(&mut out, jt);
        }
        out.extend_from_slice(&(self.layers.len() as u64).to_le_bytes());
        for layer in &self.layers {
            layer.push_bytes(&mut out);
        }
        out.extend_from_slice(&(self.last_solved_pose.len() as u64).to_le_bytes());
        for &jt in &self.last_solved_pose {
            push_joint_transform_bytes(&mut out, jt);
        }
        out.extend_from_slice(&self.last_pose_hash);
        out.extend_from_slice(&self.solve_count.to_le_bytes());
        out.extend_from_slice(&self.state_hash);
        out
    }

    #[must_use]
    pub fn blake3_hash(&self) -> [u8; 32] {
        let bytes = self.to_canonical_bytes();
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(&bytes);
        hasher.finalize()
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct LayeredPoseBlendSolver {
    bone_count: usize,
    base_pose: Vec<JointTransform>,
    default_reference_pose: Vec<JointTransform>,
    layers: BTreeMap<LayeredBlendOrderKey, PoseBlendLayer>,
    layer_id_to_key: BTreeMap<u64, LayeredBlendOrderKey>,
    last_solved_pose: Vec<JointTransform>,
    last_pose_hash: [u8; 32],
    solve_count: u64,
}

impl LayeredPoseBlendSolver {
    pub fn new(base_pose: Vec<JointTransform>) -> Result<Self, AdditiveBlendMaskError> {
        if base_pose.is_empty() {
            return Err(AdditiveBlendMaskError::EmptyBoneHierarchy);
        }
        let clean_base: Vec<JointTransform> = base_pose
            .into_iter()
            .map(sanitize_joint_transform)
            .collect();
        let bone_count = clean_base.len();
        let last_pose_hash = blake3_layered_pose_hash(&clean_base);
        Ok(Self {
            bone_count,
            default_reference_pose: clean_base.clone(),
            last_solved_pose: clean_base.clone(),
            base_pose: clean_base,
            layers: BTreeMap::new(),
            layer_id_to_key: BTreeMap::new(),
            last_pose_hash,
            solve_count: 0,
        })
    }

    pub fn from_skeleton(skeleton: &Skeleton) -> Result<Self, AdditiveBlendMaskError> {
        Self::new(skeleton.default_local_poses())
    }

    pub fn with_default_reference_pose(
        mut self,
        reference_pose: Vec<JointTransform>,
    ) -> Result<Self, AdditiveBlendMaskError> {
        self.set_default_reference_pose(reference_pose)?;
        Ok(self)
    }

    #[must_use]
    pub fn bone_count(&self) -> usize {
        self.bone_count
    }

    #[must_use]
    pub fn base_pose(&self) -> &[JointTransform] {
        &self.base_pose
    }

    #[must_use]
    pub fn default_reference_pose(&self) -> &[JointTransform] {
        &self.default_reference_pose
    }

    #[must_use]
    pub fn last_solved_pose(&self) -> &[JointTransform] {
        &self.last_solved_pose
    }

    #[must_use]
    pub fn last_pose_hash(&self) -> [u8; 32] {
        self.last_pose_hash
    }

    #[must_use]
    pub fn solve_count(&self) -> u64 {
        self.solve_count
    }

    #[must_use]
    pub fn layer_count(&self) -> usize {
        self.layers.len()
    }

    #[must_use]
    pub fn ordered_layer_keys(&self) -> Vec<LayeredBlendOrderKey> {
        self.layers.keys().copied().collect()
    }

    pub fn set_base_pose(
        &mut self,
        base_pose: Vec<JointTransform>,
    ) -> Result<(), AdditiveBlendMaskError> {
        if base_pose.len() != self.bone_count {
            return Err(AdditiveBlendMaskError::PoseLengthMismatch {
                expected: self.bone_count,
                actual: base_pose.len(),
            });
        }
        self.base_pose = base_pose
            .into_iter()
            .map(sanitize_joint_transform)
            .collect();
        Ok(())
    }

    pub fn set_default_reference_pose(
        &mut self,
        reference_pose: Vec<JointTransform>,
    ) -> Result<(), AdditiveBlendMaskError> {
        if reference_pose.len() != self.bone_count {
            return Err(AdditiveBlendMaskError::PoseLengthMismatch {
                expected: self.bone_count,
                actual: reference_pose.len(),
            });
        }
        self.default_reference_pose = reference_pose
            .into_iter()
            .map(sanitize_joint_transform)
            .collect();
        Ok(())
    }

    pub fn upsert_layer(&mut self, layer: PoseBlendLayer) -> Result<(), AdditiveBlendMaskError> {
        if layer.pose.len() != self.bone_count {
            return Err(AdditiveBlendMaskError::PoseLengthMismatch {
                expected: self.bone_count,
                actual: layer.pose.len(),
            });
        }
        if let Some(ref_pose) = &layer.reference_pose
            && ref_pose.len() != self.bone_count
        {
            return Err(AdditiveBlendMaskError::PoseLengthMismatch {
                expected: self.bone_count,
                actual: ref_pose.len(),
            });
        }
        if let Some(mask) = &layer.mask
            && mask.bone_count() != self.bone_count
        {
            return Err(AdditiveBlendMaskError::MaskLengthMismatch {
                expected: self.bone_count,
                actual: mask.bone_count(),
            });
        }

        let clean_layer = layer.sanitized();
        let new_key = clean_layer.order_key();
        if let Some(old_key) = self.layer_id_to_key.insert(clean_layer.layer_id, new_key)
            && old_key != new_key
        {
            self.layers.remove(&old_key);
        }
        self.layers.insert(new_key, clean_layer);
        Ok(())
    }

    pub fn remove_layer(&mut self, layer_id: u64) -> Option<PoseBlendLayer> {
        let key = self.layer_id_to_key.remove(&layer_id)?;
        self.layers.remove(&key)
    }

    pub fn set_layer_weight_bps(&mut self, layer_id: u64, weight_bps: u16) -> bool {
        let Some(&key) = self.layer_id_to_key.get(&layer_id) else {
            return false;
        };
        if let Some(layer) = self.layers.get_mut(&key) {
            layer.weight_bps = weight_bps.min(MAX_WEIGHT_BPS);
            true
        } else {
            false
        }
    }

    pub fn set_layer_weight_f32(&mut self, layer_id: u64, weight: f32) -> bool {
        self.set_layer_weight_bps(layer_id, weight_f32_to_bps(weight))
    }

    pub fn clear_layers(&mut self) {
        self.layers.clear();
        self.layer_id_to_key.clear();
    }

    pub fn reset(&mut self) {
        self.layers.clear();
        self.layer_id_to_key.clear();
        self.last_solved_pose.clone_from(&self.base_pose);
        self.last_pose_hash = blake3_layered_pose_hash(&self.last_solved_pose);
        self.solve_count = 0;
    }

    pub fn solve(&mut self) -> LayeredPoseBlendOutput {
        let mut acc: Vec<JointTransform> = self
            .base_pose
            .iter()
            .copied()
            .map(sanitize_joint_transform)
            .collect();
        let mut active_layer_count = 0usize;

        for layer in self.layers.values() {
            let layer_bps = layer.weight_bps.min(MAX_WEIGHT_BPS);
            if layer_bps == 0 {
                continue;
            }
            active_layer_count += 1;
            let layer_weight = weight_bps_to_f32(layer_bps);
            let ref_slice = layer
                .reference_pose
                .as_deref()
                .unwrap_or(&self.default_reference_pose);

            for (joint_idx, dst) in acc.iter_mut().enumerate() {
                let mask_bps = layer
                    .mask
                    .as_ref()
                    .map_or(MAX_WEIGHT_BPS, |m| m.weight_bps(joint_idx));
                if mask_bps == 0 {
                    continue;
                }
                let eff_w = sanitize_weight_f32(layer_weight * weight_bps_to_f32(mask_bps));
                if eff_w == 0.0 {
                    continue;
                }

                let src = sanitize_joint_transform(layer.pose[joint_idx]);
                match layer.blend_mode {
                    LayerBlendMode::Override => {
                        *dst = blend_override_joint(*dst, src, eff_w);
                    }
                    LayerBlendMode::Additive => {
                        let ref_jt = sanitize_joint_transform(ref_slice[joint_idx]);
                        *dst = blend_additive_joint(*dst, src, ref_jt, eff_w);
                    }
                }
            }
        }

        let pose_hash = blake3_layered_pose_hash(&acc);
        self.last_solved_pose.clone_from(&acc);
        self.last_pose_hash = pose_hash;
        self.solve_count = self.solve_count.saturating_add(1);
        let state_hash = self.blake3_state_hash();

        LayeredPoseBlendOutput {
            pose: acc,
            pose_hash,
            state_hash,
            active_layer_count,
            solve_count: self.solve_count,
        }
    }

    #[must_use]
    pub fn blake3_state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_u32(LAYERED_BLEND_SNAPSHOT_VERSION);
        hasher.write_u64(self.bone_count as u64);
        hasher.write_u64(self.base_pose.len() as u64);
        for &jt in &self.base_pose {
            hash_joint_transform(&mut hasher, jt);
        }
        hasher.write_u64(self.default_reference_pose.len() as u64);
        for &jt in &self.default_reference_pose {
            hash_joint_transform(&mut hasher, jt);
        }
        hasher.write_u64(self.layers.len() as u64);
        for layer in self.layers.values() {
            layer.write_hash(&mut hasher);
        }
        hasher.write_u64(self.last_solved_pose.len() as u64);
        for &jt in &self.last_solved_pose {
            hash_joint_transform(&mut hasher, jt);
        }
        hasher.write_bytes(&self.last_pose_hash);
        hasher.write_u64(self.solve_count);
        hasher.finalize()
    }

    #[must_use]
    pub fn capture_snapshot(&self) -> LayeredPoseBlendSnapshot {
        LayeredPoseBlendSnapshot {
            version: LAYERED_BLEND_SNAPSHOT_VERSION,
            bone_count: self.bone_count,
            base_pose: self.base_pose.clone(),
            default_reference_pose: self.default_reference_pose.clone(),
            layers: self.layers.values().cloned().collect(),
            last_solved_pose: self.last_solved_pose.clone(),
            last_pose_hash: self.last_pose_hash,
            solve_count: self.solve_count,
            state_hash: self.blake3_state_hash(),
        }
    }

    pub fn restore_snapshot(
        &mut self,
        snapshot: &LayeredPoseBlendSnapshot,
    ) -> Result<(), AdditiveBlendMaskError> {
        if snapshot.version != LAYERED_BLEND_SNAPSHOT_VERSION {
            return Err(AdditiveBlendMaskError::SnapshotVersionMismatch {
                expected: LAYERED_BLEND_SNAPSHOT_VERSION,
                actual: snapshot.version,
            });
        }
        if snapshot.bone_count != self.bone_count {
            return Err(AdditiveBlendMaskError::SnapshotBoneCountMismatch {
                expected: self.bone_count,
                actual: snapshot.bone_count,
            });
        }
        if snapshot.base_pose.len() != self.bone_count {
            return Err(AdditiveBlendMaskError::PoseLengthMismatch {
                expected: self.bone_count,
                actual: snapshot.base_pose.len(),
            });
        }
        if snapshot.default_reference_pose.len() != self.bone_count {
            return Err(AdditiveBlendMaskError::PoseLengthMismatch {
                expected: self.bone_count,
                actual: snapshot.default_reference_pose.len(),
            });
        }
        if snapshot.last_solved_pose.len() != self.bone_count {
            return Err(AdditiveBlendMaskError::PoseLengthMismatch {
                expected: self.bone_count,
                actual: snapshot.last_solved_pose.len(),
            });
        }

        let mut next_layers = BTreeMap::new();
        let mut next_id_to_key = BTreeMap::new();
        for layer in &snapshot.layers {
            if layer.pose.len() != self.bone_count {
                return Err(AdditiveBlendMaskError::PoseLengthMismatch {
                    expected: self.bone_count,
                    actual: layer.pose.len(),
                });
            }
            if let Some(ref_pose) = &layer.reference_pose
                && ref_pose.len() != self.bone_count
            {
                return Err(AdditiveBlendMaskError::PoseLengthMismatch {
                    expected: self.bone_count,
                    actual: ref_pose.len(),
                });
            }
            if let Some(mask) = &layer.mask
                && mask.bone_count() != self.bone_count
            {
                return Err(AdditiveBlendMaskError::MaskLengthMismatch {
                    expected: self.bone_count,
                    actual: mask.bone_count(),
                });
            }
            let clean = layer.clone().sanitized();
            let key = clean.order_key();
            if let Some(old_key) = next_id_to_key.insert(clean.layer_id, key)
                && old_key != key
            {
                next_layers.remove(&old_key);
            }
            next_layers.insert(key, clean);
        }

        self.base_pose = snapshot
            .base_pose
            .iter()
            .copied()
            .map(sanitize_joint_transform)
            .collect();
        self.default_reference_pose = snapshot
            .default_reference_pose
            .iter()
            .copied()
            .map(sanitize_joint_transform)
            .collect();
        self.layers = next_layers;
        self.layer_id_to_key = next_id_to_key;
        self.last_solved_pose = snapshot
            .last_solved_pose
            .iter()
            .copied()
            .map(sanitize_joint_transform)
            .collect();
        self.last_pose_hash = blake3_layered_pose_hash(&self.last_solved_pose);
        self.solve_count = snapshot.solve_count;
        Ok(())
    }
}

#[inline]
fn blend_override_joint(
    base: JointTransform,
    overlay: JointTransform,
    weight: f32,
) -> JointTransform {
    let aligned_overlay_r = align_quat_hemisphere(base.rotation, overlay.rotation);
    let translation = sanitize_vec3(
        base.translation.lerp(overlay.translation, weight),
        base.translation,
    );
    let rotation =
        canonicalize_hemisphere_quat(slerp_shortest_arc(base.rotation, aligned_overlay_r, weight));
    let scale = sanitize_vec3(base.scale.lerp(overlay.scale, weight), base.scale);
    JointTransform {
        translation,
        rotation,
        scale,
    }
}

#[inline]
fn blend_additive_joint(
    base: JointTransform,
    additive: JointTransform,
    reference: JointTransform,
    weight: f32,
) -> JointTransform {
    let delta_t = sanitize_vec3(additive.translation - reference.translation, Vec3::ZERO);
    let out_t = sanitize_vec3(base.translation + delta_t * weight, base.translation);

    let aligned_add_r = align_quat_hemisphere(reference.rotation, additive.rotation);
    let delta_r = canonicalize_hemisphere_quat(normalize_quat_safe(
        reference.rotation.conjugate() * aligned_add_r,
    ));
    let scaled_r = slerp_shortest_arc(Quat::IDENTITY, delta_r, weight);
    let out_r = canonicalize_hemisphere_quat(normalize_quat_safe(base.rotation * scaled_r));

    let delta_s = sanitize_vec3(additive.scale - reference.scale, Vec3::ZERO);
    let out_s = sanitize_vec3(base.scale + delta_s * weight, base.scale);

    JointTransform {
        translation: out_t,
        rotation: out_r,
        scale: out_s,
    }
}

#[cfg(test)]
mod tests {
    use glam::{Quat, Vec3};

    use super::{
        AdditiveBlendMaskError, BoneHierarchyTable, BoneMaskBuilder, HierarchicalBoneMask,
        LayeredPoseBlendSolver, MAX_WEIGHT_BPS, PoseBlendLayer, align_quat_hemisphere,
        canonicalize_hemisphere_quat, sanitize_weight_f32, stable_bone_id_from_name,
        weight_bps_to_f32, weight_f32_to_bps,
    };
    use crate::mixer::LayerBlendMode;
    use crate::skeleton::JointTransform;

    #[test]
    fn subtree_inheritance_handles_out_of_order_parent_table_and_overrides() {
        let parents = vec![Some(2), Some(0), None, Some(2)];
        let bone_ids = vec![103, 104, 100, 102];
        let hierarchy = BoneHierarchyTable::from_parents_and_ids(parents, bone_ids)
            .expect("valid acyclic hierarchy");
        assert_eq!(hierarchy.topo_order(), &[2, 0, 1, 3]);

        let mut builder = BoneMaskBuilder::new(hierarchy).with_default_weight_bps(1_000);
        builder
            .set_subtree_bone_id_weight_bps(103, 8_000)
            .expect("set subtree by bone_id");
        builder
            .set_bone_id_weight_bps(104, 4_000)
            .expect("override leaf by bone_id");
        let mask = builder.build();

        assert_eq!(mask.weight_bps(2), 1_000);
        assert_eq!(mask.weight_bps(3), 1_000);
        assert_eq!(mask.weight_bps(0), 8_000);
        assert_eq!(mask.weight_bps(1), 4_000);
        assert_eq!(mask.weight_bps_by_id(103), Some(8_000));
        assert_eq!(mask.weight_bps_by_id(104), Some(4_000));
    }

    #[test]
    fn cyclic_and_invalid_bone_hierarchies_are_rejected() {
        assert_eq!(
            BoneHierarchyTable::from_parents(Vec::new()),
            Err(AdditiveBlendMaskError::EmptyBoneHierarchy)
        );
        assert_eq!(
            BoneHierarchyTable::from_parents(vec![Some(0)]),
            Err(AdditiveBlendMaskError::SelfParentReference { bone_index: 0 })
        );
        assert_eq!(
            BoneHierarchyTable::from_parents(vec![None, Some(5)]),
            Err(AdditiveBlendMaskError::InvalidParentIndex {
                bone_index: 1,
                parent_index: 5,
                bone_count: 2,
            })
        );
        assert!(matches!(
            BoneHierarchyTable::from_parents(vec![None, Some(2), Some(1)]),
            Err(AdditiveBlendMaskError::CycleInBoneHierarchy { .. })
        ));
        assert!(matches!(
            BoneHierarchyTable::from_parents_and_ids(vec![None, Some(0)], vec![7, 7]),
            Err(AdditiveBlendMaskError::DuplicateBoneId {
                bone_id: 7,
                first_index: 0,
                duplicate_index: 1,
            })
        ));
    }

    #[test]
    fn non_finite_and_out_of_range_weights_are_sanitized() {
        assert_eq!(sanitize_weight_f32(f32::NAN), 0.0);
        assert_eq!(sanitize_weight_f32(f32::INFINITY), 0.0);
        assert_eq!(sanitize_weight_f32(f32::NEG_INFINITY), 0.0);
        assert_eq!(sanitize_weight_f32(-0.5), 0.0);
        assert_eq!(sanitize_weight_f32(2.5), 1.0);

        assert_eq!(weight_f32_to_bps(f32::NAN), 0);
        assert_eq!(weight_f32_to_bps(f32::INFINITY), 0);
        assert_eq!(weight_f32_to_bps(f32::NEG_INFINITY), 0);
        assert_eq!(weight_f32_to_bps(-1.0), 0);
        assert_eq!(weight_f32_to_bps(1.5), MAX_WEIGHT_BPS);
        assert_eq!(weight_f32_to_bps(0.5), 5_000);
        assert!((weight_bps_to_f32(5_000) - 0.5).abs() <= 1e-6);

        let dirty = HierarchicalBoneMask::from_weights_f32(&[
            f32::NAN,
            f32::INFINITY,
            f32::NEG_INFINITY,
            -3.0,
            0.25,
            3.0,
        ]);
        assert_eq!(dirty.weights_bps(), &[0, 0, 0, 0, 2_500, MAX_WEIGHT_BPS]);
    }

    #[test]
    fn quaternion_hemisphere_alignment_and_canonicalization_are_consistent() {
        let q = Quat::from_rotation_y(0.6);
        let q_neg = -q;
        assert_eq!(
            canonicalize_hemisphere_quat(q),
            canonicalize_hemisphere_quat(q_neg)
        );
        let aligned = align_quat_hemisphere(q, q_neg);
        assert!(q.dot(aligned) > 0.999);
        assert_ne!(
            stable_bone_id_from_name("spine_upper"),
            stable_bone_id_from_name("left_leg")
        );
    }

    #[test]
    fn layered_solver_order_independence_and_pie_reset() {
        let base = vec![
            JointTransform::from_trs(Vec3::new(0.0, 1.0, 0.0), Quat::IDENTITY, Vec3::ONE),
            JointTransform::from_trs(Vec3::new(0.0, 0.5, 0.0), Quat::IDENTITY, Vec3::ONE),
        ];
        let mut add_pose = base.clone();
        add_pose[1].translation += Vec3::new(0.4, 0.0, 0.0);
        add_pose[1].rotation = -Quat::from_rotation_y(0.4);

        let mut override_pose = base.clone();
        override_pose[1].translation = Vec3::new(1.0, 0.5, 0.0);
        override_pose[1].rotation = Quat::from_rotation_y(0.2);

        let layer_a = PoseBlendLayer::new_override(10, 1, 5_000, override_pose.clone());
        let layer_b = PoseBlendLayer::new_additive(20, 2, 5_000, add_pose.clone(), None);

        let mut solver_ab = LayeredPoseBlendSolver::new(base.clone()).expect("solver ab");
        solver_ab.upsert_layer(layer_a.clone()).expect("upsert a");
        solver_ab.upsert_layer(layer_b.clone()).expect("upsert b");
        let out_ab = solver_ab.solve();

        let mut solver_ba = LayeredPoseBlendSolver::new(base.clone()).expect("solver ba");
        solver_ba.upsert_layer(layer_b).expect("upsert b");
        solver_ba.upsert_layer(layer_a).expect("upsert a");
        let out_ba = solver_ba.solve();

        assert_eq!(out_ab.pose_hash, out_ba.pose_hash);
        assert_eq!(out_ab.state_hash, out_ba.state_hash);
        assert_eq!(out_ab.active_layer_count, 2);

        let snap = solver_ab.capture_snapshot();
        assert_eq!(snap.layers.len(), 2);
        assert_eq!(snap.layers[0].blend_mode, LayerBlendMode::Override);
        assert_eq!(snap.layers[1].blend_mode, LayerBlendMode::Additive);

        solver_ab.reset();
        assert_eq!(solver_ab.layer_count(), 0);
        assert_eq!(solver_ab.solve_count(), 0);
        assert_eq!(solver_ab.last_solved_pose(), base.as_slice());

        solver_ab.restore_snapshot(&snap).expect("restore snapshot");
        assert_eq!(solver_ab.blake3_state_hash(), snap.state_hash);
    }
}
