//! 基于 `gltf 1.4.1` 的纯 Rust glTF 2.0 骨骼层级、Inverse Bind Matrices 与动画通道导入器。

use std::collections::BTreeMap;

use glam::{Mat4, Quat, Vec3, Vec4};
use gltf::animation::Interpolation as GltfInterpolation;
use gltf::animation::util::ReadOutputs;

use crate::clip::{
    AnimationClip, CubicQuatKeyframe, CubicVec3Keyframe, Interpolation, JointChannel, QuatTrack,
    Vec3Track,
};
use crate::error::AnimationError;
use crate::skeleton::{Joint, JointTransform, Skeleton};

/// 从单个 glTF 2.0 资产导入的骨骼与动画剪辑集合。
#[derive(Debug, Clone, PartialEq)]
pub struct GltfAnimationAsset {
    /// 文档中解析出的全部骨骼（按 glTF `skins` 顺序）。
    pub skeletons: Vec<Skeleton>,
    /// 每个骨骼对应的动画剪辑列表（与 `skeletons` 下标一一对应）。
    pub clips_by_skeleton: Vec<Vec<AnimationClip>>,
}

impl GltfAnimationAsset {
    /// 返回首个骨骼（若存在）。
    #[must_use]
    pub fn primary_skeleton(&self) -> Option<&Skeleton> {
        self.skeletons.first()
    }

    /// 返回首个骨骼对应的全部动画剪辑切片。
    #[must_use]
    pub fn primary_clips(&self) -> &[AnimationClip] {
        self.clips_by_skeleton.first().map_or(&[], Vec::as_slice)
    }
}

/// 从内存字节切片（`.glb` 或内嵌 base64 缓冲区的 `.gltf`）纯 CPU 无头导入骨骼与动画。
pub fn load_gltf_bytes(bytes: &[u8]) -> Result<GltfAnimationAsset, AnimationError> {
    let (document, buffers, _images) =
        gltf::import_slice(bytes).map_err(|err| AnimationError::GltfParse(err.to_string()))?;
    load_gltf_with_buffers(&document, &buffers)
}

/// 从已解析的 `gltf::Document` 与缓冲区列表导入全部骨骼与动画剪辑。
pub fn load_gltf_with_buffers(
    document: &gltf::Document,
    buffers: &[gltf::buffer::Data],
) -> Result<GltfAnimationAsset, AnimationError> {
    let skin_count = document.skins().len();
    if skin_count == 0 {
        return Err(AnimationError::NoSkinsFound);
    }

    // 确定性构建 glTF 节点父子反查表（node_index -> parent_node_index）。
    let mut node_parent: BTreeMap<usize, usize> = BTreeMap::new();
    for node in document.nodes() {
        for child in node.children() {
            node_parent.insert(child.index(), node.index());
        }
    }

    let mut skeletons = Vec::with_capacity(skin_count);
    let mut clips_by_skeleton = Vec::with_capacity(skin_count);

    for skin in document.skins() {
        let joint_nodes: Vec<gltf::Node<'_>> = skin.joints().collect();
        let joint_count = joint_nodes.len();
        if joint_count == 0 {
            return Err(AnimationError::EmptySkeleton);
        }

        let mut node_to_joint: BTreeMap<usize, usize> = BTreeMap::new();
        for (joint_idx, node) in joint_nodes.iter().enumerate() {
            node_to_joint.insert(node.index(), joint_idx);
        }

        // 读取 Inverse Bind Matrices；依据 glTF 2.0 规范，若未提供访问器则默认全为单位矩阵。
        let skin_reader = skin.reader(|buffer| buffers.get(buffer.index()).map(|d| d.0.as_slice()));
        let ibms: Vec<Mat4> = match skin_reader.read_inverse_bind_matrices() {
            Some(iter) => iter.map(|raw| Mat4::from_cols_array_2d(&raw)).collect(),
            None => vec![Mat4::IDENTITY; joint_count],
        };
        if ibms.len() != joint_count {
            return Err(AnimationError::InverseBindMatrixCountMismatch {
                joints: joint_count,
                matrices: ibms.len(),
            });
        }

        let mut joints = Vec::with_capacity(joint_count);
        for (joint_idx, node) in joint_nodes.iter().enumerate() {
            let parent_joint = find_parent_joint(node.index(), &node_parent, &node_to_joint);
            let (t, r, s) = node.transform().decomposed();
            let default_local = JointTransform::from_trs(
                Vec3::from_array(t),
                Quat::from_array(r),
                Vec3::from_array(s),
            );
            let name = node
                .name()
                .map(str::to_string)
                .unwrap_or_else(|| format!("joint_{joint_idx}"));
            joints.push(Joint::new(
                name,
                parent_joint,
                default_local,
                ibms[joint_idx],
            ));
        }

        let skeleton = Skeleton::new(joints)?;
        let clips = parse_animations_for_skin(document, buffers, &node_to_joint)?;
        skeletons.push(skeleton);
        clips_by_skeleton.push(clips);
    }

    Ok(GltfAnimationAsset {
        skeletons,
        clips_by_skeleton,
    })
}

/// 沿 glTF 场景节点父链向上查找最近的蒙皮父关节索引。
fn find_parent_joint(
    node_index: usize,
    node_parent: &BTreeMap<usize, usize>,
    node_to_joint: &BTreeMap<usize, usize>,
) -> Option<usize> {
    let mut cursor = node_parent.get(&node_index).copied();
    while let Some(parent_node) = cursor {
        if let Some(&parent_joint) = node_to_joint.get(&parent_node) {
            return Some(parent_joint);
        }
        cursor = node_parent.get(&parent_node).copied();
    }
    None
}

/// 解析目标蒙皮关联的所有动画剪辑与通道。
fn parse_animations_for_skin(
    document: &gltf::Document,
    buffers: &[gltf::buffer::Data],
    node_to_joint: &BTreeMap<usize, usize>,
) -> Result<Vec<AnimationClip>, AnimationError> {
    let mut clips = Vec::new();
    for (anim_idx, anim) in document.animations().enumerate() {
        let mut channels: BTreeMap<usize, JointChannel> = BTreeMap::new();
        let mut max_duration = 0.0_f32;

        for channel in anim.channels() {
            let target_node = channel.target().node().index();
            let Some(&joint_idx) = node_to_joint.get(&target_node) else {
                continue;
            };

            let reader =
                channel.reader(|buffer| buffers.get(buffer.index()).map(|d| d.0.as_slice()));
            let Some(inputs_iter) = reader.read_inputs() else {
                return Err(AnimationError::InvalidAccessor {
                    reason: "animation sampler is missing input timestamps".to_string(),
                });
            };
            let times: Vec<f32> = inputs_iter.collect();
            if times.is_empty() {
                continue;
            }
            if let Some(&last_t) = times.last() {
                max_duration = max_duration.max(last_t);
            }

            let interpolation = match channel.sampler().interpolation() {
                GltfInterpolation::Step => Interpolation::Step,
                GltfInterpolation::Linear => Interpolation::Linear,
                GltfInterpolation::CubicSpline => Interpolation::CubicSpline,
            };

            let Some(outputs) = reader.read_outputs() else {
                return Err(AnimationError::InvalidAccessor {
                    reason: "animation sampler is missing output values".to_string(),
                });
            };

            let entry = channels
                .entry(joint_idx)
                .or_insert_with(|| JointChannel::new(joint_idx));

            match outputs {
                ReadOutputs::Translations(iter) => {
                    let raw: Vec<Vec3> = iter.map(Vec3::from_array).collect();
                    entry.translation = Some(build_vec3_track(times, raw, interpolation)?);
                }
                ReadOutputs::Scales(iter) => {
                    let raw: Vec<Vec3> = iter.map(Vec3::from_array).collect();
                    entry.scale = Some(build_vec3_track(times, raw, interpolation)?);
                }
                ReadOutputs::Rotations(rotations) => {
                    let raw: Vec<Vec4> = rotations.into_f32().map(Vec4::from_array).collect();
                    entry.rotation = Some(build_quat_track(times, raw, interpolation)?);
                }
                ReadOutputs::MorphTargetWeights(_) => {}
            }
        }

        let name = anim
            .name()
            .map(str::to_string)
            .unwrap_or_else(|| format!("clip_{anim_idx}"));
        clips.push(AnimationClip::new(name, max_duration, channels)?);
    }
    Ok(clips)
}

/// 根据插值模式将原始 `Vec3` 数组封装为 `Vec3Track`。
fn build_vec3_track(
    times: Vec<f32>,
    raw: Vec<Vec3>,
    interpolation: Interpolation,
) -> Result<Vec3Track, AnimationError> {
    match interpolation {
        Interpolation::Step | Interpolation::Linear => {
            Vec3Track::new_linear_or_step(times, raw, interpolation)
        }
        Interpolation::CubicSpline => {
            if raw.len() != times.len() * 3 {
                return Err(AnimationError::InvalidAccessor {
                    reason: format!(
                        "CUBICSPLINE Vec3 output count {} does not equal 3 * keyframe count {}",
                        raw.len(),
                        times.len()
                    ),
                });
            }
            let mut keyframes = Vec::with_capacity(times.len());
            for chunk in raw.as_chunks::<3>().0 {
                keyframes.push(CubicVec3Keyframe {
                    in_tangent: chunk[0],
                    value: chunk[1],
                    out_tangent: chunk[2],
                });
            }
            Vec3Track::new_cubic_spline(times, keyframes)
        }
    }
}

/// 根据插值模式将原始 `Vec4` 数组封装为 `QuatTrack`。
fn build_quat_track(
    times: Vec<f32>,
    raw: Vec<Vec4>,
    interpolation: Interpolation,
) -> Result<QuatTrack, AnimationError> {
    match interpolation {
        Interpolation::Step | Interpolation::Linear => {
            let quats = raw.into_iter().map(Quat::from_vec4).collect();
            QuatTrack::new_linear_or_step(times, quats, interpolation)
        }
        Interpolation::CubicSpline => {
            if raw.len() != times.len() * 3 {
                return Err(AnimationError::InvalidAccessor {
                    reason: format!(
                        "CUBICSPLINE Quat output count {} does not equal 3 * keyframe count {}",
                        raw.len(),
                        times.len()
                    ),
                });
            }
            let mut keyframes = Vec::with_capacity(times.len());
            for chunk in raw.as_chunks::<3>().0 {
                keyframes.push(CubicQuatKeyframe {
                    in_tangent: chunk[0],
                    value: chunk[1],
                    out_tangent: chunk[2],
                });
            }
            QuatTrack::new_cubic_spline(times, keyframes)
        }
    }
}

#[cfg(test)]
mod tests {
    use glam::{Mat4, Quat, Vec3};

    use crate::clip::Interpolation;
    use crate::pose::SkeletonPose;

    use super::load_gltf_bytes;

    /// 将字节数组打包为标准 GLB 2.0 二进制流（100% 纯内存，零磁盘 I/O）。
    fn pack_glb(json_str: &str, bin_data: &[u8]) -> Vec<u8> {
        let mut json_bytes = json_str.as_bytes().to_vec();
        while !json_bytes.len().is_multiple_of(4) {
            json_bytes.push(b' ');
        }
        let mut bin_bytes = bin_data.to_vec();
        while !bin_bytes.len().is_multiple_of(4) {
            bin_bytes.push(0);
        }

        let total_len = 12 + 8 + json_bytes.len() + 8 + bin_bytes.len();
        let mut glb = Vec::with_capacity(total_len);
        // GLB Header: magic("glTF"), version(2), length
        glb.extend_from_slice(&0x4654_6C67_u32.to_le_bytes());
        glb.extend_from_slice(&2_u32.to_le_bytes());
        glb.extend_from_slice(&(total_len as u32).to_le_bytes());
        // JSON Chunk
        glb.extend_from_slice(&(json_bytes.len() as u32).to_le_bytes());
        glb.extend_from_slice(&0x4E4F_534A_u32.to_le_bytes());
        glb.extend_from_slice(&json_bytes);
        // BIN Chunk
        glb.extend_from_slice(&(bin_bytes.len() as u32).to_le_bytes());
        glb.extend_from_slice(&0x004E_4942_u32.to_le_bytes());
        glb.extend_from_slice(&bin_bytes);
        glb
    }

    #[test]
    fn loads_glb_skeleton_ibms_and_cubic_spline_animation() {
        let root_bind = Mat4::from_translation(Vec3::new(0.0, 1.0, 0.0));
        let child_bind = root_bind * Mat4::from_translation(Vec3::new(0.0, 2.0, 0.0));
        let ibm0 = root_bind.inverse();
        let ibm1 = child_bind.inverse();

        let mut bin = Vec::new();
        // Accessor 0: 2 IBMs (32 floats = 128 bytes)
        for v in ibm0.to_cols_array() {
            bin.extend_from_slice(&v.to_le_bytes());
        }
        for v in ibm1.to_cols_array() {
            bin.extend_from_slice(&v.to_le_bytes());
        }
        // Accessor 1: 2 timestamps [0.0, 2.0] (8 bytes, offset 128)
        let times_offset = bin.len();
        for t in [0.0_f32, 2.0_f32] {
            bin.extend_from_slice(&t.to_le_bytes());
        }
        // Accessor 2: CUBICSPLINE Vec3 translations for child (6 Vec3 = 72 bytes, offset 136)
        // k0: in=(0,0,0), val=(0,2,0), out=(0,4,0)
        // k1: in=(0,-4,0), val=(4,2,0), out=(0,0,0)
        let trans_offset = bin.len();
        let cubic_vals: [[f32; 3]; 6] = [
            [0.0, 0.0, 0.0],
            [0.0, 2.0, 0.0],
            [0.0, 4.0, 0.0],
            [0.0, -4.0, 0.0],
            [4.0, 2.0, 0.0],
            [0.0, 0.0, 0.0],
        ];
        for v in cubic_vals {
            for c in v {
                bin.extend_from_slice(&c.to_le_bytes());
            }
        }
        // Accessor 3: LINEAR Quat rotations for root with negative dot product (offset 208)
        let rot_offset = bin.len();
        let q0 = Quat::from_rotation_y(0.1);
        let q1 = -Quat::from_rotation_y(0.5);
        for c in q0.to_array() {
            bin.extend_from_slice(&c.to_le_bytes());
        }
        for c in q1.to_array() {
            bin.extend_from_slice(&c.to_le_bytes());
        }

        let json = format!(
            r#"{{
              "asset": {{ "version": "2.0" }},
              "buffers": [{{ "byteLength": {} }}],
              "bufferViews": [
                {{ "buffer": 0, "byteOffset": 0, "byteLength": 128 }},
                {{ "buffer": 0, "byteOffset": {}, "byteLength": 8 }},
                {{ "buffer": 0, "byteOffset": {}, "byteLength": 72 }},
                {{ "buffer": 0, "byteOffset": {}, "byteLength": 32 }}
              ],
              "accessors": [
                {{ "bufferView": 0, "componentType": 5126, "count": 2, "type": "MAT4" }},
                {{ "bufferView": 1, "componentType": 5126, "count": 2, "type": "SCALAR", "min": [0.0], "max": [2.0] }},
                {{ "bufferView": 2, "componentType": 5126, "count": 6, "type": "VEC3" }},
                {{ "bufferView": 3, "componentType": 5126, "count": 2, "type": "VEC4" }}
              ],
              "nodes": [
                {{ "name": "hips", "translation": [0.0, 1.0, 0.0], "children": [1] }},
                {{ "name": "spine", "translation": [0.0, 2.0, 0.0], "scale": [1.0, 2.0, 1.0] }}
              ],
              "skins": [
                {{ "inverseBindMatrices": 0, "joints": [0, 1] }}
              ],
              "animations": [
                {{
                  "name": "walk",
                  "samplers": [
                    {{ "input": 1, "interpolation": "CUBICSPLINE", "output": 2 }},
                    {{ "input": 1, "interpolation": "LINEAR", "output": 3 }}
                  ],
                  "channels": [
                    {{ "sampler": 0, "target": {{ "node": 1, "path": "translation" }} }},
                    {{ "sampler": 1, "target": {{ "node": 0, "path": "rotation" }} }}
                  ]
                }}
              ]
            }}"#,
            bin.len(),
            times_offset,
            trans_offset,
            rot_offset
        );

        let glb = pack_glb(&json, &bin);
        let asset = match load_gltf_bytes(&glb) {
            Ok(a) => a,
            Err(err) => panic!("expected valid GLB asset: {err}"),
        };

        let skeleton = match asset.primary_skeleton() {
            Some(s) => s,
            None => panic!("expected primary skeleton"),
        };
        assert_eq!(skeleton.joint_count(), 2);
        assert_eq!(skeleton.joint_index("hips"), Some(0));
        assert_eq!(skeleton.joint_index("spine"), Some(1));
        assert_eq!(skeleton.joint(1).and_then(|j| j.parent), Some(0));

        // 静止 bind pose 下，hips 蒙皮矩阵必须为单位矩阵（IBM 防重乘）。
        let pose = SkeletonPose::from_skeleton(skeleton);
        let hips_err = (pose.skin_matrices()[0] - Mat4::IDENTITY)
            .to_cols_array()
            .into_iter()
            .map(f32::abs)
            .fold(0.0_f32, f32::max);
        assert!(hips_err <= 1e-5);

        // 校验导入的 CUBICSPLINE 与 LINEAR 轨道在中点 t = 1.0 (dt = 2.0, s = 0.5) 的采样值。
        let clip = &asset.primary_clips()[0];
        assert_eq!(clip.name, "walk");
        assert!((clip.duration - 2.0).abs() < 1e-5);
        assert_eq!(
            clip.channels
                .get(&1)
                .and_then(|c| c.translation.as_ref())
                .map(crate::clip::Vec3Track::interpolation),
            Some(Interpolation::CubicSpline)
        );

        let sampled = clip.sample(skeleton, 1.0, false);
        // spine y = 2.0 + 4.0 * (2.0 * 0.125) + (-4.0) * (2.0 * -0.125) = 2.0 + 1.0 + 1.0 = 4.0。
        assert!((sampled[1].translation - Vec3::new(2.0, 4.0, 0.0)).length() < 1e-5);
        // spine 缺少 scale 通道，必须回退节点默认 scale (1, 2, 1)。
        assert!((sampled[1].scale - Vec3::new(1.0, 2.0, 1.0)).length() < 1e-5);
        // hips 旋转在负点积下走最短弧至 y=0.3。
        let expected_rot = Quat::from_rotation_y(0.3);
        assert!((sampled[0].rotation.dot(expected_rot).abs() - 1.0).abs() < 1e-5);
    }
}
