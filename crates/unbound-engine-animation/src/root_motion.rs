//! Root Motion 确定性局部增量提取（含循环回绕差分）与根骨骼位移/偏航归零。

use std::f32::consts::{PI, TAU};

use glam::{EulerRot, Quat, Vec3};

use crate::clip::AnimationClip;
use crate::skeleton::{JointTransform, Skeleton, normalize_quat_safe};

/// 单固定步长提取出的局部空间 Root Motion 增量（可直接旋至世界系喂给 KCC）。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RootMotionDelta {
    /// 单帧局部空间平移增量（米）。
    pub delta_translation: Vec3,
    /// 单帧局部空间绕 Y 轴偏航角增量（弧度）。
    pub delta_yaw: f32,
    /// 与 `delta_yaw` 对应的单位局部旋转增量四元数。
    pub delta_rotation: Quat,
}

impl RootMotionDelta {
    /// 零增量常量。
    pub const ZERO: Self = Self {
        delta_translation: Vec3::ZERO,
        delta_yaw: 0.0,
        delta_rotation: Quat::IDENTITY,
    };

    /// 由局部平移增量与偏航角增量构造确定性 Root Motion 载荷。
    #[must_use]
    pub fn new(delta_translation: Vec3, delta_yaw: f32) -> Self {
        let safe_translation = if delta_translation.is_finite() {
            delta_translation
        } else {
            Vec3::ZERO
        };
        let safe_yaw = if delta_yaw.is_finite() {
            delta_yaw
        } else {
            0.0
        };
        Self {
            delta_translation: safe_translation,
            delta_yaw: safe_yaw,
            delta_rotation: normalize_quat_safe(Quat::from_rotation_y(safe_yaw)),
        }
    }

    /// 判断位移与偏航增量是否均近似为零。
    #[must_use]
    pub fn is_zero(&self) -> bool {
        self.delta_translation.length_squared() <= 1e-12 && self.delta_yaw.abs() <= 1e-6
    }

    /// 按归一化权重缩放局部增量（用于多槽交叉淡入淡出融合）。
    #[must_use]
    pub fn scaled(self, weight: f32) -> Self {
        if !weight.is_finite() || weight <= 0.0 {
            return Self::ZERO;
        }
        Self::new(self.delta_translation * weight, self.delta_yaw * weight)
    }

    /// 累加另一段 Root Motion 增量。
    pub fn accumulate(&mut self, other: Self) {
        let next_translation = self.delta_translation + other.delta_translation;
        let next_yaw = self.delta_yaw + other.delta_yaw;
        *self = Self::new(next_translation, next_yaw);
    }

    /// 在两份 Root Motion 增量间按系数 `weight ∈ [0, 1]` 线性融合。
    #[must_use]
    pub fn lerp(self, other: Self, weight: f32) -> Self {
        let t = weight.clamp(0.0, 1.0);
        Self::new(
            self.delta_translation.lerp(other.delta_translation, t),
            self.delta_yaw + (other.delta_yaw - self.delta_yaw) * t,
        )
    }

    /// 将局部平移增量按实体世界旋转转换为世界空间位移（可直接作为 KCC `desired_translation`）。
    #[must_use]
    pub fn to_world_translation(&self, entity_rotation: Quat) -> Vec3 {
        normalize_quat_safe(entity_rotation) * self.delta_translation
    }

    /// 将局部平移增量转换为世界空间水平面（XZ）位移，垂直分量清零。
    #[must_use]
    pub fn to_world_horizontal_translation(&self, entity_rotation: Quat) -> Vec3 {
        let world = self.to_world_translation(entity_rotation);
        Vec3::new(world.x, 0.0, world.z)
    }
}

impl Default for RootMotionDelta {
    fn default() -> Self {
        Self::ZERO
    }
}

/// Root Motion 提取与根骨骼归零配置。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RootMotionConfig {
    /// 根骨骼在 `Skeleton::joints` 中的关节索引（通常为 `0`）。
    pub root_joint_index: usize,
    /// 是否提取并归零水平面（XZ）根位移（默认开启）。
    pub extract_translation_xz: bool,
    /// 是否提取并归零垂直轴（Y）根位移（默认关闭，保留本地重心起伏）。
    pub extract_translation_y: bool,
    /// 是否提取并归零根骨骼绕 Y 轴偏航角（默认开启）。
    pub extract_yaw: bool,
}

impl RootMotionConfig {
    /// 构造默认配置：提取水平 XZ 位移与 Y 轴偏航，保留垂直 Y 轴起伏。
    #[must_use]
    pub const fn new(root_joint_index: usize) -> Self {
        Self {
            root_joint_index,
            extract_translation_xz: true,
            extract_translation_y: false,
            extract_yaw: true,
        }
    }

    /// 配置是否提取并归零水平 XZ 根位移。
    #[must_use]
    pub const fn with_extract_translation_xz(mut self, enabled: bool) -> Self {
        self.extract_translation_xz = enabled;
        self
    }

    /// 配置是否提取并归零垂直 Y 根位移。
    #[must_use]
    pub const fn with_extract_translation_y(mut self, enabled: bool) -> Self {
        self.extract_translation_y = enabled;
        self
    }

    /// 配置是否提取并归零绕 Y 轴偏航角。
    #[must_use]
    pub const fn with_extract_yaw(mut self, enabled: bool) -> Self {
        self.extract_yaw = enabled;
        self
    }
}

/// 将任意弧度角规范化到 `(-PI, PI]`，避免跨 `±PI` 跳变。
#[must_use]
pub fn wrap_angle_radians(angle: f32) -> f32 {
    if !angle.is_finite() {
        return 0.0;
    }
    let mut wrapped = (angle + PI).rem_euclid(TAU) - PI;
    if wrapped <= -PI {
        wrapped += TAU;
    }
    wrapped
}

/// 从局部旋转四元数中确定性提取绕 Y 轴偏航角（弧度）。
#[must_use]
pub fn extract_yaw_radians(rotation: Quat) -> f32 {
    let (yaw, _, _) = normalize_quat_safe(rotation).to_euler(EulerRot::YXZ);
    wrap_angle_radians(yaw)
}

/// 按配置过滤局部平移与偏航增量。
fn apply_config_mask(
    delta_translation: Vec3,
    delta_yaw: f32,
    config: RootMotionConfig,
) -> RootMotionDelta {
    let filtered_translation = Vec3::new(
        if config.extract_translation_xz {
            delta_translation.x
        } else {
            0.0
        },
        if config.extract_translation_y {
            delta_translation.y
        } else {
            0.0
        },
        if config.extract_translation_xz {
            delta_translation.z
        } else {
            0.0
        },
    );
    let filtered_yaw = if config.extract_yaw { delta_yaw } else { 0.0 };
    RootMotionDelta::new(filtered_translation, filtered_yaw)
}

/// 计算单剪辑在时间步 `[prev_time, prev_time + dt * speed]` 内的确定性局部 Root Motion 增量。
///
/// 当处于循环模式并跨越剪辑周期边界时，严格按 `(duration - prev) + cur`（含多周期整圈累加）
/// 执行分段差分，确保循环回绕瞬间零首尾跳变。
#[must_use]
pub fn extract_clip_root_motion(
    clip: &AnimationClip,
    skeleton: &Skeleton,
    config: RootMotionConfig,
    prev_time: f32,
    dt: f32,
    speed: f32,
    looping: bool,
) -> RootMotionDelta {
    if clip.duration <= 0.0
        || !dt.is_finite()
        || dt <= 0.0
        || !speed.is_finite()
        || speed == 0.0
        || !prev_time.is_finite()
        || config.root_joint_index >= skeleton.joint_count()
    {
        return RootMotionDelta::ZERO;
    }

    let duration = clip.duration;
    let clamped_prev = prev_time.clamp(0.0, duration);
    let raw_next = clamped_prev + dt * speed;
    let joint_idx = config.root_joint_index;

    let sample = |t: f32| clip.sample_joint_clamped(skeleton, joint_idx, t);

    if looping && raw_next >= duration && speed > 0.0 {
        let full_loops = (raw_next / duration).floor().max(1.0) as u32;
        let snap_eps = 1e-5_f32 * duration.max(1.0);
        let rem = raw_next.rem_euclid(duration);
        let cur_t =
            if (dt * speed) > snap_eps * 2.0 && (rem <= snap_eps || (duration - rem) <= snap_eps) {
                0.0
            } else {
                rem
            };

        let p_prev = sample(clamped_prev);
        let p_start = sample(0.0);
        let p_end = sample(duration);
        let p_cur = sample(cur_t);

        let middle_cycles = full_loops.saturating_sub(1) as f32;
        let seg1_t = p_end.translation - p_prev.translation;
        let cycle_t = p_end.translation - p_start.translation;
        let seg2_t = p_cur.translation - p_start.translation;
        let delta_t = seg1_t + cycle_t * middle_cycles + seg2_t;

        let yaw_prev = extract_yaw_radians(p_prev.rotation);
        let yaw_start = extract_yaw_radians(p_start.rotation);
        let yaw_end = extract_yaw_radians(p_end.rotation);
        let yaw_cur = extract_yaw_radians(p_cur.rotation);

        let seg1_yaw = wrap_angle_radians(yaw_end - yaw_prev);
        let cycle_yaw = wrap_angle_radians(yaw_end - yaw_start);
        let seg2_yaw = wrap_angle_radians(yaw_cur - yaw_start);
        let delta_yaw = seg1_yaw + cycle_yaw * middle_cycles + seg2_yaw;

        return apply_config_mask(delta_t, delta_yaw, config);
    }

    if looping && raw_next < 0.0 && speed < 0.0 {
        let wraps = ((-raw_next) / duration).floor() as u32 + 1;
        let cur_t = raw_next.rem_euclid(duration);

        let p_prev = sample(clamped_prev);
        let p_start = sample(0.0);
        let p_end = sample(duration);
        let p_cur = sample(cur_t);

        let middle_cycles = wraps.saturating_sub(1) as f32;
        let seg1_t = p_start.translation - p_prev.translation;
        let cycle_t = p_start.translation - p_end.translation;
        let seg2_t = p_cur.translation - p_end.translation;
        let delta_t = seg1_t + cycle_t * middle_cycles + seg2_t;

        let yaw_prev = extract_yaw_radians(p_prev.rotation);
        let yaw_start = extract_yaw_radians(p_start.rotation);
        let yaw_end = extract_yaw_radians(p_end.rotation);
        let yaw_cur = extract_yaw_radians(p_cur.rotation);

        let seg1_yaw = wrap_angle_radians(yaw_start - yaw_prev);
        let cycle_yaw = wrap_angle_radians(yaw_start - yaw_end);
        let seg2_yaw = wrap_angle_radians(yaw_cur - yaw_end);
        let delta_yaw = seg1_yaw + cycle_yaw * middle_cycles + seg2_yaw;

        return apply_config_mask(delta_t, delta_yaw, config);
    }

    let next_t = raw_next.clamp(0.0, duration);
    let p_prev = sample(clamped_prev);
    let p_next = sample(next_t);
    let delta_t = p_next.translation - p_prev.translation;
    let delta_yaw = wrap_angle_radians(
        extract_yaw_radians(p_next.rotation) - extract_yaw_radians(p_prev.rotation),
    );
    apply_config_mask(delta_t, delta_yaw, config)
}

/// 将已提取的 Root Motion 分量从模型根骨骼局部姿态中归零（回退至骨骼默认局部 TRS 对应分量），
/// 防止骨骼位移与外部 KCC 世界位移双重叠加。
pub fn strip_root_motion_from_pose(
    local_poses: &mut [JointTransform],
    skeleton: &Skeleton,
    config: RootMotionConfig,
) {
    let Some(root_pose) = local_poses.get_mut(config.root_joint_index) else {
        return;
    };
    let default_local = skeleton
        .joint(config.root_joint_index)
        .map_or(JointTransform::IDENTITY, |joint| joint.default_local);

    if config.extract_translation_xz {
        root_pose.translation.x = default_local.translation.x;
        root_pose.translation.z = default_local.translation.z;
    }
    if config.extract_translation_y {
        root_pose.translation.y = default_local.translation.y;
    }
    if config.extract_yaw {
        let cur_yaw = extract_yaw_radians(root_pose.rotation);
        let def_yaw = extract_yaw_radians(default_local.rotation);
        let undo_yaw = Quat::from_rotation_y(def_yaw - cur_yaw);
        root_pose.rotation = normalize_quat_safe(undo_yaw * root_pose.rotation);
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use glam::{Mat4, Quat, Vec3};

    use crate::clip::{AnimationClip, Interpolation, JointChannel, QuatTrack, Vec3Track};
    use crate::skeleton::{Joint, JointTransform, Skeleton};

    use super::{
        RootMotionConfig, RootMotionDelta, extract_clip_root_motion, extract_yaw_radians,
        strip_root_motion_from_pose,
    };

    fn build_root_skeleton() -> Skeleton {
        let default_root =
            JointTransform::from_trs(Vec3::new(0.0, 1.0, 0.0), Quat::IDENTITY, Vec3::ONE);
        match Skeleton::new(vec![Joint::new("root", None, default_root, Mat4::IDENTITY)]) {
            Ok(s) => s,
            Err(err) => panic!("expected valid root skeleton: {err}"),
        }
    }

    #[test]
    fn wrap_around_root_motion_produces_constant_delta_without_seam_jump() {
        let skeleton = build_root_skeleton();
        // 1.0s 内根骨骼沿 +Z 匀速前进 2.0m，同时绕 Y 轴匀速旋转 1.0 rad。
        let t_track = match Vec3Track::new_linear_or_step(
            vec![0.0, 1.0],
            vec![Vec3::new(0.0, 1.0, 0.0), Vec3::new(0.0, 1.2, 2.0)],
            Interpolation::Linear,
        ) {
            Ok(t) => t,
            Err(err) => panic!("expected valid translation track: {err}"),
        };
        let r_track = match QuatTrack::new_linear_or_step(
            vec![0.0, 0.5, 1.0],
            vec![
                Quat::from_rotation_y(0.0),
                Quat::from_rotation_y(0.5),
                Quat::from_rotation_y(1.0),
            ],
            Interpolation::Linear,
        ) {
            Ok(r) => r,
            Err(err) => panic!("expected valid rotation track: {err}"),
        };

        let mut ch = JointChannel::new(0);
        ch.translation = Some(t_track);
        ch.rotation = Some(r_track);
        let mut channels = BTreeMap::new();
        channels.insert(0, ch);
        let clip = match AnimationClip::new("walk_rm", 1.0, channels) {
            Ok(c) => c,
            Err(err) => panic!("expected valid clip: {err}"),
        };

        let cfg = RootMotionConfig::new(0);
        // 跨越 0.9s -> 0.1s 接缝（dt = 0.2s），期望 delta_z = 0.4m, delta_yaw = 0.2 rad, delta_y = 0.0。
        let seam_delta = extract_clip_root_motion(&clip, &skeleton, cfg, 0.9, 0.2, 1.0, true);
        assert!((seam_delta.delta_translation - Vec3::new(0.0, 0.0, 0.4)).length() < 1e-5);
        assert!((seam_delta.delta_yaw - 0.2).abs() < 1e-5);

        // 与非接缝段 0.2s -> 0.4s 增量严格一致。
        let mid_delta = extract_clip_root_motion(&clip, &skeleton, cfg, 0.2, 0.2, 1.0, true);
        assert!((seam_delta.delta_translation - mid_delta.delta_translation).length() < 1e-5);
        assert!((seam_delta.delta_yaw - mid_delta.delta_yaw).abs() < 1e-5);

        // 旋至世界系（实体面朝 +X，即绕 Y 旋转 +90°）时，局部 +Z 应转为世界 +X。
        let world_delta = seam_delta
            .to_world_horizontal_translation(Quat::from_rotation_y(std::f32::consts::FRAC_PI_2));
        assert!((world_delta - Vec3::new(0.4, 0.0, 0.0)).length() < 1e-5);
    }

    #[test]
    fn strip_root_motion_zeros_xz_and_yaw_while_preserving_y_bobbing() {
        let skeleton = build_root_skeleton();
        let mut poses = vec![JointTransform::from_trs(
            Vec3::new(1.5, 1.35, 2.2),
            Quat::from_rotation_y(0.8),
            Vec3::ONE,
        )];
        strip_root_motion_from_pose(&mut poses, &skeleton, RootMotionConfig::new(0));
        assert!(poses[0].translation.x.abs() < 1e-6);
        assert!(poses[0].translation.z.abs() < 1e-6);
        assert!((poses[0].translation.y - 1.35).abs() < 1e-6);
        assert!(extract_yaw_radians(poses[0].rotation).abs() < 1e-5);

        // 非循环剪辑结束后的增量为零。
        let empty_clip = match AnimationClip::new("empty", 1.0, BTreeMap::new()) {
            Ok(c) => c,
            Err(err) => panic!("expected valid clip: {err}"),
        };
        let done = extract_clip_root_motion(
            &empty_clip,
            &skeleton,
            RootMotionConfig::new(0),
            1.0,
            0.1,
            1.0,
            false,
        );
        assert_eq!(done, RootMotionDelta::ZERO);
    }
}
