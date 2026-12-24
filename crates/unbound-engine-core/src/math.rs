//! 基于 `glam` 的统一三维数学重导出、变换组件与角度插值工具。

use std::f32::consts::{PI, TAU};

pub use glam::{EulerRot, Mat3, Mat4, Quat, Vec2, Vec3, Vec4};

/// 沿最短角差在两个偏航角（弧度）之间做线性插值。
#[must_use]
pub fn lerp_angle(current: f32, target: f32, t: f32) -> f32 {
    let mut diff = (target - current) % TAU;
    if diff > PI {
        diff -= TAU;
    } else if diff < -PI {
        diff += TAU;
    }
    current + diff * t.clamp(0.0, 1.0)
}

/// 局部三维仿射变换（平移、四元数旋转与缩放）。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Transform {
    /// 局部空间平移坐标。
    pub translation: Vec3,
    /// 局部空间旋转单位四元数。
    pub rotation: Quat,
    /// 局部空间缩放系数。
    pub scale: Vec3,
}

impl Default for Transform {
    fn default() -> Self {
        Self::IDENTITY
    }
}

impl Transform {
    /// 单位变换（零平移、单位旋转、一倍缩放）。
    pub const IDENTITY: Self = Self {
        translation: Vec3::ZERO,
        rotation: Quat::IDENTITY,
        scale: Vec3::ONE,
    };

    /// 以指定平移向量构造变换。
    #[must_use]
    pub const fn from_translation(translation: Vec3) -> Self {
        Self {
            translation,
            rotation: Quat::IDENTITY,
            scale: Vec3::ONE,
        }
    }

    /// 以指定位置构造变换（[`Self::from_translation`] 的语义别名）。
    #[must_use]
    pub const fn from_position(position: Vec3) -> Self {
        Self::from_translation(position)
    }

    /// 以指定分量构造纯平移变换。
    #[must_use]
    pub const fn from_xyz(x: f32, y: f32, z: f32) -> Self {
        Self::from_translation(Vec3::new(x, y, z))
    }

    /// 以指定四元数构造纯旋转变换。
    #[must_use]
    pub const fn from_rotation(rotation: Quat) -> Self {
        Self {
            translation: Vec3::ZERO,
            rotation,
            scale: Vec3::ONE,
        }
    }

    /// 以指定缩放向量构造纯缩放变换。
    #[must_use]
    pub const fn from_scale(scale: Vec3) -> Self {
        Self {
            translation: Vec3::ZERO,
            rotation: Quat::IDENTITY,
            scale,
        }
    }

    /// 返回更新平移后的变换副本。
    #[must_use]
    pub const fn with_translation(mut self, translation: Vec3) -> Self {
        self.translation = translation;
        self
    }

    /// 返回更新旋转四元数后的变换副本。
    #[must_use]
    pub const fn with_rotation(mut self, rotation: Quat) -> Self {
        self.rotation = rotation;
        self
    }

    /// 返回按绕 Y 轴偏航角（弧度）设置旋转后的变换副本。
    #[must_use]
    pub fn with_yaw(mut self, yaw_rad: f32) -> Self {
        self.rotation = Quat::from_rotation_y(yaw_rad);
        self
    }

    /// 返回更新缩放向量后的变换副本。
    #[must_use]
    pub const fn with_scale(mut self, scale: Vec3) -> Self {
        self.scale = scale;
        self
    }

    /// 转换为 4x4 仿射变换矩阵。
    #[must_use]
    pub fn to_matrix(self) -> Mat4 {
        Mat4::from_scale_rotation_translation(self.scale, self.rotation, self.translation)
    }

    /// 组合父级与子级局部变换（`parent * child`）。
    #[must_use]
    pub fn mul_transform(self, child: Self) -> Self {
        let translation = self.translation + self.rotation * (self.scale * child.translation);
        let rotation = (self.rotation * child.rotation).normalize();
        let scale = self.scale * child.scale;
        Self {
            translation,
            rotation,
            scale,
        }
    }

    /// 使用当前变换将局部空间点映射至父/世界空间。
    #[must_use]
    pub fn transform_point(self, point: Vec3) -> Vec3 {
        self.translation + self.rotation * (self.scale * point)
    }

    /// 在两个变换之间按插值因子 `t` 做平移线性插值、四元数球面插值与缩放线性插值。
    #[must_use]
    pub fn lerp(self, target: Self, t: f32) -> Self {
        let factor = t.clamp(0.0, 1.0);
        Self {
            translation: self.translation.lerp(target.translation, factor),
            rotation: self.rotation.slerp(target.rotation, factor),
            scale: self.scale.lerp(target.scale, factor),
        }
    }
}

/// 由父子层级传播计算得到的世界空间变换组件。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct GlobalTransform {
    /// 世界空间仿射变换（平移/旋转/缩放）。
    transform: Transform,
    /// 缓存的世界空间 4x4 变换矩阵。
    matrix: Mat4,
}

impl Default for GlobalTransform {
    fn default() -> Self {
        Self::IDENTITY
    }
}

impl GlobalTransform {
    /// 世界原点单位全局变换。
    pub const IDENTITY: Self = Self {
        transform: Transform::IDENTITY,
        matrix: Mat4::IDENTITY,
    };

    /// 从世界空间 [`Transform`] 构造全局变换。
    #[must_use]
    pub fn from_transform(transform: Transform) -> Self {
        Self {
            transform,
            matrix: transform.to_matrix(),
        }
    }

    /// 返回世界空间平移位置。
    #[must_use]
    pub const fn translation(&self) -> Vec3 {
        self.transform.translation
    }

    /// 返回世界空间旋转四元数。
    #[must_use]
    pub const fn rotation(&self) -> Quat {
        self.transform.rotation
    }

    /// 返回世界空间缩放向量。
    #[must_use]
    pub const fn scale(&self) -> Vec3 {
        self.transform.scale
    }

    /// 返回对应的 [`Transform`]。
    #[must_use]
    pub const fn to_transform(&self) -> Transform {
        self.transform
    }

    /// 返回缓存的 4x4 世界变换矩阵。
    #[must_use]
    pub const fn matrix(&self) -> Mat4 {
        self.matrix
    }

    /// 基于父级全局变换与子级局部变换合成子级全局变换。
    #[must_use]
    pub fn mul_transform(&self, local: Transform) -> Self {
        Self::from_transform(self.transform.mul_transform(local))
    }
}

/// 上一个固定仿真步的局部变换快照，供 `RenderExtract` 按插值因子 `alpha` 平滑渲染。
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct PreviousTransform(pub Transform);

#[cfg(test)]
mod tests {
    use std::f32::consts::{FRAC_PI_2, PI};

    use super::{GlobalTransform, Quat, Transform, Vec2, Vec3, lerp_angle};

    #[test]
    fn lerp_angle_wraps_across_pi_boundary() {
        let a = PI - 0.1;
        let b = -PI + 0.1;
        let mid = lerp_angle(a, b, 0.5);
        assert!(mid.abs() > PI - 0.05);
    }

    #[test]
    fn glam_vectors_and_transform_composition_work() {
        let v = Vec2::new(3.0, 4.0).clamp_length_max(2.5);
        assert!((v.length() - 2.5).abs() < 1e-5);

        let parent =
            Transform::from_xyz(10.0, 0.0, 0.0).with_rotation(Quat::from_rotation_y(FRAC_PI_2));
        let child = Transform::from_xyz(0.0, 0.0, 2.0);
        let global = GlobalTransform::from_transform(parent).mul_transform(child);
        assert!((global.translation() - Vec3::new(12.0, 0.0, 0.0)).length() < 1e-4);

        let t0 = Transform::from_position(Vec3::ZERO);
        let t1 = Transform::from_position(Vec3::new(10.0, 0.0, 0.0));
        assert_eq!(t0.lerp(t1, 0.5).translation, Vec3::new(5.0, 0.0, 0.0));
    }
}
