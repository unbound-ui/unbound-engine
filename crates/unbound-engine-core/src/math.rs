use std::f32::consts::{PI, TAU};

pub use glam::{EulerRot, Mat3, Mat4, Quat, Vec2, Vec3, Vec4};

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

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Transform {
    pub translation: Vec3,
    pub rotation: Quat,
    pub scale: Vec3,
}

impl Default for Transform {
    fn default() -> Self {
        Self::IDENTITY
    }
}

impl Transform {
    pub const IDENTITY: Self = Self {
        translation: Vec3::ZERO,
        rotation: Quat::IDENTITY,
        scale: Vec3::ONE,
    };

    #[must_use]
    pub const fn from_translation(translation: Vec3) -> Self {
        Self {
            translation,
            rotation: Quat::IDENTITY,
            scale: Vec3::ONE,
        }
    }

    #[must_use]
    pub const fn from_position(position: Vec3) -> Self {
        Self::from_translation(position)
    }

    #[must_use]
    pub const fn from_xyz(x: f32, y: f32, z: f32) -> Self {
        Self::from_translation(Vec3::new(x, y, z))
    }

    #[must_use]
    pub const fn from_rotation(rotation: Quat) -> Self {
        Self {
            translation: Vec3::ZERO,
            rotation,
            scale: Vec3::ONE,
        }
    }

    #[must_use]
    pub const fn from_scale(scale: Vec3) -> Self {
        Self {
            translation: Vec3::ZERO,
            rotation: Quat::IDENTITY,
            scale,
        }
    }

    #[must_use]
    pub const fn with_translation(mut self, translation: Vec3) -> Self {
        self.translation = translation;
        self
    }

    #[must_use]
    pub const fn with_rotation(mut self, rotation: Quat) -> Self {
        self.rotation = rotation;
        self
    }

    #[must_use]
    pub fn with_yaw(mut self, yaw_rad: f32) -> Self {
        self.rotation = Quat::from_rotation_y(yaw_rad);
        self
    }

    #[must_use]
    pub const fn with_scale(mut self, scale: Vec3) -> Self {
        self.scale = scale;
        self
    }

    #[must_use]
    pub fn to_matrix(self) -> Mat4 {
        Mat4::from_scale_rotation_translation(self.scale, self.rotation, self.translation)
    }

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

    #[must_use]
    pub fn transform_point(self, point: Vec3) -> Vec3 {
        self.translation + self.rotation * (self.scale * point)
    }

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

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct GlobalTransform {
    transform: Transform,
    matrix: Mat4,
}

impl Default for GlobalTransform {
    fn default() -> Self {
        Self::IDENTITY
    }
}

impl GlobalTransform {
    pub const IDENTITY: Self = Self {
        transform: Transform::IDENTITY,
        matrix: Mat4::IDENTITY,
    };

    #[must_use]
    pub fn from_transform(transform: Transform) -> Self {
        Self {
            transform,
            matrix: transform.to_matrix(),
        }
    }

    #[must_use]
    pub const fn translation(&self) -> Vec3 {
        self.transform.translation
    }

    #[must_use]
    pub const fn rotation(&self) -> Quat {
        self.transform.rotation
    }

    #[must_use]
    pub const fn scale(&self) -> Vec3 {
        self.transform.scale
    }

    #[must_use]
    pub const fn to_transform(&self) -> Transform {
        self.transform
    }

    #[must_use]
    pub const fn matrix(&self) -> Mat4 {
        self.matrix
    }

    #[must_use]
    pub fn mul_transform(&self, local: Transform) -> Self {
        Self::from_transform(self.transform.mul_transform(local))
    }
}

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
