//! 纯 CPU 轻量向量与变换类型（零外部数学库依赖）。

use std::f32::consts::{PI, TAU};
use std::ops::{Add, Sub};

/// 二维单精度向量（常用于水平面 XZ 移动、空间哈希与圆碰撞）。
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Vec2 {
    /// X 分量。
    pub x: f32,
    /// Y 分量。
    pub y: f32,
}

impl Vec2 {
    /// 零向量常量。
    pub const ZERO: Self = Self { x: 0.0, y: 0.0 };

    /// 构造二维向量。
    #[must_use]
    pub const fn new(x: f32, y: f32) -> Self {
        Self { x, y }
    }

    /// 根据弧度角构造单位方向向量（`0` 弧度指向 `+X`）。
    #[must_use]
    pub fn from_angle(angle_rad: f32) -> Self {
        let (sin, cos) = angle_rad.sin_cos();
        Self::new(cos, sin)
    }

    /// 标量乘法。
    #[must_use]
    pub fn scale(self, factor: f32) -> Self {
        Self::new(self.x * factor, self.y * factor)
    }

    /// 点积。
    #[must_use]
    pub fn dot(self, other: Self) -> f32 {
        self.x * other.x + self.y * other.y
    }

    /// 平方长度。
    #[must_use]
    pub fn length_sq(self) -> f32 {
        self.dot(self)
    }

    /// 欧氏长度。
    #[must_use]
    pub fn length(self) -> f32 {
        self.length_sq().sqrt()
    }

    /// 到另一点的平方距离。
    #[must_use]
    pub fn distance_sq(self, other: Self) -> f32 {
        (self - other).length_sq()
    }

    /// 到另一点的欧氏距离。
    #[must_use]
    pub fn distance(self, other: Self) -> f32 {
        self.distance_sq(other).sqrt()
    }

    /// 归一化；零向量或非有限值时返回 [`Self::ZERO`]。
    #[must_use]
    pub fn normalized_or_zero(self) -> Self {
        let len_sq = self.length_sq();
        if !len_sq.is_finite() || len_sq <= 1e-12 {
            return Self::ZERO;
        }
        let inv = len_sq.sqrt().recip();
        self.scale(inv)
    }

    /// 将向量长度钳制到不超过 `max_length`。
    #[must_use]
    pub fn clamp_length(self, max_length: f32) -> Self {
        if !max_length.is_finite() || max_length <= 0.0 {
            return Self::ZERO;
        }
        let len_sq = self.length_sq();
        if len_sq > max_length * max_length {
            self.scale(max_length / len_sq.sqrt())
        } else {
            self
        }
    }

    /// 返回向量的极角（弧度，`atan2(y, x)`）。
    #[must_use]
    pub fn angle_rad(self) -> f32 {
        self.y.atan2(self.x)
    }

    /// 线性插值。
    #[must_use]
    pub fn lerp(self, target: Self, t: f32) -> Self {
        Self::new(
            self.x + (target.x - self.x) * t,
            self.y + (target.y - self.y) * t,
        )
    }
}

impl Add for Vec2 {
    type Output = Self;

    fn add(self, other: Self) -> Self {
        Self::new(self.x + other.x, self.y + other.y)
    }
}

impl Sub for Vec2 {
    type Output = Self;

    fn sub(self, other: Self) -> Self {
        Self::new(self.x - other.x, self.y - other.y)
    }
}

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

/// 三维单精度向量（Y-up 右手坐标系，可无损转为 `[f32; 3]` 传给 `unbound-3d-core`）。
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Vec3 {
    /// X 分量。
    pub x: f32,
    /// Y 分量（默认向上轴）。
    pub y: f32,
    /// Z 分量。
    pub z: f32,
}

impl Vec3 {
    /// 零向量常量。
    pub const ZERO: Self = Self {
        x: 0.0,
        y: 0.0,
        z: 0.0,
    };

    /// 世界向上单位向量。
    pub const UP: Self = Self {
        x: 0.0,
        y: 1.0,
        z: 0.0,
    };

    /// 构造三维向量。
    #[must_use]
    pub const fn new(x: f32, y: f32, z: f32) -> Self {
        Self { x, y, z }
    }

    /// 由水平 XZ 坐标与高度 Y 构造三维向量。
    #[must_use]
    pub const fn from_xz(xz: Vec2, y: f32) -> Self {
        Self {
            x: xz.x,
            y,
            z: xz.y,
        }
    }

    /// 提取水平面 XZ 分量。
    #[must_use]
    pub const fn xz(self) -> Vec2 {
        Vec2::new(self.x, self.z)
    }

    /// 转换为定长数组 `[x, y, z]`。
    #[must_use]
    pub const fn to_array(self) -> [f32; 3] {
        [self.x, self.y, self.z]
    }

    /// 从定长数组 `[x, y, z]` 构造。
    #[must_use]
    pub const fn from_array(v: [f32; 3]) -> Self {
        Self {
            x: v[0],
            y: v[1],
            z: v[2],
        }
    }

    /// 标量乘法。
    #[must_use]
    pub fn scale(self, factor: f32) -> Self {
        Self::new(self.x * factor, self.y * factor, self.z * factor)
    }

    /// 点积。
    #[must_use]
    pub fn dot(self, other: Self) -> f32 {
        self.x * other.x + self.y * other.y + self.z * other.z
    }

    /// 平方长度。
    #[must_use]
    pub fn length_sq(self) -> f32 {
        self.dot(self)
    }

    /// 到另一点的平方距离。
    #[must_use]
    pub fn distance_sq(self, other: Self) -> f32 {
        (self - other).length_sq()
    }

    /// 归一化；零向量或非有限值时返回 [`Self::ZERO`]。
    #[must_use]
    pub fn normalized_or_zero(self) -> Self {
        let len_sq = self.length_sq();
        if !len_sq.is_finite() || len_sq <= 1e-12 {
            return Self::ZERO;
        }
        self.scale(len_sq.sqrt().recip())
    }

    /// 线性插值。
    #[must_use]
    pub fn lerp(self, target: Self, t: f32) -> Self {
        Self::new(
            self.x + (target.x - self.x) * t,
            self.y + (target.y - self.y) * t,
            self.z + (target.z - self.z) * t,
        )
    }
}

impl Add for Vec3 {
    type Output = Self;

    fn add(self, other: Self) -> Self {
        Self::new(self.x + other.x, self.y + other.y, self.z + other.z)
    }
}

impl Sub for Vec3 {
    type Output = Self;

    fn sub(self, other: Self) -> Self {
        Self::new(self.x - other.x, self.y - other.y, self.z - other.z)
    }
}

/// 轻量三维变换（位置、偏航角与统一/非统一缩放）。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Transform {
    /// 世界空间位置。
    pub position: Vec3,
    /// 绕 Y 轴的偏航角（弧度）。
    pub yaw_rad: f32,
    /// 局部缩放。
    pub scale: Vec3,
}

impl Default for Transform {
    fn default() -> Self {
        Self {
            position: Vec3::ZERO,
            yaw_rad: 0.0,
            scale: Vec3::new(1.0, 1.0, 1.0),
        }
    }
}

impl Transform {
    /// 从水平面位置与高度创建变换。
    #[must_use]
    pub const fn from_position(position: Vec3) -> Self {
        Self {
            position,
            yaw_rad: 0.0,
            scale: Vec3::new(1.0, 1.0, 1.0),
        }
    }

    /// 在两个变换之间按插值因子 `t` 做位置、最短角差偏航与缩放插值。
    #[must_use]
    pub fn lerp(self, target: Self, t: f32) -> Self {
        Self {
            position: self.position.lerp(target.position, t),
            yaw_rad: lerp_angle(self.yaw_rad, target.yaw_rad, t),
            scale: self.scale.lerp(target.scale, t),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::f32::consts::PI;

    use super::{Transform, Vec2, Vec3, lerp_angle};

    #[test]
    fn lerp_angle_wraps_across_pi_boundary() {
        let a = PI - 0.1;
        let b = -PI + 0.1;
        let mid = lerp_angle(a, b, 0.5);
        assert!(mid.abs() > PI - 0.05);
    }

    #[test]
    fn vec_and_transform_helpers_work() {
        let v = Vec2::new(3.0, 4.0).clamp_length(2.5);
        assert!((v.length() - 2.5).abs() < 1e-5);
        let p = Vec3::from_xz(Vec2::new(1.0, 2.0), 3.0);
        assert_eq!(p.xz(), Vec2::new(1.0, 2.0));

        let t0 = Transform::from_position(Vec3::ZERO);
        let t1 = Transform::from_position(Vec3::new(10.0, 0.0, 0.0));
        assert_eq!(t0.lerp(t1, 0.5).position, Vec3::new(5.0, 0.0, 0.0));
    }
}
