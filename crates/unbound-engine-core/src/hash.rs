//! 基于 FNV-1a 64 位的跨平台确定性状态哈希器（零随机种子）。

use crate::math::{Quat, Transform, Vec2, Vec3};

const FNV_OFFSET_BASIS: u64 = 0xCBF2_9CE4_8422_2325;
const FNV_PRIME: u64 = 0x0100_0000_01B3;

/// 跨平台逐字节一致的确定性状态哈希器。
///
/// 不依赖 `std::collections::hash_map::RandomState`，适用于 600 Tick 无头确定性回归、
/// `.replay` 校验点与快照摘要计算。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeterministicHasher {
    state: u64,
}

impl Default for DeterministicHasher {
    fn default() -> Self {
        Self::new()
    }
}

impl DeterministicHasher {
    /// 创建初始化为 FNV-1a 偏移基准的哈希器。
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: FNV_OFFSET_BASIS,
        }
    }

    /// 写入任意字节切片。
    pub fn write_bytes(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            self.state ^= u64::from(byte);
            self.state = self.state.wrapping_mul(FNV_PRIME);
        }
    }

    /// 写入小端序 `u32`。
    pub fn write_u32(&mut self, value: u32) {
        self.write_bytes(&value.to_le_bytes());
    }

    /// 写入小端序 `u64`。
    pub fn write_u64(&mut self, value: u64) {
        self.write_bytes(&value.to_le_bytes());
    }

    /// 写入小端序 `i64`。
    pub fn write_i64(&mut self, value: i64) {
        self.write_bytes(&value.to_le_bytes());
    }

    /// 写入规范化后的 `f32`（将 `-0.0` 归一为 `+0.0`，NaN 归一为固定比特模式）。
    pub fn write_f32(&mut self, value: f32) {
        let bits = if value.is_nan() {
            0x7FC0_0000_u32
        } else if value == 0.0 {
            0.0_f32.to_bits()
        } else {
            value.to_bits()
        };
        self.write_u32(bits);
    }

    /// 写入二维向量。
    pub fn write_vec2(&mut self, value: Vec2) {
        self.write_f32(value.x);
        self.write_f32(value.y);
    }

    /// 写入三维向量。
    pub fn write_vec3(&mut self, value: Vec3) {
        self.write_f32(value.x);
        self.write_f32(value.y);
        self.write_f32(value.z);
    }

    /// 写入四元数。
    pub fn write_quat(&mut self, value: Quat) {
        self.write_f32(value.x);
        self.write_f32(value.y);
        self.write_f32(value.z);
        self.write_f32(value.w);
    }

    /// 写入三维仿射变换。
    pub fn write_transform(&mut self, transform: &Transform) {
        self.write_vec3(transform.translation);
        self.write_quat(transform.rotation);
        self.write_vec3(transform.scale);
    }

    /// 返回当前 64 位确定性摘要。
    #[must_use]
    pub const fn finish(&self) -> u64 {
        self.state
    }
}

#[cfg(test)]
mod tests {
    use super::DeterministicHasher;

    #[test]
    fn hasher_normalizes_negative_zero_and_is_repeatable() {
        let mut a = DeterministicHasher::new();
        a.write_f32(0.0);
        a.write_u64(12345);

        let mut b = DeterministicHasher::new();
        b.write_f32(-0.0);
        b.write_u64(12345);

        assert_eq!(a.finish(), b.finish());
    }
}
