//! 基于 XorShift64* 的确定性伪随机数生成器。

use std::f32::consts::TAU;

use crate::hash::Blake3Hasher;
use crate::math::Vec2;

#[inline]
const fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

/// 无全局状态的确定性伪随机数生成器。
///
/// 相同种子在任意平台与线程上都会生成完全相同的随机序列，
/// 便于在任意平台确定性复现仿真、随机生成与事件抽取行为。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeterministicRng {
    state: u64,
}

impl Default for DeterministicRng {
    fn default() -> Self {
        Self::new(0x5EED_CAFE_BABE_1234)
    }
}

impl DeterministicRng {
    /// 以指定种子创建生成器；若传入 `0` 则自动映射为非零默认种子避免死锁在 0。
    #[must_use]
    pub const fn new(seed: u64) -> Self {
        let safe_seed = if seed == 0 {
            0x9E37_79B9_7F4A_7C15
        } else {
            seed
        };
        Self { state: safe_seed }
    }

    /// 返回当前内部状态值（便于快照或测试断言）。
    #[must_use]
    pub const fn state(&self) -> u64 {
        self.state
    }

    /// Derives an isolated deterministic child stream for `domain_tag` without
    /// advancing the parent stream state.
    ///
    /// Uses a SplitMix64 + BLAKE3 cascade over the current state and `domain_tag`
    /// so different subsystems or entities receive uncorrelated sequences.
    #[must_use]
    pub fn fork_stream(&self, domain_tag: u64) -> Self {
        let mixed_state = splitmix64(self.state);
        let mixed_tag = splitmix64(domain_tag ^ 0xA076_1D64_78BD_642F);
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(b"unbound-engine:rng:fork_stream:v1");
        hasher.write_u64(self.state);
        hasher.write_u64(domain_tag);
        hasher.write_u64(mixed_state);
        hasher.write_u64(mixed_tag);
        let digest = hasher.finalize();

        let mut lo_bytes = [0_u8; 8];
        lo_bytes.copy_from_slice(&digest[0..8]);
        let mut hi_bytes = [0_u8; 8];
        hi_bytes.copy_from_slice(&digest[8..16]);
        let lo = u64::from_le_bytes(lo_bytes);
        let hi = u64::from_le_bytes(hi_bytes);
        Self::new(splitmix64(lo ^ hi.rotate_left(17)))
    }

    /// 返回下一个 `u64` 伪随机数。
    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.state = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    /// 返回区间 `[0.0, 1.0)` 内的均匀分布单精度浮点数。
    pub fn next_f32(&mut self) -> f32 {
        let bits = (self.next_u64() >> 40) as u32;
        (bits as f32) * (1.0 / (1u32 << 24) as f32)
    }

    /// 返回区间 `[0, upper)` 内的整数；`upper == 0` 时返回 `0`。
    pub fn next_usize(&mut self, upper: usize) -> usize {
        if upper == 0 {
            return 0;
        }
        (self.next_u64() as usize) % upper
    }

    /// 返回区间 `[min, max]` 内的单精度浮点数。
    pub fn range_f32(&mut self, min: f32, max: f32) -> f32 {
        if max <= min {
            return min;
        }
        min + (max - min) * self.next_f32()
    }

    /// Returns a deterministic `f32` sampled in `[min, max)`.
    pub fn next_range_f32(&mut self, min: f32, max: f32) -> f32 {
        self.range_f32(min, max)
    }

    /// 按概率 `probability`（`0.0..=1.0`）返回是否命中。
    pub fn chance(&mut self, probability: f32) -> bool {
        if probability <= 0.0 {
            return false;
        }
        if probability >= 1.0 {
            return true;
        }
        self.next_f32() < probability
    }

    /// 返回单位圆上的随机方向向量。
    pub fn unit_circle_dir(&mut self) -> Vec2 {
        Vec2::from_angle(self.next_f32() * TAU)
    }

    /// Returns a deterministic unit-length 2D direction vector.
    pub fn next_unit_vec2(&mut self) -> Vec2 {
        self.unit_circle_dir()
    }

    /// 使用 Fisher-Yates 算法确定性原地打乱切片。
    pub fn shuffle<T>(&mut self, slice: &mut [T]) {
        if slice.len() <= 1 {
            return;
        }
        for i in (1..slice.len()).rev() {
            let j = self.next_usize(i + 1);
            slice.swap(i, j);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::DeterministicRng;

    #[test]
    fn deterministic_rng_reproduces_identical_sequence() {
        let mut a = DeterministicRng::new(42);
        let mut b = DeterministicRng::new(42);
        for _ in 0..16 {
            assert_eq!(a.next_u64(), b.next_u64());
        }
        let mut arr_a = [1, 2, 3, 4, 5, 6];
        let mut arr_b = [1, 2, 3, 4, 5, 6];
        a.shuffle(&mut arr_a);
        b.shuffle(&mut arr_b);
        assert_eq!(arr_a, arr_b);
    }

    #[test]
    fn deterministic_rng_zero_seed_produces_non_zero_values() {
        let mut rng = DeterministicRng::new(0);
        assert_ne!(rng.next_u64(), 0);
        let unit = rng.next_f32();
        assert!((0.0..1.0).contains(&unit));
        let dir = rng.unit_circle_dir();
        assert!((dir.length() - 1.0).abs() < 1e-5);
    }

    #[test]
    fn fork_stream_preserves_parent_state_and_helpers_work() {
        let mut parent_a = DeterministicRng::new(0x1234_5678_9ABC_DEF0);
        let mut parent_b = DeterministicRng::new(0x1234_5678_9ABC_DEF0);

        let mut child_a = parent_a.fork_stream(1);
        let mut child_b = parent_a.fork_stream(2);
        assert_eq!(parent_a.state(), parent_b.state());
        assert_ne!(child_a.state(), child_b.state());

        for _ in 0..32 {
            assert_eq!(parent_a.next_u64(), parent_b.next_u64());
            let r = child_a.next_range_f32(-10.0, 25.0);
            assert!((-10.0..=25.0).contains(&r));
            let v = child_b.next_unit_vec2();
            assert!((v.length() - 1.0).abs() < 1e-5);
        }
    }
}
