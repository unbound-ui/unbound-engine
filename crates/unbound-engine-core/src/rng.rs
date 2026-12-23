//! 基于 XorShift64* 的确定性伪随机数生成器。

use std::f32::consts::TAU;

use crate::math::Vec2;

/// 无全局状态的确定性伪随机数生成器。
///
/// 相同种子在任意平台与线程上都会生成完全相同的随机序列，
/// 便于复现 Survivor-like 的刷怪、掉落与升级卡抽取行为。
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
}
