//! 固定时间步累加器与渲染插值时钟。

/// 固定时间步推进时钟。
///
/// 通过累加真实帧间隔 `delta_seconds` 并按固定步长 `fixed_dt` 切分，
/// 保证物理与玩法仿真在不同刷新率下保持一致且稳定。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FixedTimestepClock {
    fixed_dt: f32,
    max_frame_dt: f32,
    accumulator: f32,
    step_count: u64,
}

impl Default for FixedTimestepClock {
    fn default() -> Self {
        Self::new(1.0 / 60.0, 0.1)
    }
}

impl FixedTimestepClock {
    /// 以指定固定步长与单帧最大钳制间隔创建时钟。
    ///
    /// 无效参数会回落至安全默认值，避免出现除零或死循环。
    #[must_use]
    pub fn new(fixed_dt: f32, max_frame_dt: f32) -> Self {
        let safe_fixed = if fixed_dt.is_finite() && fixed_dt > 0.0 {
            fixed_dt
        } else {
            1.0 / 60.0
        };
        let safe_max = if max_frame_dt.is_finite() && max_frame_dt >= safe_fixed {
            max_frame_dt
        } else {
            safe_fixed * 6.0
        };
        Self {
            fixed_dt: safe_fixed,
            max_frame_dt: safe_max,
            accumulator: 0.0,
            step_count: 0,
        }
    }

    /// 返回单步固定时长（秒）。
    #[must_use]
    pub const fn fixed_dt(&self) -> f32 {
        self.fixed_dt
    }

    /// 返回当前未消耗的累加时间（秒）。
    #[must_use]
    pub const fn accumulator(&self) -> f32 {
        self.accumulator
    }

    /// 返回累计已执行的固定步数量。
    #[must_use]
    pub const fn step_count(&self) -> u64 {
        self.step_count
    }

    /// 返回用于渲染插值的归一化因子 `alpha`（区间 `[0.0, 1.0]`）。
    #[must_use]
    pub fn alpha(&self) -> f32 {
        (self.accumulator / self.fixed_dt).clamp(0.0, 1.0)
    }

    /// 注入本帧耗时并返回需要执行的固定仿真步数。
    pub fn advance(&mut self, delta_seconds: f32) -> u32 {
        if !delta_seconds.is_finite() || delta_seconds <= 0.0 {
            return 0;
        }
        let clamped = delta_seconds.min(self.max_frame_dt);
        self.accumulator += clamped;

        let mut steps: u32 = 0;
        while self.accumulator + 1e-6 >= self.fixed_dt {
            self.accumulator = (self.accumulator - self.fixed_dt).max(0.0);
            self.step_count = self.step_count.saturating_add(1);
            steps = steps.saturating_add(1);
        }
        steps
    }

    /// 重置累加器与步数计数。
    pub fn reset(&mut self) {
        self.accumulator = 0.0;
        self.step_count = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::FixedTimestepClock;

    #[test]
    fn fixed_timestep_accumulates_and_computes_alpha() {
        let mut clock = FixedTimestepClock::new(1.0 / 60.0, 0.25);
        assert_eq!(clock.advance(0.008), 0);
        assert!((clock.alpha() - 0.48).abs() < 0.01);

        let steps = clock.advance(0.010);
        assert_eq!(steps, 1);
        assert_eq!(clock.step_count(), 1);
        assert!(clock.alpha() >= 0.0 && clock.alpha() <= 1.0);
    }

    #[test]
    fn fixed_timestep_clamps_huge_delta_spikes() {
        let mut clock = FixedTimestepClock::new(1.0 / 60.0, 0.05);
        let steps = clock.advance(10.0);
        assert_eq!(steps, 3);
        assert_eq!(clock.step_count(), 3);
    }
}
