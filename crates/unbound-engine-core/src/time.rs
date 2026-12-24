//! 固定时间步累加器、缩放时钟与每帧调度时间上下文。

/// 固定时间步推进时钟。
///
/// 通过累加真实帧间隔 `delta_seconds` 并按固定步长 `fixed_dt` 切分，
/// 保证物理与玩法仿真在不同刷新率下保持一致且稳定；同时支持 `max_frame_dt` 钳制与 `time_scale`。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FixedTimestepClock {
    fixed_dt: f32,
    max_frame_dt: f32,
    time_scale: f32,
    accumulator: f32,
    step_count: u64,
    unscaled_elapsed: f64,
    sim_elapsed: f64,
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
            time_scale: 1.0,
            accumulator: 0.0,
            step_count: 0,
            unscaled_elapsed: 0.0,
            sim_elapsed: 0.0,
        }
    }

    /// 返回单步固定时长（秒）。
    #[must_use]
    pub const fn fixed_dt(&self) -> f32 {
        self.fixed_dt
    }

    /// 返回单帧最大钳制间隔（秒）。
    #[must_use]
    pub const fn max_frame_dt(&self) -> f32 {
        self.max_frame_dt
    }

    /// 返回当前仿真时间缩放倍率（`0.0` 表示暂停，`1.0` 为正常速率）。
    #[must_use]
    pub const fn time_scale(&self) -> f32 {
        self.time_scale
    }

    /// 设置仿真时间缩放倍率（负值或非有限值将被钳制为 `0.0`）。
    pub fn set_time_scale(&mut self, scale: f32) {
        self.time_scale = if scale.is_finite() && scale > 0.0 {
            scale
        } else {
            0.0
        };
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

    /// 返回累计未缩放经过时长（秒，供暂停菜单与 UI 动画消费）。
    #[must_use]
    pub const fn unscaled_elapsed(&self) -> f64 {
        self.unscaled_elapsed
    }

    /// 返回累计仿真经过时长（秒，等于 `step_count * fixed_dt`）。
    #[must_use]
    pub const fn sim_elapsed(&self) -> f64 {
        self.sim_elapsed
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
        let clamped_unscaled = delta_seconds.min(self.max_frame_dt);
        self.unscaled_elapsed += f64::from(clamped_unscaled);

        let scaled = (clamped_unscaled * self.time_scale).min(self.max_frame_dt);
        self.accumulator += scaled;

        let mut steps: u32 = 0;
        while self.accumulator + 1e-6 >= self.fixed_dt {
            self.accumulator = (self.accumulator - self.fixed_dt).max(0.0);
            self.step_count = self.step_count.saturating_add(1);
            self.sim_elapsed += f64::from(self.fixed_dt);
            steps = steps.saturating_add(1);
        }
        steps
    }

    /// 强制推进一个固定仿真步（无头确定性回放或测试专用）。
    pub fn advance_one_fixed_step(&mut self) {
        self.step_count = self.step_count.saturating_add(1);
        self.sim_elapsed += f64::from(self.fixed_dt);
        self.unscaled_elapsed += f64::from(self.fixed_dt);
    }

    /// 重置累加器、步数计数与经过时长。
    pub fn reset(&mut self) {
        self.accumulator = 0.0;
        self.step_count = 0;
        self.unscaled_elapsed = 0.0;
        self.sim_elapsed = 0.0;
    }
}

/// 注入到系统回调中的当前帧与仿真步只读时间上下文。
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct TimeContext {
    /// 固定仿真步长（秒）。
    pub fixed_dt: f32,
    /// 本帧经钳制与缩放后的步长（秒）。
    pub frame_dt: f32,
    /// 本帧经钳制但未缩放的步长（秒，供暂停态 UI 动画使用）。
    pub unscaled_dt: f32,
    /// 当前渲染插值因子（区间 `[0.0, 1.0]`）。
    pub alpha: f32,
    /// 当前仿真 Tick 序号。
    pub tick: u64,
    /// 是否为本帧首个 `FixedUpdate` Tick（供输入系统消费边沿队列）。
    pub is_first_fixed_tick_in_frame: bool,
    /// 本帧总共需要执行的 `FixedUpdate` 步数。
    pub fixed_steps_this_frame: u32,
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

    #[test]
    fn fixed_timestep_respects_pause_time_scale_while_advancing_unscaled_time() {
        let mut clock = FixedTimestepClock::default();
        clock.set_time_scale(0.0);
        assert_eq!(clock.advance(0.05), 0);
        assert_eq!(clock.step_count(), 0);
        assert!(clock.unscaled_elapsed() > 0.04);
    }
}
