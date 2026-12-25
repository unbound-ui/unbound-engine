//! 固定时间步累加器、确定性时间缩放（Time Dilation）、子步进（Substepping）与每帧调度时间上下文。

use crate::hash::Blake3Hasher;
use crate::pie::PieParticipant;

/// 默认固定仿真步长（60 Hz，约 `16.67ms`）。
pub const DEFAULT_FIXED_DT: f32 = 1.0 / 60.0;

/// 默认单帧最大未缩放钳制间隔（`100ms`）。
pub const DEFAULT_MAX_FRAME_DT: f32 = 0.1;

/// 默认单帧最大固定子步数硬上限（防止死亡螺旋）。
pub const DEFAULT_MAX_SUBSTEPS: u32 = 8;

/// 允许配置的绝对最大单帧子步数硬天花板（防御极端参数导致单帧卡死）。
pub const MAX_ALLOWED_SUBSTEPS: u32 = 1024;

/// 默认允许的最大仿真时间缩放倍率（64 倍快进上限，防止乘法溢出）。
pub const MAX_TIME_SCALE: f32 = 64.0;

const ACCUMULATOR_EPSILON: f32 = 1e-6;

/// 经过严格清洗的确定性仿真时间缩放倍率（Time Dilation）。
///
/// 支持暂停（`0.0`）、慢动作（`(0.0, 1.0)`）、正常速率（`1.0`）与快进（`(1.0, MAX_SCALE]`）。
/// 任何 `NaN`、`±Inf`、负值或 `-0.0` 都会在构造时被确定性清洗为 `+0.0`，超大有限值钳制至上限。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TimeScale(f32);

impl Default for TimeScale {
    fn default() -> Self {
        Self::NORMAL
    }
}

impl From<f32> for TimeScale {
    fn from(value: f32) -> Self {
        Self::new(value)
    }
}

impl TimeScale {
    /// 暂停状态（`0.0`）。
    pub const PAUSED: Self = Self(0.0);

    /// 默认正常时间速率（`1.0`，与既有黄金回放 100% 逐比特兼容）。
    pub const NORMAL: Self = Self(1.0);

    /// 默认最大快进倍率上限（`64.0`）。
    pub const MAX_SCALE: f32 = MAX_TIME_SCALE;

    /// 构造并清洗时间缩放倍率。
    ///
    /// 非有限值（`NaN`/`±Inf`）及 `<= 0.0` 统一清洗为 `0.0`，正有限值钳制至 `[0.0, Self::MAX_SCALE]`。
    #[must_use]
    pub fn new(scale: f32) -> Self {
        Self::with_max(scale, Self::MAX_SCALE)
    }

    /// 使用自定义最大倍率上限构造并清洗时间缩放倍率。
    #[must_use]
    pub fn with_max(scale: f32, max_scale: f32) -> Self {
        let safe_max = if max_scale.is_finite() && max_scale > 0.0 {
            max_scale.min(Self::MAX_SCALE)
        } else {
            Self::MAX_SCALE
        };
        let sanitized = if scale.is_finite() && scale > 0.0 {
            scale.min(safe_max)
        } else {
            0.0
        };
        Self(sanitized)
    }

    /// 返回规范化后的缩放倍率值（保证有限且位于 `[0.0, Self::MAX_SCALE]`）。
    #[must_use]
    pub const fn get(self) -> f32 {
        self.0
    }

    /// 判断当前是否处于暂停状态（`scale == 0.0`）。
    #[must_use]
    pub fn is_paused(self) -> bool {
        self.0 == 0.0
    }

    /// 判断当前是否处于慢动作状态（`0.0 < scale < 1.0`）。
    #[must_use]
    pub fn is_slow_motion(self) -> bool {
        self.0 > 0.0 && self.0 < 1.0
    }

    /// 判断当前是否处于默认 1.0 正常速率。
    #[must_use]
    pub fn is_normal(self) -> bool {
        self.0 == 1.0
    }

    /// 判断当前是否处于快进状态（`scale > 1.0`）。
    #[must_use]
    pub fn is_fast_forward(self) -> bool {
        self.0 > 1.0
    }
}

/// 确定性固定步长子步进（Substepping）与防死亡螺旋配置。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SubstepConfig {
    fixed_dt: f32,
    max_frame_dt: f32,
    max_substeps: u32,
    discard_excess_accumulator: bool,
}

impl Default for SubstepConfig {
    fn default() -> Self {
        Self {
            fixed_dt: DEFAULT_FIXED_DT,
            max_frame_dt: DEFAULT_MAX_FRAME_DT,
            max_substeps: DEFAULT_MAX_SUBSTEPS,
            discard_excess_accumulator: true,
        }
    }
}

impl SubstepConfig {
    /// 构造并清洗固定步长子步进配置。
    ///
    /// - `fixed_dt` 非有限或 `<= 0.0` 时回落为 [`DEFAULT_FIXED_DT`]；
    /// - `max_frame_dt` 非有限或 `< fixed_dt` 时回落为 `fixed_dt * 6.0`；
    /// - `max_substeps` 钳制至 `[1, MAX_ALLOWED_SUBSTEPS]`。
    #[must_use]
    pub fn new(fixed_dt: f32, max_frame_dt: f32, max_substeps: u32) -> Self {
        let safe_fixed = sanitize_fixed_dt(fixed_dt);
        let safe_max = sanitize_max_frame_dt(max_frame_dt, safe_fixed);
        let safe_substeps = sanitize_max_substeps(max_substeps);
        Self {
            fixed_dt: safe_fixed,
            max_frame_dt: safe_max,
            max_substeps: safe_substeps,
            discard_excess_accumulator: true,
        }
    }

    /// 从既有 `FixedTimestepClock::new(fixed_dt, max_frame_dt)` 参数派生向后兼容配置。
    ///
    /// 自动推导足够覆盖 `max_frame_dt / fixed_dt` 的 `max_substeps`，保证默认 `scale = 1.0` 时
    /// 与既有回放 100% 逐比特兼容。
    #[must_use]
    pub fn from_legacy_clock(fixed_dt: f32, max_frame_dt: f32) -> Self {
        let safe_fixed = sanitize_fixed_dt(fixed_dt);
        let safe_max = sanitize_max_frame_dt(max_frame_dt, safe_fixed);
        let ratio = safe_max / safe_fixed;
        let derived_substeps = if ratio.is_finite() && ratio > 0.0 {
            let needed = ratio.ceil().clamp(1.0, MAX_ALLOWED_SUBSTEPS as f32) as u32;
            needed
                .saturating_add(1)
                .clamp(DEFAULT_MAX_SUBSTEPS, MAX_ALLOWED_SUBSTEPS)
        } else {
            DEFAULT_MAX_SUBSTEPS
        };
        Self {
            fixed_dt: safe_fixed,
            max_frame_dt: safe_max,
            max_substeps: derived_substeps,
            discard_excess_accumulator: true,
        }
    }

    /// 配置触发 `max_substeps` 硬上限后是否丢弃全部溢出累加时长（默认 `true`）。
    ///
    /// - `true`：直接清零残余累加器，彻底阻断死亡螺旋；
    /// - `false`：仅保留对 `fixed_dt` 取模后的亚步长残余（用于平滑插值），丢弃整步溢出部分。
    #[must_use]
    pub const fn with_discard_excess(mut self, discard: bool) -> Self {
        self.discard_excess_accumulator = discard;
        self
    }

    /// 返回单步固定时长（秒）。
    #[must_use]
    pub const fn fixed_dt(&self) -> f32 {
        self.fixed_dt
    }

    /// 返回单帧最大未缩放钳制间隔（秒）。
    #[must_use]
    pub const fn max_frame_dt(&self) -> f32 {
        self.max_frame_dt
    }

    /// 返回单帧允许执行的最大固定子步数硬上限。
    #[must_use]
    pub const fn max_substeps(&self) -> u32 {
        self.max_substeps
    }

    /// 返回触发 `max_substeps` 上限时是否清零残余累加器。
    #[must_use]
    pub const fn discard_excess_accumulator(&self) -> bool {
        self.discard_excess_accumulator
    }
}

#[inline]
fn sanitize_fixed_dt(fixed_dt: f32) -> f32 {
    if fixed_dt.is_finite() && fixed_dt > 0.0 {
        fixed_dt
    } else {
        DEFAULT_FIXED_DT
    }
}

#[inline]
fn sanitize_max_frame_dt(max_frame_dt: f32, safe_fixed: f32) -> f32 {
    if max_frame_dt.is_finite() && max_frame_dt >= safe_fixed {
        max_frame_dt
    } else {
        safe_fixed * 6.0
    }
}

#[inline]
fn sanitize_max_substeps(max_substeps: u32) -> u32 {
    max_substeps.clamp(1, MAX_ALLOWED_SUBSTEPS)
}

/// 单帧固定步长子步进推进结果摘要。
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct SubstepReport {
    /// 本帧实际执行的固定子步数（严格满足 `steps <= max_substeps`）。
    pub steps: u32,
    /// 本帧经钳制后的未缩放步长（秒）。
    pub unscaled_dt: f32,
    /// 本帧经时间缩放后的有效仿真注入步长（秒）。
    pub scaled_dt: f32,
    /// 本帧推进结束后的归一化渲染插值因子（区间 `[0.0, 1.0]`）。
    pub alpha: f32,
    /// 本帧是否触发了 `max_substeps` 防死亡螺旋硬上限截断。
    pub clamped_by_max_substeps: bool,
    /// 因触发 `max_substeps` 硬上限而被安全丢弃的溢出累加时长（秒）。
    pub discarded_seconds: f32,
}

#[derive(Debug, Clone, Copy, PartialEq)]
struct AccumulatorPieSnapshot {
    config: SubstepConfig,
    time_scale: TimeScale,
    accumulator: f32,
    step_count: u64,
    unscaled_elapsed: f64,
    sim_elapsed: f64,
    clamped_frame_count: u64,
    discarded_time_total: f64,
}

/// 确定性固定步长累加器（支持时间缩放、硬上限子步进与 PIE 零残留快照复位）。
#[derive(Debug, Clone, Copy)]
pub struct FixedStepAccumulator {
    config: SubstepConfig,
    time_scale: TimeScale,
    accumulator: f32,
    step_count: u64,
    unscaled_elapsed: f64,
    sim_elapsed: f64,
    clamped_frame_count: u64,
    discarded_time_total: f64,
    pie_snapshot: Option<AccumulatorPieSnapshot>,
}

impl PartialEq for FixedStepAccumulator {
    fn eq(&self, other: &Self) -> bool {
        self.config == other.config
            && self.time_scale == other.time_scale
            && self.accumulator == other.accumulator
            && self.step_count == other.step_count
            && self.unscaled_elapsed == other.unscaled_elapsed
            && self.sim_elapsed == other.sim_elapsed
            && self.clamped_frame_count == other.clamped_frame_count
            && self.discarded_time_total == other.discarded_time_total
    }
}

impl Default for FixedStepAccumulator {
    fn default() -> Self {
        Self::new(SubstepConfig::default())
    }
}

impl FixedStepAccumulator {
    /// 以指定子步进配置创建确定性累加器。
    #[must_use]
    pub const fn new(config: SubstepConfig) -> Self {
        Self {
            config,
            time_scale: TimeScale::NORMAL,
            accumulator: 0.0,
            step_count: 0,
            unscaled_elapsed: 0.0,
            sim_elapsed: 0.0,
            clamped_frame_count: 0,
            discarded_time_total: 0.0,
            pie_snapshot: None,
        }
    }

    /// 设置初始时间缩放倍率并返回自身。
    #[must_use]
    pub const fn with_scale(mut self, scale: TimeScale) -> Self {
        self.time_scale = scale;
        self
    }

    /// 返回当前子步进配置。
    #[must_use]
    pub const fn config(&self) -> SubstepConfig {
        self.config
    }

    /// 替换当前子步进配置（参数已由 [`SubstepConfig`] 清洗）。
    pub fn set_config(&mut self, config: SubstepConfig) {
        self.config = config;
    }

    /// 更新单帧最大子步数硬上限（钳制至 `[1, MAX_ALLOWED_SUBSTEPS]`）。
    pub fn set_max_substeps(&mut self, max_substeps: u32) {
        self.config.max_substeps = sanitize_max_substeps(max_substeps);
    }

    /// 返回单步固定时长（秒）。
    #[must_use]
    pub const fn fixed_dt(&self) -> f32 {
        self.config.fixed_dt
    }

    /// 返回单帧最大未缩放钳制间隔（秒）。
    #[must_use]
    pub const fn max_frame_dt(&self) -> f32 {
        self.config.max_frame_dt
    }

    /// 返回单帧最大子步数硬上限。
    #[must_use]
    pub const fn max_substeps(&self) -> u32 {
        self.config.max_substeps
    }

    /// 返回类型化时间缩放倍率。
    #[must_use]
    pub const fn time_scale(&self) -> TimeScale {
        self.time_scale
    }

    /// 返回裸 `f32` 时间缩放倍率。
    #[must_use]
    pub const fn time_scale_f32(&self) -> f32 {
        self.time_scale.get()
    }

    /// 设置类型化时间缩放倍率。
    pub fn set_time_scale(&mut self, scale: TimeScale) {
        self.time_scale = scale;
    }

    /// 设置裸 `f32` 时间缩放倍率（`NaN`/`±Inf`/负值统一清洗为 `0.0`，超大值钳制至上限）。
    pub fn set_time_scale_f32(&mut self, scale: f32) {
        self.time_scale = TimeScale::new(scale);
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

    /// 返回累计仿真经过时长（秒，等于累计执行的 `fixed_dt` 总和）。
    #[must_use]
    pub const fn sim_elapsed(&self) -> f64 {
        self.sim_elapsed
    }

    /// 返回累计触发 `max_substeps` 防死亡螺旋截断的帧数。
    #[must_use]
    pub const fn clamped_frame_count(&self) -> u64 {
        self.clamped_frame_count
    }

    /// 返回累计因防死亡螺旋截断而被安全丢弃的仿真时长（秒）。
    #[must_use]
    pub const fn discarded_time_total(&self) -> f64 {
        self.discarded_time_total
    }

    /// 返回用于渲染插值的归一化因子 `alpha`（严格位于 `[0.0, 1.0]` 且有限）。
    #[must_use]
    pub fn alpha(&self) -> f32 {
        let ratio = self.accumulator / self.config.fixed_dt;
        if ratio.is_finite() {
            ratio.clamp(0.0, 1.0)
        } else {
            0.0
        }
    }

    /// 注入本帧耗时并返回确定性子步进推进摘要。
    ///
    /// - 任何 `NaN`、`±Inf`、`<= 0.0` 输入均被安全清洗为零步推进；
    /// - 默认 `time_scale == 1.0` 且未触发 `max_substeps` 时，所有浮点累加与既有回放 100% 逐比特一致；
    /// - 当缩放快进或大帧尖峰触发 `max_substeps` 硬上限时，按配置安全丢弃多余累加时长防止死亡螺旋。
    pub fn advance(&mut self, delta_seconds: f32) -> SubstepReport {
        if !delta_seconds.is_finite() || delta_seconds <= 0.0 {
            return SubstepReport {
                steps: 0,
                unscaled_dt: 0.0,
                scaled_dt: 0.0,
                alpha: self.alpha(),
                clamped_by_max_substeps: false,
                discarded_seconds: 0.0,
            };
        }

        let clamped_unscaled = delta_seconds.min(self.config.max_frame_dt);
        self.unscaled_elapsed += f64::from(clamped_unscaled);

        let scale = self.time_scale.get();
        let raw_scaled = clamped_unscaled * scale;
        let scaled_dt = if raw_scaled.is_finite() && raw_scaled > 0.0 {
            raw_scaled
        } else {
            0.0
        };

        self.accumulator += scaled_dt;
        if !self.accumulator.is_finite() || self.accumulator < 0.0 {
            self.accumulator = 0.0;
        }

        let mut steps: u32 = 0;
        while self.accumulator + ACCUMULATOR_EPSILON >= self.config.fixed_dt
            && steps < self.config.max_substeps
        {
            self.accumulator = (self.accumulator - self.config.fixed_dt).max(0.0);
            self.step_count = self.step_count.saturating_add(1);
            self.sim_elapsed += f64::from(self.config.fixed_dt);
            steps = steps.saturating_add(1);
        }

        let mut clamped_by_max_substeps = false;
        let mut discarded_seconds = 0.0_f32;
        if steps >= self.config.max_substeps
            && self.accumulator + ACCUMULATOR_EPSILON >= self.config.fixed_dt
        {
            clamped_by_max_substeps = true;
            self.clamped_frame_count = self.clamped_frame_count.saturating_add(1);
            if self.config.discard_excess_accumulator {
                discarded_seconds = self.accumulator;
                self.discarded_time_total += f64::from(discarded_seconds);
                self.accumulator = 0.0;
            } else {
                let kept = self.accumulator.rem_euclid(self.config.fixed_dt);
                let safe_kept = if kept.is_finite() && kept >= 0.0 {
                    kept
                } else {
                    0.0
                };
                discarded_seconds = (self.accumulator - safe_kept).max(0.0);
                self.discarded_time_total += f64::from(discarded_seconds);
                self.accumulator = safe_kept;
            }
        }

        SubstepReport {
            steps,
            unscaled_dt: clamped_unscaled,
            scaled_dt,
            alpha: self.alpha(),
            clamped_by_max_substeps,
            discarded_seconds,
        }
    }

    /// 强制推进一个固定仿真步（无头确定性回放或测试专用）。
    pub fn advance_one_fixed_step(&mut self) {
        self.step_count = self.step_count.saturating_add(1);
        self.sim_elapsed += f64::from(self.config.fixed_dt);
        self.unscaled_elapsed += f64::from(self.config.fixed_dt);
    }

    /// 重置累加器、步数计数、经过时长与防死亡螺旋统计（保留 `config` 与 `time_scale`）。
    pub fn reset(&mut self) {
        self.accumulator = 0.0;
        self.step_count = 0;
        self.unscaled_elapsed = 0.0;
        self.sim_elapsed = 0.0;
        self.clamped_frame_count = 0;
        self.discarded_time_total = 0.0;
    }

    /// 计算当前累加器全量规范化 `BLAKE3` 状态摘要（供 PIE 零残留校验使用）。
    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_f32(self.config.fixed_dt);
        hasher.write_f32(self.config.max_frame_dt);
        hasher.write_u32(self.config.max_substeps);
        hasher.write_u32(u32::from(self.config.discard_excess_accumulator));
        hasher.write_f32(self.time_scale.get());
        hasher.write_f32(self.accumulator);
        hasher.write_u64(self.step_count);
        hasher.write_f64(self.unscaled_elapsed);
        hasher.write_f64(self.sim_elapsed);
        hasher.write_u64(self.clamped_frame_count);
        hasher.write_f64(self.discarded_time_total);
        hasher.finalize()
    }
}

impl PieParticipant for FixedStepAccumulator {
    fn participant_name(&self) -> &'static str {
        "fixed_step_accumulator"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(AccumulatorPieSnapshot {
            config: self.config,
            time_scale: self.time_scale,
            accumulator: self.accumulator,
            step_count: self.step_count,
            unscaled_elapsed: self.unscaled_elapsed,
            sim_elapsed: self.sim_elapsed,
            clamped_frame_count: self.clamped_frame_count,
            discarded_time_total: self.discarded_time_total,
        });
    }

    fn reset_pie_state(&mut self) {
        self.time_scale = TimeScale::NORMAL;
        self.reset();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(saved) = self.pie_snapshot.take() {
            self.config = saved.config;
            self.time_scale = saved.time_scale;
            self.accumulator = saved.accumulator;
            self.step_count = saved.step_count;
            self.unscaled_elapsed = saved.unscaled_elapsed;
            self.sim_elapsed = saved.sim_elapsed;
            self.clamped_frame_count = saved.clamped_frame_count;
            self.discarded_time_total = saved.discarded_time_total;
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

/// 固定时间步推进时钟。
///
/// 内部委托给 [`FixedStepAccumulator`]，通过累加真实帧间隔 `delta_seconds` 并按固定步长 `fixed_dt` 切分，
/// 保证物理与玩法仿真在不同刷新率下保持一致且稳定；同时支持 `max_frame_dt` 钳制、`time_scale` 时间缩放、
/// `max_substeps` 防死亡螺旋硬上限以及 [`PieParticipant`] 零残留快照复位。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FixedTimestepClock {
    inner: FixedStepAccumulator,
}

impl Default for FixedTimestepClock {
    fn default() -> Self {
        Self::new(DEFAULT_FIXED_DT, DEFAULT_MAX_FRAME_DT)
    }
}

impl FixedTimestepClock {
    /// 以指定固定步长与单帧最大钳制间隔创建时钟。
    ///
    /// 无效参数会回落至安全默认值，避免出现除零或死循环；默认 `scale = 1.0` 时与既有回放 100% 逐比特兼容。
    #[must_use]
    pub fn new(fixed_dt: f32, max_frame_dt: f32) -> Self {
        Self {
            inner: FixedStepAccumulator::new(SubstepConfig::from_legacy_clock(
                fixed_dt,
                max_frame_dt,
            )),
        }
    }

    /// 以显式 [`SubstepConfig`] 创建支持硬上限子步进的固定步长时钟。
    #[must_use]
    pub const fn with_substep_config(config: SubstepConfig) -> Self {
        Self {
            inner: FixedStepAccumulator::new(config),
        }
    }

    /// 返回底层 [`FixedStepAccumulator`] 只读引用。
    #[must_use]
    pub const fn accumulator_state(&self) -> &FixedStepAccumulator {
        &self.inner
    }

    /// 返回底层 [`FixedStepAccumulator`] 可变引用。
    #[must_use]
    pub fn accumulator_state_mut(&mut self) -> &mut FixedStepAccumulator {
        &mut self.inner
    }

    /// 返回当前子步进配置。
    #[must_use]
    pub const fn substep_config(&self) -> SubstepConfig {
        self.inner.config()
    }

    /// 更新当前子步进配置。
    pub fn set_substep_config(&mut self, config: SubstepConfig) {
        self.inner.set_config(config);
    }

    /// 返回单步固定时长（秒）。
    #[must_use]
    pub const fn fixed_dt(&self) -> f32 {
        self.inner.fixed_dt()
    }

    /// 返回单帧最大钳制间隔（秒）。
    #[must_use]
    pub const fn max_frame_dt(&self) -> f32 {
        self.inner.max_frame_dt()
    }

    /// 返回单帧最大固定子步数硬上限。
    #[must_use]
    pub const fn max_substeps(&self) -> u32 {
        self.inner.max_substeps()
    }

    /// 设置单帧最大固定子步数硬上限（钳制至 `[1, MAX_ALLOWED_SUBSTEPS]`）。
    pub fn set_max_substeps(&mut self, max_substeps: u32) {
        self.inner.set_max_substeps(max_substeps);
    }

    /// 返回当前仿真时间缩放倍率（`0.0` 表示暂停，`1.0` 为正常速率）。
    #[must_use]
    pub const fn time_scale(&self) -> f32 {
        self.inner.time_scale_f32()
    }

    /// 返回类型化仿真时间缩放倍率。
    #[must_use]
    pub const fn time_scale_typed(&self) -> TimeScale {
        self.inner.time_scale()
    }

    /// 设置仿真时间缩放倍率（负值或非有限值将被清洗为 `0.0`，超大值钳制至上限）。
    pub fn set_time_scale(&mut self, scale: f32) {
        self.inner.set_time_scale_f32(scale);
    }

    /// 以类型化 [`TimeScale`] 设置仿真时间缩放倍率。
    pub fn set_time_scale_typed(&mut self, scale: TimeScale) {
        self.inner.set_time_scale(scale);
    }

    /// 返回当前未消耗的累加时间（秒）。
    #[must_use]
    pub const fn accumulator(&self) -> f32 {
        self.inner.accumulator()
    }

    /// 返回累计已执行的固定步数量。
    #[must_use]
    pub const fn step_count(&self) -> u64 {
        self.inner.step_count()
    }

    /// 返回累计未缩放经过时长（秒，供暂停菜单与 UI 动画消费）。
    #[must_use]
    pub const fn unscaled_elapsed(&self) -> f64 {
        self.inner.unscaled_elapsed()
    }

    /// 返回累计仿真经过时长（秒，等于 `step_count * fixed_dt`）。
    #[must_use]
    pub const fn sim_elapsed(&self) -> f64 {
        self.inner.sim_elapsed()
    }

    /// 返回累计触发 `max_substeps` 防死亡螺旋截断的帧数。
    #[must_use]
    pub const fn clamped_frame_count(&self) -> u64 {
        self.inner.clamped_frame_count()
    }

    /// 返回累计因防死亡螺旋截断而被安全丢弃的仿真时长（秒）。
    #[must_use]
    pub const fn discarded_time_total(&self) -> f64 {
        self.inner.discarded_time_total()
    }

    /// 返回用于渲染插值的归一化因子 `alpha`（区间 `[0.0, 1.0]`）。
    #[must_use]
    pub fn alpha(&self) -> f32 {
        self.inner.alpha()
    }

    /// 注入本帧耗时并返回需要执行的固定仿真步数。
    pub fn advance(&mut self, delta_seconds: f32) -> u32 {
        self.inner.advance(delta_seconds).steps
    }

    /// 注入本帧耗时并返回完整子步进推进摘要（含截断标志与丢弃时长）。
    pub fn advance_substeps(&mut self, delta_seconds: f32) -> SubstepReport {
        self.inner.advance(delta_seconds)
    }

    /// 强制推进一个固定仿真步（无头确定性回放或测试专用）。
    pub fn advance_one_fixed_step(&mut self) {
        self.inner.advance_one_fixed_step();
    }

    /// 重置累加器、步数计数、经过时长与截断统计。
    pub fn reset(&mut self) {
        self.inner.reset();
    }
}

impl PieParticipant for FixedTimestepClock {
    fn participant_name(&self) -> &'static str {
        "fixed_timestep_clock"
    }

    fn capture_pie_snapshot(&mut self) {
        self.inner.capture_pie_snapshot();
    }

    fn reset_pie_state(&mut self) {
        self.inner.reset_pie_state();
    }

    fn restore_pie_snapshot(&mut self) {
        self.inner.restore_pie_snapshot();
    }

    fn state_hash(&self) -> [u8; 32] {
        self.inner.state_hash()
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
    use super::{FixedStepAccumulator, FixedTimestepClock, SubstepConfig, TimeScale};
    use crate::pie::PieParticipant;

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

    #[test]
    fn time_scale_sanitizes_malformed_and_supports_slow_motion_and_fast_forward() {
        assert_eq!(TimeScale::new(f32::NAN), TimeScale::PAUSED);
        assert_eq!(TimeScale::new(f32::INFINITY), TimeScale::PAUSED);
        assert_eq!(TimeScale::new(f32::NEG_INFINITY), TimeScale::PAUSED);
        assert_eq!(TimeScale::new(-2.5), TimeScale::PAUSED);
        assert_eq!(TimeScale::new(-0.0).get().to_bits(), 0.0_f32.to_bits());
        assert_eq!(TimeScale::new(1000.0).get(), TimeScale::MAX_SCALE);

        let slow = TimeScale::new(0.25);
        assert!(slow.is_slow_motion());
        let fast = TimeScale::new(4.0);
        assert!(fast.is_fast_forward());
    }

    #[test]
    fn substep_cap_prevents_spiral_of_death_and_pie_resets_cleanly() {
        let cfg = SubstepConfig::new(1.0 / 60.0, 0.5, 4);
        let mut acc = FixedStepAccumulator::new(cfg).with_scale(TimeScale::new(2.0));
        let baseline = acc.state_hash();
        acc.capture_pie_snapshot();

        let report = acc.advance(0.5);
        assert_eq!(report.steps, 4);
        assert!(report.clamped_by_max_substeps);
        assert!(report.discarded_seconds > 0.0);
        assert_eq!(acc.clamped_frame_count(), 1);
        assert_eq!(acc.accumulator(), 0.0);

        acc.reset_pie_state();
        acc.restore_pie_snapshot();
        assert_eq!(acc.state_hash(), baseline);
        assert_eq!(acc.step_count(), 0);
        assert_eq!(acc.clamped_frame_count(), 0);
    }
}
