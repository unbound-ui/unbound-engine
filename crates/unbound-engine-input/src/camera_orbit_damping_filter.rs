//! 确定性第三人称镜头环绕输入加速与阻尼滤波器。
//!
//! 本模块全部采用纯整数运算（毫度 `mdeg`、`1° = 1_000 mdeg`、`360° = 360_000 mdeg`，
//! 摇杆万分比输入 `-10_000..=10_000`，时间步长 `ms`），严禁任何浮点与非确定性容器，
//! 提供可重放的偏航/俯仰角速度加速斜坡、释放阻尼、偏航环绕归一化、俯仰硬限位钳制、
//! 域隔离 BLAKE3 状态指纹及 PIE 零残留重置能力。

use std::fmt;

use unbound_engine_core::Blake3Hasher;
use unbound_engine_core::pie::PieParticipant;

/// 镜头环绕阻尼滤波器状态哈希专属域标签。
pub const CAMERA_ORBIT_DAMPING_FILTER_HASH_DOMAIN: &[u8] =
    b"unbound.input.camera_orbit_damping_filter.v1";

/// 偏航角一整周的毫度数（`360° = 360_000 mdeg`）。
pub const CAMERA_ORBIT_FULL_TURN_MDEG: u32 = 360_000;

/// 俯仰角允许配置的最小硬下限（`-90° = -90_000 mdeg`）。
pub const CAMERA_ORBIT_MIN_PITCH_LIMIT_MDEG: i32 = -90_000;

/// 俯仰角允许配置的最大硬上限（`+90° = +90_000 mdeg`）。
pub const CAMERA_ORBIT_MAX_PITCH_LIMIT_MDEG: i32 = 90_000;

/// 归一化输入万分比最小值（`-100%`）。
pub const CAMERA_ORBIT_INPUT_MIN_BPS: i16 = -10_000;

/// 归一化输入万分比最大值（`+100%`）。
pub const CAMERA_ORBIT_INPUT_MAX_BPS: i16 = 10_000;

/// 万分比满量程基数。
pub const CAMERA_ORBIT_BPS_SCALE: u16 = 10_000;

/// 第三人称镜头环绕加速与阻尼滤波器配置参数。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CameraOrbitConfig {
    /// 偏航最大角速度（毫度/秒）。
    pub max_yaw_speed_mdeg_per_sec: u32,
    /// 俯仰最大角速度（毫度/秒）。
    pub max_pitch_speed_mdeg_per_sec: u32,
    /// 加速斜坡角加速度（毫度/秒²，必须大于 0）。
    pub accel_mdeg_per_sec2: u32,
    /// 释放阻尼减速度（毫度/秒²，必须大于 0）。
    pub damping_mdeg_per_sec2: u32,
    /// 俯仰角下限（毫度，须在 `[-90_000, max_pitch_mdeg]` 内）。
    pub min_pitch_mdeg: i32,
    /// 俯仰角上限（毫度，须在 `[min_pitch_mdeg, 90_000]` 内）。
    pub max_pitch_mdeg: i32,
    /// 是否反转俯仰轴输入方向。
    pub invert_pitch: bool,
}

impl Default for CameraOrbitConfig {
    fn default() -> Self {
        Self {
            max_yaw_speed_mdeg_per_sec: 180_000,
            max_pitch_speed_mdeg_per_sec: 120_000,
            accel_mdeg_per_sec2: 720_000,
            damping_mdeg_per_sec2: 900_000,
            min_pitch_mdeg: -80_000,
            max_pitch_mdeg: 80_000,
            invert_pitch: false,
        }
    }
}

impl CameraOrbitConfig {
    /// 校验配置参数的合法性。
    pub const fn validate(&self) -> Result<(), CameraOrbitError> {
        if self.min_pitch_mdeg > self.max_pitch_mdeg {
            return Err(CameraOrbitError::InvalidConfig(
                "min_pitch_mdeg 不能大于 max_pitch_mdeg",
            ));
        }
        if self.min_pitch_mdeg < CAMERA_ORBIT_MIN_PITCH_LIMIT_MDEG {
            return Err(CameraOrbitError::InvalidConfig(
                "min_pitch_mdeg 不能小于 -90_000",
            ));
        }
        if self.max_pitch_mdeg > CAMERA_ORBIT_MAX_PITCH_LIMIT_MDEG {
            return Err(CameraOrbitError::InvalidConfig(
                "max_pitch_mdeg 不能大于 90_000",
            ));
        }
        if self.accel_mdeg_per_sec2 == 0 {
            return Err(CameraOrbitError::InvalidConfig(
                "accel_mdeg_per_sec2 必须大于 0",
            ));
        }
        if self.damping_mdeg_per_sec2 == 0 {
            return Err(CameraOrbitError::InvalidConfig(
                "damping_mdeg_per_sec2 必须大于 0",
            ));
        }
        Ok(())
    }

    fn write_blake3(self, hasher: &mut Blake3Hasher) {
        hasher.write_u32(self.max_yaw_speed_mdeg_per_sec);
        hasher.write_u32(self.max_pitch_speed_mdeg_per_sec);
        hasher.write_u32(self.accel_mdeg_per_sec2);
        hasher.write_u32(self.damping_mdeg_per_sec2);
        hasher.write_i32(self.min_pitch_mdeg);
        hasher.write_i32(self.max_pitch_mdeg);
        hasher.write_bool(self.invert_pitch);
    }
}

/// 镜头环绕滤波器单步采样输出。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct CameraOrbitSample {
    /// 规范化后的偏航角，范围 `[0, 360_000)` 毫度。
    pub yaw_mdeg: u32,
    /// 硬限位钳制后的俯仰角，范围 `[min_pitch_mdeg, max_pitch_mdeg]` 毫度。
    pub pitch_mdeg: i32,
    /// 当前偏航角速度（毫度/秒）。
    pub yaw_vel_mdeg_per_sec: i32,
    /// 当前俯仰角速度（毫度/秒）。
    pub pitch_vel_mdeg_per_sec: i32,
}

/// 镜头环绕滤波器构造或配置错误。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CameraOrbitError {
    /// 配置参数违反合法区间或非零约束。
    InvalidConfig(&'static str),
}

impl fmt::Display for CameraOrbitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(reason) => write!(f, "无效的镜头环绕滤波器配置: {reason}"),
        }
    }
}

impl std::error::Error for CameraOrbitError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CameraOrbitPieSnapshot {
    config: CameraOrbitConfig,
    yaw_mdeg: u32,
    pitch_mdeg: i32,
    yaw_vel_mdeg_per_sec: i32,
    pitch_vel_mdeg_per_sec: i32,
}

/// 确定性第三人称镜头环绕输入加速与阻尼滤波器。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CameraOrbitDampingFilter {
    config: CameraOrbitConfig,
    yaw_mdeg: u32,
    pitch_mdeg: i32,
    yaw_vel_mdeg_per_sec: i32,
    pitch_vel_mdeg_per_sec: i32,
    pie_snapshot: Option<CameraOrbitPieSnapshot>,
}

impl CameraOrbitDampingFilter {
    /// 使用给定配置构造滤波器；若配置非法则返回 `CameraOrbitError::InvalidConfig`。
    pub fn new(config: CameraOrbitConfig) -> Result<Self, CameraOrbitError> {
        config.validate()?;
        let initial_pitch = clamp_pitch(0, config);
        Ok(Self {
            config,
            yaw_mdeg: 0,
            pitch_mdeg: initial_pitch,
            yaw_vel_mdeg_per_sec: 0,
            pitch_vel_mdeg_per_sec: 0,
            pie_snapshot: None,
        })
    }

    /// 返回当前生效的只读配置。
    #[must_use]
    pub const fn config(&self) -> CameraOrbitConfig {
        self.config
    }

    /// 直接设置偏航角与俯仰角：偏航角规范到 `[0, 360_000)`，俯仰角钳制到合法区间，
    /// 若俯仰角处于上下限边界则清零对应越界方向的角速度。
    pub fn set_angles(&mut self, yaw_mdeg: i64, pitch_mdeg: i32) {
        self.yaw_mdeg = normalize_yaw_i64(yaw_mdeg);
        self.pitch_mdeg = clamp_pitch(pitch_mdeg, self.config);
        if self.pitch_mdeg == self.config.max_pitch_mdeg && self.pitch_vel_mdeg_per_sec > 0 {
            self.pitch_vel_mdeg_per_sec = 0;
        }
        if self.pitch_mdeg == self.config.min_pitch_mdeg && self.pitch_vel_mdeg_per_sec < 0 {
            self.pitch_vel_mdeg_per_sec = 0;
        }
    }

    /// 按确定性整数步进更新角速度与角度。
    ///
    /// - `input_x_bps` / `input_y_bps` 自动钳制到 `[-10_000, 10_000]`；
    /// - `dt_ms == 0` 时状态保持幂等不变；
    /// - 全程使用 `i128` 防止大时间步或极值速度下的中间乘法溢出。
    pub fn step(&mut self, input_x_bps: i16, input_y_bps: i16, dt_ms: u32) -> CameraOrbitSample {
        if dt_ms == 0 {
            return self.current_sample();
        }

        let clamped_x =
            i128::from(input_x_bps.clamp(CAMERA_ORBIT_INPUT_MIN_BPS, CAMERA_ORBIT_INPUT_MAX_BPS));
        let raw_y =
            i128::from(input_y_bps.clamp(CAMERA_ORBIT_INPUT_MIN_BPS, CAMERA_ORBIT_INPUT_MAX_BPS));
        let clamped_y = if self.config.invert_pitch {
            -raw_y
        } else {
            raw_y
        };

        let bps_scale = i128::from(CAMERA_ORBIT_BPS_SCALE);
        let max_yaw = i128::from(self.config.max_yaw_speed_mdeg_per_sec).min(i128::from(i32::MAX));
        let max_pitch =
            i128::from(self.config.max_pitch_speed_mdeg_per_sec).min(i128::from(i32::MAX));

        let target_yaw_vel = clamped_x * max_yaw / bps_scale;
        let target_pitch_vel = clamped_y * max_pitch / bps_scale;

        let dt = i128::from(dt_ms);
        let accel_step = i128::from(self.config.accel_mdeg_per_sec2) * dt / 1_000;
        let damping_step = i128::from(self.config.damping_mdeg_per_sec2) * dt / 1_000;

        let next_yaw_vel_i128 = step_axis_velocity(
            i128::from(self.yaw_vel_mdeg_per_sec),
            target_yaw_vel,
            accel_step,
            damping_step,
        );
        let next_pitch_vel_i128 = step_axis_velocity(
            i128::from(self.pitch_vel_mdeg_per_sec),
            target_pitch_vel,
            accel_step,
            damping_step,
        );

        let delta_yaw = next_yaw_vel_i128 * dt / 1_000;
        let delta_pitch = next_pitch_vel_i128 * dt / 1_000;

        let full_turn = i128::from(CAMERA_ORBIT_FULL_TURN_MDEG);
        let raw_yaw = i128::from(self.yaw_mdeg) + delta_yaw;
        self.yaw_mdeg = u32::try_from(raw_yaw.rem_euclid(full_turn)).unwrap_or(0);

        let min_pitch = i128::from(self.config.min_pitch_mdeg);
        let max_pitch_bound = i128::from(self.config.max_pitch_mdeg);
        let raw_pitch = i128::from(self.pitch_mdeg) + delta_pitch;
        let clamped_pitch = i32::try_from(raw_pitch.clamp(min_pitch, max_pitch_bound))
            .unwrap_or(self.config.min_pitch_mdeg);

        let mut final_pitch_vel = clamp_i128_to_i32(next_pitch_vel_i128);
        if clamped_pitch == self.config.max_pitch_mdeg && final_pitch_vel > 0 {
            final_pitch_vel = 0;
        }
        if clamped_pitch == self.config.min_pitch_mdeg && final_pitch_vel < 0 {
            final_pitch_vel = 0;
        }

        self.pitch_mdeg = clamped_pitch;
        self.yaw_vel_mdeg_per_sec = clamp_i128_to_i32(next_yaw_vel_i128);
        self.pitch_vel_mdeg_per_sec = final_pitch_vel;

        self.current_sample()
    }

    /// 读取当前镜头环绕角度与角速度采样快照。
    #[must_use]
    pub const fn current_sample(&self) -> CameraOrbitSample {
        CameraOrbitSample {
            yaw_mdeg: self.yaw_mdeg,
            pitch_mdeg: self.pitch_mdeg,
            yaw_vel_mdeg_per_sec: self.yaw_vel_mdeg_per_sec,
            pitch_vel_mdeg_per_sec: self.pitch_vel_mdeg_per_sec,
        }
    }

    /// 将域标签、配置与当前运行时角度/角速度按确定性顺序写入 BLAKE3 哈希器。
    pub fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        hasher.write_bytes(CAMERA_ORBIT_DAMPING_FILTER_HASH_DOMAIN);
        self.config.write_blake3(hasher);
        hasher.write_u32(self.yaw_mdeg);
        hasher.write_i32(self.pitch_mdeg);
        hasher.write_i32(self.yaw_vel_mdeg_per_sec);
        hasher.write_i32(self.pitch_vel_mdeg_per_sec);
    }

    /// 计算域隔离 BLAKE3 状态指纹。
    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        self.write_blake3(&mut hasher);
        hasher.finalize()
    }

    /// 重置 PIE 运行时状态：偏航/俯仰与角速度归零（俯仰角钳制至配置合法区间）。
    pub fn reset_for_pie(&mut self) {
        self.yaw_mdeg = 0;
        self.pitch_mdeg = clamp_pitch(0, self.config);
        self.yaw_vel_mdeg_per_sec = 0;
        self.pitch_vel_mdeg_per_sec = 0;
    }
}

impl PieParticipant for CameraOrbitDampingFilter {
    fn participant_name(&self) -> &'static str {
        "camera_orbit_damping_filter"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(CameraOrbitPieSnapshot {
            config: self.config,
            yaw_mdeg: self.yaw_mdeg,
            pitch_mdeg: self.pitch_mdeg,
            yaw_vel_mdeg_per_sec: self.yaw_vel_mdeg_per_sec,
            pitch_vel_mdeg_per_sec: self.pitch_vel_mdeg_per_sec,
        });
    }

    fn reset_pie_state(&mut self) {
        self.reset_for_pie();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.config = snapshot.config;
            self.yaw_mdeg = snapshot.yaw_mdeg;
            self.pitch_mdeg = snapshot.pitch_mdeg;
            self.yaw_vel_mdeg_per_sec = snapshot.yaw_vel_mdeg_per_sec;
            self.pitch_vel_mdeg_per_sec = snapshot.pitch_vel_mdeg_per_sec;
        } else {
            self.reset_for_pie();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

const fn clamp_pitch(pitch_mdeg: i32, config: CameraOrbitConfig) -> i32 {
    if pitch_mdeg < config.min_pitch_mdeg {
        config.min_pitch_mdeg
    } else if pitch_mdeg > config.max_pitch_mdeg {
        config.max_pitch_mdeg
    } else {
        pitch_mdeg
    }
}

fn normalize_yaw_i64(yaw_mdeg: i64) -> u32 {
    let normalized = yaw_mdeg.rem_euclid(i64::from(CAMERA_ORBIT_FULL_TURN_MDEG));
    u32::try_from(normalized).unwrap_or(0)
}

fn clamp_i128_to_i32(value: i128) -> i32 {
    i32::try_from(value.clamp(i128::from(i32::MIN), i128::from(i32::MAX))).unwrap_or(0)
}

/// 单轴速度步进：
/// - 目标速度为 0，或同向减速（当前速度绝对值高于目标速度）时采用 `damping_step`；
/// - 其余加速与换向情形采用 `accel_step`；
/// - 始终向 `target_vel` 单调逼近且不越过目标值。
fn step_axis_velocity(
    current_vel: i128,
    target_vel: i128,
    accel_step: i128,
    damping_step: i128,
) -> i128 {
    if current_vel == target_vel {
        return current_vel;
    }

    let is_decelerating = target_vel == 0
        || (current_vel.signum() == target_vel.signum() && current_vel.abs() > target_vel.abs());
    let max_delta = if is_decelerating {
        damping_step
    } else {
        accel_step
    };

    move_toward(current_vel, target_vel, max_delta)
}

fn move_toward(current: i128, target: i128, max_delta: i128) -> i128 {
    let diff = target - current;
    if diff.abs() <= max_delta {
        target
    } else if diff > 0 {
        current + max_delta
    } else {
        current - max_delta
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn standard_config() -> CameraOrbitConfig {
        CameraOrbitConfig {
            max_yaw_speed_mdeg_per_sec: 180_000,
            max_pitch_speed_mdeg_per_sec: 120_000,
            accel_mdeg_per_sec2: 600_000,
            damping_mdeg_per_sec2: 900_000,
            min_pitch_mdeg: -75_000,
            max_pitch_mdeg: 75_000,
            invert_pitch: false,
        }
    }

    #[test]
    fn config_validation_rejects_invalid_bounds_and_zero_rates() {
        let mut bad = standard_config();
        bad.min_pitch_mdeg = 10_000;
        bad.max_pitch_mdeg = -10_000;
        assert!(matches!(
            CameraOrbitDampingFilter::new(bad),
            Err(CameraOrbitError::InvalidConfig(_))
        ));

        let mut below_min = standard_config();
        below_min.min_pitch_mdeg = -90_001;
        assert!(matches!(
            CameraOrbitDampingFilter::new(below_min),
            Err(CameraOrbitError::InvalidConfig(_))
        ));

        let mut above_max = standard_config();
        above_max.max_pitch_mdeg = 90_001;
        assert!(matches!(
            CameraOrbitDampingFilter::new(above_max),
            Err(CameraOrbitError::InvalidConfig(_))
        ));

        let mut zero_accel = standard_config();
        zero_accel.accel_mdeg_per_sec2 = 0;
        assert!(matches!(
            CameraOrbitDampingFilter::new(zero_accel),
            Err(CameraOrbitError::InvalidConfig(_))
        ));

        let mut zero_damping = standard_config();
        zero_damping.damping_mdeg_per_sec2 = 0;
        assert!(matches!(
            CameraOrbitDampingFilter::new(zero_damping),
            Err(CameraOrbitError::InvalidConfig(_))
        ));
    }

    #[test]
    fn zero_dt_step_is_strictly_idempotent() {
        let mut filter = CameraOrbitDampingFilter::new(standard_config())
            .unwrap_or_else(|e| panic!("合法配置不应失败: {e}"));
        let _ = filter.step(10_000, 5_000, 100);
        let before = filter.current_sample();
        let before_hash = filter.state_hash();

        let after = filter.step(-10_000, -10_000, 0);
        assert_eq!(after, before);
        assert_eq!(filter.state_hash(), before_hash);
    }

    #[test]
    fn yaw_wraps_euclid_and_pitch_clamps_with_velocity_zeroing() {
        let mut filter = CameraOrbitDampingFilter::new(standard_config())
            .unwrap_or_else(|e| panic!("合法配置不应失败: {e}"));

        filter.set_angles(-1, 85_000);
        let s0 = filter.current_sample();
        assert_eq!(s0.yaw_mdeg, 359_999);
        assert_eq!(s0.pitch_mdeg, 75_000);

        // 持续向上推摇杆触顶后，俯仰角保持上限且正向速度被清零
        let s1 = filter.step(0, 10_000, 500);
        assert_eq!(s1.pitch_mdeg, 75_000);
        assert_eq!(s1.pitch_vel_mdeg_per_sec, 0);
    }

    #[test]
    fn reset_for_pie_clamps_pitch_to_nonzero_valid_interval() {
        let cfg = CameraOrbitConfig {
            min_pitch_mdeg: 15_000,
            max_pitch_mdeg: 60_000,
            ..standard_config()
        };
        let baseline =
            CameraOrbitDampingFilter::new(cfg).unwrap_or_else(|e| panic!("合法配置不应失败: {e}"));
        assert_eq!(baseline.current_sample().pitch_mdeg, 15_000);

        let mut active = baseline.clone();
        let _ = active.step(8_000, 10_000, 200);
        assert_ne!(active.state_hash(), baseline.state_hash());

        active.reset_for_pie();
        assert_eq!(active.current_sample(), baseline.current_sample());
        assert_eq!(active.state_hash(), baseline.state_hash());
    }

    #[test]
    fn pie_participant_snapshot_reset_restore_zero_leak() {
        let mut filter = CameraOrbitDampingFilter::new(standard_config())
            .unwrap_or_else(|e| panic!("合法配置不应失败: {e}"));
        filter.set_angles(90_000, 12_000);
        assert_eq!(filter.participant_name(), "camera_orbit_damping_filter");

        let pre_hash = filter.state_hash();
        let pre_sample = filter.current_sample();

        filter.capture_pie_snapshot();
        let _ = filter.step(10_000, -8_000, 250);
        assert_ne!(filter.state_hash(), pre_hash);

        filter.reset_pie_state();
        assert_eq!(filter.current_sample().yaw_mdeg, 0);
        assert_eq!(filter.current_sample().pitch_mdeg, 0);
        assert_eq!(filter.current_sample().yaw_vel_mdeg_per_sec, 0);
        assert_eq!(filter.current_sample().pitch_vel_mdeg_per_sec, 0);

        filter.restore_pie_snapshot();
        assert_eq!(filter.current_sample(), pre_sample);
        assert_eq!(filter.state_hash(), pre_hash);
    }
}
