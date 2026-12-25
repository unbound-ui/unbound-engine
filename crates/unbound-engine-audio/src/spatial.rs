//! 确定性 3D 空间衰减辅助、多普勒频移（Doppler Pitch Shift）纯 CPU 守卫与异常输入清洗。
//!
//! 本模块全量使用纯 CPU 确定性浮点算术与 `f64` 中间精度，严格处理：
//! - 非有限坐标/速度/距离（`NaN` / `±Inf`）；
//! - 负距离、零或负参考/最大距离与倒置区间；
//! - 超音速逼近（分母归零/转负）与反向超音速远离（分子转负）奇异点；
//! - 零或负声速、非法多普勒倍率与倒置音高上下限。

use unbound_engine_core::Vec3;

/// 默认空气声速（米/秒，20°C 干空气标准值）。
pub const DEFAULT_SPEED_OF_SOUND_MPS: f32 = 343.0;

/// 允许的最小安全声速（米/秒）。
pub const MIN_SPEED_OF_SOUND_MPS: f32 = 1.0;

/// 允许的最大安全声速（米/秒）。
pub const MAX_SPEED_OF_SOUND_MPS: f32 = 10_000.0;

/// 默认多普勒强度系数（`1.0` 为物理真实比例，`0.0` 为禁用）。
pub const DEFAULT_DOPPLER_FACTOR: f32 = 1.0;

/// 允许的最大多普勒强度系数。
pub const MAX_DOPPLER_FACTOR: f32 = 10.0;

/// 默认多普勒音高倍率下限。
pub const DEFAULT_MIN_DOPPLER_PITCH: f32 = 0.25;

/// 默认多普勒音高倍率上限。
pub const DEFAULT_MAX_DOPPLER_PITCH: f32 = 4.0;

/// 允许配置的最小安全音高倍率下限。
pub const MIN_ALLOWED_DOPPLER_PITCH: f32 = 0.125;

/// 允许配置的最大安全音高倍率上限。
pub const MAX_ALLOWED_DOPPLER_PITCH: f32 = 8.0;

/// 默认衰减滚降系数。
pub const DEFAULT_ATTENUATION_ROLLOFF: f32 = 1.0;

/// 允许的最小衰减滚降系数。
pub const MIN_ATTENUATION_ROLLOFF: f32 = 0.1;

/// 允许的最大衰减滚降系数。
pub const MAX_ATTENUATION_ROLLOFF: f32 = 16.0;

/// 奇异点保护阈值（声速比例），防止分母/分子逼近零导致爆炸或反转。
const DOPPLER_SINGULARITY_EPSILON: f64 = 1e-4;

/// 最小有效空间间距（米），低于该值视为声源与听者重合。
const MIN_DOPPLER_DISTANCE_M: f64 = 1e-6;

/// 多普勒频移确定性配置参数。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DopplerConfig {
    /// 是否启用多普勒频移计算。
    pub enabled: bool,
    /// 介质声速（米/秒，默认 `343.0`）。
    pub speed_of_sound_mps: f32,
    /// 多普勒缩放因子（`0.0..=10.0`，默认 `1.0`）。
    pub doppler_factor: f32,
    /// 最终音高倍率下限（默认 `0.25`）。
    pub min_pitch: f32,
    /// 最终音高倍率上限（默认 `4.0`）。
    pub max_pitch: f32,
}

impl Default for DopplerConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            speed_of_sound_mps: DEFAULT_SPEED_OF_SOUND_MPS,
            doppler_factor: DEFAULT_DOPPLER_FACTOR,
            min_pitch: DEFAULT_MIN_DOPPLER_PITCH,
            max_pitch: DEFAULT_MAX_DOPPLER_PITCH,
        }
    }
}

impl DopplerConfig {
    /// 构造显式关闭的多普勒配置。
    #[must_use]
    pub const fn disabled() -> Self {
        Self {
            enabled: false,
            speed_of_sound_mps: DEFAULT_SPEED_OF_SOUND_MPS,
            doppler_factor: 0.0,
            min_pitch: DEFAULT_MIN_DOPPLER_PITCH,
            max_pitch: DEFAULT_MAX_DOPPLER_PITCH,
        }
    }

    /// 检查配置是否包含非有限、非正声速、负因子或倒置音高上下限等畸形字段。
    #[must_use]
    pub fn has_malformed_params(&self) -> bool {
        !self.speed_of_sound_mps.is_finite()
            || !(MIN_SPEED_OF_SOUND_MPS..=MAX_SPEED_OF_SOUND_MPS)
                .contains(&self.speed_of_sound_mps)
            || !self.doppler_factor.is_finite()
            || !(0.0..=MAX_DOPPLER_FACTOR).contains(&self.doppler_factor)
            || !self.min_pitch.is_finite()
            || !(MIN_ALLOWED_DOPPLER_PITCH..=1.0).contains(&self.min_pitch)
            || !self.max_pitch.is_finite()
            || !(1.0..=MAX_ALLOWED_DOPPLER_PITCH).contains(&self.max_pitch)
            || self.min_pitch > self.max_pitch
    }

    /// 清洗非有限与越界字段，返回保证安全有限的多普勒配置。
    #[must_use]
    pub fn sanitized(self) -> Self {
        let speed_of_sound_mps =
            if self.speed_of_sound_mps.is_finite() && self.speed_of_sound_mps > 0.0 {
                self.speed_of_sound_mps
                    .clamp(MIN_SPEED_OF_SOUND_MPS, MAX_SPEED_OF_SOUND_MPS)
            } else {
                DEFAULT_SPEED_OF_SOUND_MPS
            };

        let doppler_factor = if self.doppler_factor.is_nan() {
            DEFAULT_DOPPLER_FACTOR
        } else if self.doppler_factor == f32::INFINITY {
            MAX_DOPPLER_FACTOR
        } else if self.doppler_factor == f32::NEG_INFINITY || self.doppler_factor < 0.0 {
            0.0
        } else {
            self.doppler_factor.clamp(0.0, MAX_DOPPLER_FACTOR)
        };

        let min_pitch = if self.min_pitch.is_finite() && self.min_pitch > 0.0 {
            self.min_pitch.clamp(MIN_ALLOWED_DOPPLER_PITCH, 1.0)
        } else {
            DEFAULT_MIN_DOPPLER_PITCH
        };

        let max_pitch = if self.max_pitch.is_finite() && self.max_pitch > 0.0 {
            self.max_pitch
                .clamp(min_pitch.max(1.0), MAX_ALLOWED_DOPPLER_PITCH)
        } else {
            DEFAULT_MAX_DOPPLER_PITCH.max(min_pitch)
        };

        Self {
            enabled: self.enabled,
            speed_of_sound_mps,
            doppler_factor,
            min_pitch,
            max_pitch,
        }
    }
}

/// 多普勒频移纯 CPU 确定性评估结果。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DopplerEvaluation {
    /// 最终音高倍率（保证有限且位于 `[min_pitch, max_pitch]`）。
    pub pitch_scale: f32,
    /// 声源沿（听者 -> 声源）单位方向的径向速度（米/秒；负值表示逼近，正值表示远离）。
    pub source_radial_speed_mps: f32,
    /// 听者沿（听者 -> 声源）单位方向的径向速度（米/秒；正值表示逼近，负值表示远离）。
    pub listener_radial_speed_mps: f32,
    /// 是否命中超音速/反向奇异点或音高极值钳制保护。
    pub singularity_clamped: bool,
    /// 输入坐标、速度或配置是否含非有限/畸形参数并触发了安全清洗。
    pub sanitized: bool,
}

impl DopplerEvaluation {
    /// 返回无频移（`pitch_scale = 1.0`）的基线结果。
    #[must_use]
    pub const fn neutral(sanitized: bool) -> Self {
        Self {
            pitch_scale: 1.0,
            source_radial_speed_mps: 0.0,
            listener_radial_speed_mps: 0.0,
            singularity_clamped: false,
            sanitized,
        }
    }
}

/// 纯 CPU 确定性多普勒频移计算：
/// `pitch = (c + k * v_listener) / (c + k * v_source)`。
///
/// - 方向向量 `u = normalize(source_pos - listener_pos)`；
/// - `v_listener = dot(listener_vel, u)`（正值表示听者逼近声源）；
/// - `v_source = dot(source_vel, u)`（负值表示声源逼近听者）；
/// - 对非有限坐标/速度、零/负声速、声源超音速逼近（分母 `<= 0`）与听者超音速远离（分子 `<= 0`）
///   执行零 panic 确定性守卫与上下限钳制，保证跨次双跑逐比特一致。
#[must_use]
pub fn compute_doppler_pitch(
    source_pos: Vec3,
    source_vel: Vec3,
    listener_pos: Vec3,
    listener_vel: Vec3,
    config: DopplerConfig,
) -> DopplerEvaluation {
    let mut sanitized = config.has_malformed_params();
    let clean_cfg = config.sanitized();

    if !clean_cfg.enabled || clean_cfg.doppler_factor <= 0.0 {
        if !source_pos.is_finite()
            || !listener_pos.is_finite()
            || !source_vel.is_finite()
            || !listener_vel.is_finite()
        {
            sanitized = true;
        }
        return DopplerEvaluation::neutral(sanitized);
    }

    if !source_pos.is_finite() || !listener_pos.is_finite() {
        return DopplerEvaluation::neutral(true);
    }

    let clean_source_vel = if source_vel.is_finite() {
        source_vel
    } else {
        sanitized = true;
        Vec3::ZERO
    };
    let clean_listener_vel = if listener_vel.is_finite() {
        listener_vel
    } else {
        sanitized = true;
        Vec3::ZERO
    };

    let dx = f64::from(source_pos.x) - f64::from(listener_pos.x);
    let dy = f64::from(source_pos.y) - f64::from(listener_pos.y);
    let dz = f64::from(source_pos.z) - f64::from(listener_pos.z);
    let dist_sq = dx * dx + dy * dy + dz * dz;
    if !dist_sq.is_finite() || dist_sq <= MIN_DOPPLER_DISTANCE_M * MIN_DOPPLER_DISTANCE_M {
        if !dist_sq.is_finite() {
            sanitized = true;
        }
        return DopplerEvaluation::neutral(sanitized);
    }

    let dist = dist_sq.sqrt();
    let ux = dx / dist;
    let uy = dy / dist;
    let uz = dz / dist;

    let v_source = f64::from(clean_source_vel.x) * ux
        + f64::from(clean_source_vel.y) * uy
        + f64::from(clean_source_vel.z) * uz;
    let v_listener = f64::from(clean_listener_vel.x) * ux
        + f64::from(clean_listener_vel.y) * uy
        + f64::from(clean_listener_vel.z) * uz;

    if !v_source.is_finite() || !v_listener.is_finite() {
        return DopplerEvaluation::neutral(true);
    }

    let c = f64::from(clean_cfg.speed_of_sound_mps);
    let k = f64::from(clean_cfg.doppler_factor);
    let min_term = c * DOPPLER_SINGULARITY_EPSILON;

    let num = c + k * v_listener;
    let den = c + k * v_source;

    let min_pitch = f64::from(clean_cfg.min_pitch);
    let max_pitch = f64::from(clean_cfg.max_pitch);

    let (clamped_ratio, singularity_clamped) = if den <= min_term && num <= min_term {
        // 双方均进入超音速反向奇异区：按相对逼近方向确定性收敛到安全边界。
        let approach = v_listener - v_source;
        let bound = if approach > 0.0 {
            max_pitch
        } else if approach < 0.0 {
            min_pitch
        } else {
            1.0_f64.clamp(min_pitch, max_pitch)
        };
        (bound, true)
    } else if den <= min_term {
        // 声源超音速逼近（分母趋近零或转负）：确定性钳制至最大音高。
        (max_pitch, true)
    } else if num <= min_term {
        // 听者超音速远离（分子趋近零或转负）：确定性钳制至最小音高。
        (min_pitch, true)
    } else {
        let ratio = num / den;
        if !ratio.is_finite() {
            let bound = if v_listener >= v_source {
                max_pitch
            } else {
                min_pitch
            };
            (bound, true)
        } else if ratio < min_pitch {
            (min_pitch, true)
        } else if ratio > max_pitch {
            (max_pitch, true)
        } else {
            (ratio, false)
        }
    };

    let pitch_scale = (clamped_ratio as f32).clamp(clean_cfg.min_pitch, clean_cfg.max_pitch);
    let source_radial_speed_mps = if (v_source as f32).is_finite() {
        v_source as f32
    } else {
        0.0
    };
    let listener_radial_speed_mps = if (v_listener as f32).is_finite() {
        v_listener as f32
    } else {
        0.0
    };

    DopplerEvaluation {
        pitch_scale: if pitch_scale.is_finite() {
            pitch_scale
        } else {
            1.0
        },
        source_radial_speed_mps,
        listener_radial_speed_mps,
        singularity_clamped,
        sanitized,
    }
}

/// 清洗衰减滚降系数：非有限或非正值回退至 `DEFAULT_ATTENUATION_ROLLOFF`，
/// 其余钳制至 `[MIN_ATTENUATION_ROLLOFF, MAX_ATTENUATION_ROLLOFF]`。
#[must_use]
pub fn sanitize_attenuation_rolloff(rolloff: f32) -> f32 {
    if rolloff.is_finite() && rolloff > 0.0 {
        rolloff.clamp(MIN_ATTENUATION_ROLLOFF, MAX_ATTENUATION_ROLLOFF)
    } else {
        DEFAULT_ATTENUATION_ROLLOFF
    }
}
