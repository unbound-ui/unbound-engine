//! 3D 运动学角色控制器（KCC）配置、整数 Tick 状态机与移动结果类型。
//!
//! 严格使用整数 Tick 窗口（土狼时间与跳跃缓冲）而非浮点或墙钟计时，
//! 并内置斜坡攀爬/滑落滞后死区、自动上台阶、贴地吸附、防穿墙滑动与动态刚体推力配置。

use crate::types::PhysicsError;
use glam::{Quat, Vec3};
use rapier3d::control::{
    CharacterAutostep as RapierCharacterAutostep, CharacterLength as RapierCharacterLength,
    KinematicCharacterController as RapierKcc,
};
use rapier3d::math::Vector;
use serde::{Deserialize, Serialize};
use unbound_engine_core::Entity;

/// 角色控制器长度度量（相对角色高度或绝对米制）。
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub enum CharacterLength {
    /// 相对角色碰撞体高度的比例值。
    Relative(f32),
    /// 绝对长度值（单位：米）。
    Absolute(f32),
}

impl CharacterLength {
    /// 转换为 `rapier3d` 内部长度枚举（对非有限值与负值执行零 panic 守卫）。
    #[must_use]
    pub(crate) fn to_rapier(self) -> RapierCharacterLength {
        let sanitize = |value: f32| {
            if value.is_finite() && value >= 0.0 {
                value
            } else {
                0.0
            }
        };
        match self {
            Self::Relative(value) => RapierCharacterLength::Relative(sanitize(value)),
            Self::Absolute(value) => RapierCharacterLength::Absolute(sanitize(value)),
        }
    }

    /// Resolves this length metric into a non-negative distance in meters.
    #[must_use]
    pub(crate) fn resolve(self, character_height: f32) -> f32 {
        let raw = match self {
            Self::Relative(ratio) => character_height * ratio,
            Self::Absolute(meters) => meters,
        };
        if raw.is_finite() && raw > 0.0 {
            raw
        } else {
            0.0
        }
    }
}

/// 自动上台阶配置。
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct AutostepConfig {
    /// 允许自动跨越的最大台阶高度（默认 `0.35m`）。
    pub max_height: CharacterLength,
    /// 跨上台阶后上方所需的最小水平落脚宽度（默认 `0.25m`）。
    pub min_width: CharacterLength,
    /// 是否允许把动态刚体当作台阶跨越（默认 `false`，避免踩箱瞬移）。
    pub include_dynamic_bodies: bool,
}

impl Default for AutostepConfig {
    fn default() -> Self {
        Self {
            max_height: CharacterLength::Absolute(0.35),
            min_width: CharacterLength::Absolute(0.25),
            include_dynamic_bodies: false,
        }
    }
}

impl AutostepConfig {
    /// 转换为 `rapier3d` 自动上台阶配置。
    #[must_use]
    pub(crate) fn to_rapier(self) -> RapierCharacterAutostep {
        RapierCharacterAutostep {
            max_height: self.max_height.to_rapier(),
            min_width: self.min_width.to_rapier(),
            include_dynamic_bodies: self.include_dynamic_bodies,
        }
    }
}

/// 3D 运动学角色控制器（KCC）配置组件。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct KccConfig {
    /// 世界向上方向单位向量（默认 `+Y`）。
    pub up: Vec3,
    /// 角色与环境表面保持的数值稳定安全间距（默认 `0.02m`）。
    pub offset: CharacterLength,
    /// 命中障碍或墙体时是否启用沿切面防卡死滑动（默认 `true`）。
    pub slide: bool,
    /// 自动上台阶配置（默认启用，最大高 `0.35m`、最小宽 `0.25m`、不含动态刚体）。
    pub autostep: Option<AutostepConfig>,
    /// 最大可攀爬斜坡夹角（弧度，默认 `45°`）。
    pub max_slope_climb_angle: f32,
    /// 开始自动下滑的最小斜坡夹角（弧度，默认 `48°`，保留 `3°` 滞后死区防震荡）。
    pub min_slope_slide_angle: f32,
    /// 贴地吸附阈值（默认 `0.35m`；起跳与上升阶段自动抑制）。
    pub snap_to_ground: Option<CharacterLength>,
    /// 滑动解算时沿接触法线的微推因子，防止贴墙卡死。
    pub normal_nudge_factor: f32,
    /// 角色等效质量（千克，默认 `70.0`），用于计算推动动态刚体的冲量。
    pub character_mass: f32,
    /// 撞击动态刚体时是否自动施加推动冲量（默认 `true`）。
    pub apply_impulses_to_dynamic_bodies: bool,
    /// 离地后的土狼时间窗口（整数 Tick 数，默认 `6` Tick = `100ms` @60Hz）。
    pub coyote_ticks: u8,
    /// 落地前的跳跃缓冲窗口（整数 Tick 数，默认 `8` Tick = `133ms` @60Hz）。
    pub jump_buffer_ticks: u8,
    /// 起跳后抑制贴地吸附的 Tick 数（默认 `2` Tick，避免起跳瞬间被拉回地面）。
    pub suppress_snap_on_jump_ticks: u8,
    /// 单 Tick 高速水平位移自动拆分的最大确定性子步数（默认 `4`）。
    pub max_horizontal_substeps: u8,
}

impl Default for KccConfig {
    fn default() -> Self {
        Self {
            up: Vec3::Y,
            offset: CharacterLength::Absolute(0.02),
            slide: true,
            autostep: Some(AutostepConfig::default()),
            max_slope_climb_angle: 45.0_f32.to_radians(),
            min_slope_slide_angle: 48.0_f32.to_radians(),
            snap_to_ground: Some(CharacterLength::Absolute(0.35)),
            normal_nudge_factor: 1.0e-4,
            character_mass: 70.0,
            apply_impulses_to_dynamic_bodies: true,
            coyote_ticks: 6,
            jump_buffer_ticks: 8,
            suppress_snap_on_jump_ticks: 2,
            max_horizontal_substeps: 4,
        }
    }
}

impl KccConfig {
    /// 返回清洗后的安全攀爬角与滑落角（弧度），防止 NaN/Inf 或倒置角导致求解异常。
    #[must_use]
    pub(crate) fn sanitized_slope_angles(&self) -> (f32, f32) {
        let max_climb = if self.max_slope_climb_angle.is_finite() {
            self.max_slope_climb_angle
                .clamp(0.0, std::f32::consts::FRAC_PI_2)
        } else {
            45.0_f32.to_radians()
        };
        let min_slide = if self.min_slope_slide_angle.is_finite() {
            self.min_slope_slide_angle
                .clamp(max_climb, std::f32::consts::FRAC_PI_2)
        } else {
            max_climb.max(48.0_f32.to_radians())
        };
        (max_climb, min_slide)
    }

    /// 返回清洗后的安全法线微推因子。
    #[must_use]
    pub(crate) fn sanitized_normal_nudge(&self) -> f32 {
        if self.normal_nudge_factor.is_finite() && self.normal_nudge_factor >= 0.0 {
            self.normal_nudge_factor.min(0.1)
        } else {
            1.0e-4
        }
    }

    /// 构造内部 `rapier3d` 角色控制器参数；当 `suppress_snap` 为 `true` 时禁用贴地吸附。
    #[must_use]
    pub(crate) fn to_rapier_controller(&self, suppress_snap: bool) -> RapierKcc {
        self.to_rapier_controller_with_options(suppress_snap, false)
    }

    /// 构造内部 `rapier3d` 角色控制器参数，支持按需抑制贴地吸附与自动上台阶（用于陡坡交界防抖）。
    #[must_use]
    pub(crate) fn to_rapier_controller_with_options(
        &self,
        suppress_snap: bool,
        suppress_autostep: bool,
    ) -> RapierKcc {
        let up = if self.up.is_finite() {
            self.up.try_normalize().unwrap_or(Vec3::Y)
        } else {
            Vec3::Y
        };
        let (max_slope_climb_angle, min_slope_slide_angle) = self.sanitized_slope_angles();
        RapierKcc {
            up: Vector::new(up.x, up.y, up.z),
            offset: self.offset.to_rapier(),
            slide: self.slide,
            autostep: if suppress_autostep {
                None
            } else {
                self.autostep.map(AutostepConfig::to_rapier)
            },
            max_slope_climb_angle,
            min_slope_slide_angle,
            snap_to_ground: if suppress_snap {
                None
            } else {
                self.snap_to_ground.map(CharacterLength::to_rapier)
            },
            normal_nudge_factor: self.sanitized_normal_nudge(),
        }
    }

    /// Returns the resolved downward snap distance in meters for step-down ground following.
    #[must_use]
    pub fn step_down_snap_distance(&self, character_height: f32) -> Option<f32> {
        let distance = self.snap_to_ground?.resolve(character_height);
        (distance > 0.0).then_some(distance)
    }

    /// Builds a slide-only Rapier controller (autostep and snap disabled) for deterministic
    /// corner residual resolution and steep-slope sliding sweeps.
    #[must_use]
    pub(crate) fn to_rapier_slide_only_controller(&self) -> RapierKcc {
        let up = if self.up.is_finite() {
            self.up.try_normalize().unwrap_or(Vec3::Y)
        } else {
            Vec3::Y
        };
        let (max_slope_climb_angle, min_slope_slide_angle) = self.sanitized_slope_angles();
        RapierKcc {
            up: Vector::new(up.x, up.y, up.z),
            offset: self.offset.to_rapier(),
            slide: true,
            autostep: None,
            max_slope_climb_angle,
            min_slope_slide_angle,
            snap_to_ground: None,
            normal_nudge_factor: self.sanitized_normal_nudge(),
        }
    }
}

/// 角色控制器单 Tick 运动输入组件。
#[derive(Debug, Default, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct KccInput {
    /// 本 Tick 期望位移（世界空间，单位：米）。
    pub desired_translation: Vec3,
    /// 本 Tick 是否按下跳跃键（上升沿触发）。
    pub jump_pressed: bool,
    /// 起跳初始竖直速度（单位：m/s，仅在自动集成重力模式或上层查询时使用）。
    pub jump_velocity: f32,
}

impl KccInput {
    /// 构造仅包含期望位移的输入。
    #[must_use]
    pub const fn from_translation(desired_translation: Vec3) -> Self {
        Self {
            desired_translation,
            jump_pressed: false,
            jump_velocity: 0.0,
        }
    }
}

/// 角色控制器运行时状态组件（纯整数 Tick 窗口状态机，严禁浮点计时或墙钟）。
#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
pub struct KccState {
    /// 当前是否处于着地状态。
    pub grounded: bool,
    /// 当前是否正在超过 `min_slope_slide_angle` 的陡坡上下滑。
    pub is_sliding_down_slope: bool,
    /// 当前剩余土狼时间 Tick 数。
    pub coyote_ticks_remaining: u8,
    /// 当前剩余跳跃缓冲 Tick 数。
    pub jump_buffer_ticks_remaining: u8,
    /// 剩余贴地吸附抑制 Tick 数。
    pub suppress_snap_ticks: u8,
    /// 最近一次步进实际应用的有效位移。
    pub last_effective_translation: Vec3,
    /// 最近一次记录的脚下支撑实体位编码（`Entity::to_bits().get()`，保证零额外 `hecs/serde` 依赖）。
    pub support_entity_bits: Option<u64>,
    /// 最近一次记录的脚下支撑实体位姿（`prev_iso`：位置与旋转），用于动态平台单权威增量。
    pub last_support_pose: Option<(Vec3, Quat)>,
    /// 最近一次步进施加的动态平台单权威平移增量（世界空间，单位：米）。
    #[serde(default)]
    pub last_platform_delta: Vec3,
    /// 最近一次步进施加的动态平台单权威偏航增量（绕 `up` 轴，单位：弧度）。
    #[serde(default)]
    pub last_platform_yaw_delta: f32,
    /// 最近一次步进是否撞击低矮天花板（ceiling bonk）。
    #[serde(default)]
    pub hit_ceiling: bool,
    /// 可选跟踪的竖直速度（沿 `up` 方向，单位：m/s）；撞顶时正值自动归零以防粘顶。
    #[serde(default)]
    pub vertical_velocity: f32,
}

impl KccState {
    /// 获取当前脚下支撑实体句柄。
    #[must_use]
    pub fn support_entity(&self) -> Option<Entity> {
        self.support_entity_bits.and_then(Entity::from_bits)
    }

    /// 设置当前脚下支撑实体句柄。
    pub fn set_support_entity(&mut self, entity: Option<Entity>) {
        self.support_entity_bits = entity.map(|e| e.to_bits().get());
    }

    /// 获取上一 Tick 支撑体位姿（`prev_iso`）。
    #[must_use]
    pub const fn prev_support_iso(&self) -> Option<(Vec3, Quat)> {
        self.last_support_pose
    }

    /// 设置上一 Tick 支撑体位姿（`prev_iso`）。
    pub const fn set_prev_support_iso(&mut self, iso: Option<(Vec3, Quat)>) {
        self.last_support_pose = iso;
    }

    /// 在单个 `FixedUpdate` Tick 中推进土狼时间与跳跃缓冲整数窗口。
    ///
    /// 返回 `true` 表示本 Tick 满足起跳条件并已消费跳跃意图；
    /// 起跳成功当 Tick 立即将两个窗口双清零，并设置 `suppress_snap_ticks`。
    pub fn tick_jump_window(&mut self, config: &KccConfig, jump_pressed: bool) -> bool {
        if self.grounded {
            self.coyote_ticks_remaining = config.coyote_ticks;
        }
        if jump_pressed {
            self.jump_buffer_ticks_remaining = config.jump_buffer_ticks;
        }

        if self.coyote_ticks_remaining > 0 && self.jump_buffer_ticks_remaining > 0 {
            self.coyote_ticks_remaining = 0;
            self.jump_buffer_ticks_remaining = 0;
            self.suppress_snap_ticks = config.suppress_snap_on_jump_ticks;
            self.grounded = false;
            return true;
        }

        if !self.grounded {
            self.coyote_ticks_remaining = self.coyote_ticks_remaining.saturating_sub(1);
        }
        self.jump_buffer_ticks_remaining = self.jump_buffer_ticks_remaining.saturating_sub(1);

        false
    }

    /// 在落地当 Tick 消费仍在有效窗口内的跳跃缓冲（实现“触地即跳”并双清零窗口）。
    pub fn trigger_buffered_landing_jump(&mut self, config: &KccConfig) {
        self.coyote_ticks_remaining = 0;
        self.jump_buffer_ticks_remaining = 0;
        self.suppress_snap_ticks = config.suppress_snap_on_jump_ticks;
        self.grounded = false;
    }

    /// 在本 Tick 移动结算结束后递减贴地吸附抑制计数。
    pub fn finish_tick(&mut self) {
        self.suppress_snap_ticks = self.suppress_snap_ticks.saturating_sub(1);
    }

    /// 判断本 Tick 是否应抑制贴地吸附（上升运动或处于起跳抑制窗口内）。
    #[must_use]
    pub fn should_suppress_snap(&self, desired_translation: Vec3, up: Vec3) -> bool {
        let up_dot = if desired_translation.is_finite() && up.is_finite() {
            desired_translation.dot(up)
        } else {
            0.0
        };
        self.suppress_snap_ticks > 0 || up_dot > 0.0
    }

    /// 将当前 KCC 状态序列化为确定性二进制快照（MessagePack）。
    pub fn to_snapshot_bytes(&self) -> Result<Vec<u8>, PhysicsError> {
        rmp_serde::to_vec(self).map_err(|err| PhysicsError::SnapshotSerialize(err.to_string()))
    }

    /// 从二进制快照字节级无损恢复 KCC 状态。
    pub fn from_snapshot_bytes(bytes: &[u8]) -> Result<Self, PhysicsError> {
        rmp_serde::from_slice(bytes)
            .map_err(|err| PhysicsError::SnapshotDeserialize(err.to_string()))
    }
}

/// 角色控制器移动过程中记录的单次环境碰撞信息。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct KccCollision {
    /// 被撞击的环境或动态刚体实体。
    pub hit_entity: Entity,
    /// 碰撞点世界坐标。
    pub point: Vec3,
    /// 被撞击表面世界外法线。
    pub normal: Vec3,
    /// 被撞击对象是否为动态刚体。
    pub is_dynamic: bool,
}

/// 角色控制器单次移动结算结果。
#[derive(Debug, Clone, PartialEq)]
pub struct KccMoveResult {
    /// 实际应用到角色的防穿墙有效位移（含动态平台随动位移）。
    pub effective_translation: Vec3,
    /// 本 Tick 应用的动态平台单权威位移增量（未站在动态平台或起跳时为零向量）。
    pub platform_delta: Vec3,
    /// 本 Tick 应用的动态平台单权威偏航增量（绕 `up` 轴，单位：弧度）。
    pub platform_yaw_delta: f32,
    /// 本 Tick 实际执行的确定性扫掠子步数（`1..=max_horizontal_substeps`）。
    pub substeps_executed: u8,
    /// 移动后是否着地。
    pub grounded: bool,
    /// 移动后是否处于陡坡滑落状态。
    pub is_sliding_down_slope: bool,
    /// 本次步进是否通过土狼时间/跳跃缓冲窗口触发了起跳。
    pub jumped: bool,
    /// 本次步进是否撞击低矮天花板（已触发竖直速度归零防粘顶）。
    pub hit_ceiling: bool,
    /// 移动路径中按时间顺序收集到的碰撞列表。
    pub collisions: Vec<KccCollision>,
}
