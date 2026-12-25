//! 物理子系统对外公开的数据类型、ECS 组件、事件与空间查询结构。
//!
//! 本模块所有公开 API 均严格使用 `unbound-engine-core` 与 `glam` 类型，
//! 不向调用方或玩法层泄漏任何 `rapier3d` 内部类型或句柄。

use glam::{Quat, Vec3};
use serde::{Deserialize, Serialize};
use std::fmt;
use unbound_engine_core::Entity;

/// 物理子系统运行时错误。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PhysicsError {
    /// 碰撞体几何形状参数非法（例如半径非正或三角网格无效）。
    InvalidShape(&'static str),
    /// 物理世界快照序列化失败。
    SnapshotSerialize(String),
    /// 物理世界快照反序列化失败。
    SnapshotDeserialize(String),
    /// 目标实体尚未注册到物理世界。
    EntityNotRegistered(Entity),
}

impl fmt::Display for PhysicsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidShape(reason) => write!(f, "invalid collider shape: {reason}"),
            Self::SnapshotSerialize(msg) => {
                write!(f, "failed to serialize physics snapshot: {msg}")
            }
            Self::SnapshotDeserialize(msg) => {
                write!(f, "failed to deserialize physics snapshot: {msg}")
            }
            Self::EntityNotRegistered(entity) => {
                write!(f, "entity {entity:?} is not registered in physics world")
            }
        }
    }
}

impl std::error::Error for PhysicsError {}

/// 物理世界全局配置。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PhysicsConfig {
    /// 重力加速度向量（单位：m/s^2，默认 Y 轴向下 `-9.81`）。
    pub gravity: Vec3,
    /// 固定物理步长（单位：秒，默认 `1.0 / 60.0`）。
    pub fixed_dt: f32,
    /// 连续碰撞检测（CCD）最大子步数。
    pub max_ccd_substeps: usize,
    /// 约束求解器迭代次数。
    pub num_solver_iterations: usize,
}

impl Default for PhysicsConfig {
    fn default() -> Self {
        Self {
            gravity: Vec3::new(0.0, -9.81, 0.0),
            fixed_dt: 1.0 / 60.0,
            max_ccd_substeps: 1,
            num_solver_iterations: 4,
        }
    }
}

/// 刚体动力学类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RigidBodyType {
    /// 静态刚体：永不移动，用于地面、墙体等场景几何。
    Fixed,
    /// 动态刚体：受重力、外力、冲量与碰撞求解驱动。
    Dynamic,
    /// 基于目标位置的运动学刚体：适合角色控制器（KCC）与移动平台。
    KinematicPositionBased,
    /// 基于速度的运动学刚体。
    KinematicVelocityBased,
}

/// ECS 刚体组件。
///
/// 底层 `RigidBodyHandle` 由 `PhysicsWorld` 私有托管，严禁散存进玩法组件。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RigidBody {
    /// 刚体动力学类型。
    pub body_type: RigidBodyType,
    /// 线性阻尼系数。
    pub linear_damping: f32,
    /// 角速度阻尼系数。
    pub angular_damping: f32,
    /// 重力缩放倍率。
    pub gravity_scale: f32,
    /// 附加质量（千克；仅在 `> 0.0` 时附加到碰撞体密度质量之上）。
    pub additional_mass: f32,
    /// 是否锁定全部旋转自由度。
    pub lock_rotations: bool,
    /// 是否锁定全部平移自由度。
    pub lock_translations: bool,
    /// 是否启用连续碰撞检测（CCD）。
    pub ccd_enabled: bool,
    /// 是否允许刚体休眠。
    pub can_sleep: bool,
    /// 初始或当前同步的线速度。
    pub linear_velocity: Vec3,
    /// 初始或当前同步的角速度。
    pub angular_velocity: Vec3,
}

impl RigidBody {
    /// 创建动态刚体组件。
    #[must_use]
    pub fn dynamic() -> Self {
        Self {
            body_type: RigidBodyType::Dynamic,
            linear_damping: 0.0,
            angular_damping: 0.0,
            gravity_scale: 1.0,
            additional_mass: 0.0,
            lock_rotations: false,
            lock_translations: false,
            ccd_enabled: false,
            can_sleep: true,
            linear_velocity: Vec3::ZERO,
            angular_velocity: Vec3::ZERO,
        }
    }

    /// 创建静态刚体组件。
    #[must_use]
    pub fn fixed() -> Self {
        Self {
            body_type: RigidBodyType::Fixed,
            ..Self::dynamic()
        }
    }

    /// 创建基于目标位置的运动学刚体组件（KCC 默认推荐类型）。
    #[must_use]
    pub fn kinematic_position() -> Self {
        Self {
            body_type: RigidBodyType::KinematicPositionBased,
            can_sleep: false,
            ..Self::dynamic()
        }
    }

    /// 创建基于速度的运动学刚体组件。
    #[must_use]
    pub fn kinematic_velocity() -> Self {
        Self {
            body_type: RigidBodyType::KinematicVelocityBased,
            can_sleep: false,
            ..Self::dynamic()
        }
    }

    /// 设置附加质量（千克）。
    #[must_use]
    pub const fn with_additional_mass(mut self, mass: f32) -> Self {
        self.additional_mass = mass;
        self
    }

    /// 设置线速度。
    #[must_use]
    pub const fn with_linear_velocity(mut self, velocity: Vec3) -> Self {
        self.linear_velocity = velocity;
        self
    }

    /// 设置角速度。
    #[must_use]
    pub const fn with_angular_velocity(mut self, velocity: Vec3) -> Self {
        self.angular_velocity = velocity;
        self
    }

    /// 设置线性阻尼。
    #[must_use]
    pub const fn with_linear_damping(mut self, damping: f32) -> Self {
        self.linear_damping = damping;
        self
    }

    /// 设置重力缩放倍率。
    #[must_use]
    pub const fn with_gravity_scale(mut self, scale: f32) -> Self {
        self.gravity_scale = scale;
        self
    }

    /// 设置是否锁定旋转。
    #[must_use]
    pub const fn with_lock_rotations(mut self, lock: bool) -> Self {
        self.lock_rotations = lock;
        self
    }

    /// 设置是否启用 CCD。
    #[must_use]
    pub const fn with_ccd(mut self, enabled: bool) -> Self {
        self.ccd_enabled = enabled;
        self
    }

    /// 设置是否允许休眠。
    #[must_use]
    pub const fn with_can_sleep(mut self, can_sleep: bool) -> Self {
        self.can_sleep = can_sleep;
        self
    }
}

/// 3D 碰撞体几何形状描述。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum ColliderShape {
    /// 球体（半径）。
    Ball {
        /// 球半径（米）。
        radius: f32,
    },
    /// 长方体（半尺寸）。
    Cuboid {
        /// 沿 X/Y/Z 轴的半长（米）。
        half_extents: Vec3,
    },
    /// 沿 Y 轴竖直的胶囊体（半圆柱高与半径）。
    CapsuleY {
        /// 圆柱段半高（米）。
        half_height: f32,
        /// 半球半径（米）。
        radius: f32,
    },
    /// 沿 X 轴的胶囊体。
    CapsuleX {
        /// 圆柱段半高（米）。
        half_height: f32,
        /// 半球半径（米）。
        radius: f32,
    },
    /// 沿 Z 轴的胶囊体。
    CapsuleZ {
        /// 圆柱段半高（米）。
        half_height: f32,
        /// 半球半径（米）。
        radius: f32,
    },
    /// 沿 Y 轴的圆柱体。
    Cylinder {
        /// 圆柱半高（米）。
        half_height: f32,
        /// 半径（米）。
        radius: f32,
    },
    /// 沿 Y 轴的圆锥体。
    Cone {
        /// 圆锥半高（米）。
        half_height: f32,
        /// 底面半径（米）。
        radius: f32,
    },
    /// 静态三角网格。
    TriMesh {
        /// 顶点数组。
        vertices: Vec<Vec3>,
        /// 三角形索引数组。
        indices: Vec<[u32; 3]>,
    },
    /// 凸包点集。
    ConvexHull {
        /// 用于生成凸包的顶点集合。
        points: Vec<Vec3>,
    },
}

impl ColliderShape {
    /// 返回用于高速防穿子步计算的典型水平特征半径。
    #[must_use]
    pub fn horizontal_radius(&self) -> f32 {
        match self {
            Self::Ball { radius }
            | Self::CapsuleY { radius, .. }
            | Self::Cylinder { radius, .. }
            | Self::Cone { radius, .. } => *radius,
            Self::CapsuleX {
                half_height,
                radius,
            }
            | Self::CapsuleZ {
                half_height,
                radius,
            } => half_height + radius,
            Self::Cuboid { half_extents } => half_extents.x.min(half_extents.z),
            Self::TriMesh { .. } | Self::ConvexHull { .. } => 0.35,
        }
    }
}

/// 碰撞分组掩码（32 位成员位 + 32 位过滤位）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CollisionGroups {
    /// 本碰撞体所属分组位掩码。
    pub memberships: u32,
    /// 允许与之交互的分组位掩码。
    pub filters: u32,
}

impl CollisionGroups {
    /// 全部分组均可交互。
    pub const ALL: Self = Self {
        memberships: u32::MAX,
        filters: u32::MAX,
    };

    /// 零掩码：不归属任何分组且过滤全部交互（全忽略）。
    pub const NONE: Self = Self {
        memberships: 0,
        filters: 0,
    };

    /// 构造自定义碰撞分组。
    #[must_use]
    pub const fn new(memberships: u32, filters: u32) -> Self {
        Self {
            memberships,
            filters,
        }
    }

    /// 判断两组碰撞掩码在对称双向 `AND` 规则下是否允许产生碰撞或触发器交互。
    #[must_use]
    pub const fn interacts_with(self, other: Self) -> bool {
        (self.memberships & other.filters) != 0 && (other.memberships & self.filters) != 0
    }

    /// 判断当前碰撞分组是否为零掩码（成员位或过滤位为 0，与任何碰撞体均不交互）。
    #[must_use]
    pub const fn ignores_all(self) -> bool {
        self.memberships == 0 || self.filters == 0
    }
}

impl Default for CollisionGroups {
    fn default() -> Self {
        Self::ALL
    }
}

/// ECS 碰撞体组件（可挂载于刚体实体，或作为独立静态碰撞体/触发器实体存在）。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Collider {
    /// 碰撞几何形状。
    pub shape: ColliderShape,
    /// 相对所属刚体的局部平移偏移。
    pub local_offset: Vec3,
    /// 相对所属刚体的局部旋转偏移。
    pub local_rotation: Quat,
    /// 密度（kg/m^3）。
    pub density: f32,
    /// 摩擦系数。
    pub friction: f32,
    /// 弹性恢复系数。
    pub restitution: f32,
    /// 是否为触发器（Sensor，仅检测重叠而不产生接触力）。
    pub is_sensor: bool,
    /// 是否启用碰撞/触发器进入与离开事件采集。
    pub active_events: bool,
    /// 碰撞分组过滤掩码。
    pub collision_groups: CollisionGroups,
}

impl Collider {
    /// 根据指定几何形状创建默认碰撞体。
    #[must_use]
    pub fn new(shape: ColliderShape) -> Self {
        Self {
            shape,
            local_offset: Vec3::ZERO,
            local_rotation: Quat::IDENTITY,
            density: 1.0,
            friction: 0.5,
            restitution: 0.0,
            is_sensor: false,
            active_events: true,
            collision_groups: CollisionGroups::ALL,
        }
    }

    /// 创建球形碰撞体。
    #[must_use]
    pub fn ball(radius: f32) -> Self {
        Self::new(ColliderShape::Ball { radius })
    }

    /// 创建长方体碰撞体（传入半长）。
    #[must_use]
    pub fn cuboid(hx: f32, hy: f32, hz: f32) -> Self {
        Self::new(ColliderShape::Cuboid {
            half_extents: Vec3::new(hx, hy, hz),
        })
    }

    /// 创建沿 Y 轴竖直的胶囊体碰撞体（传入圆柱段半高与半径）。
    #[must_use]
    pub fn capsule_y(half_height: f32, radius: f32) -> Self {
        Self::new(ColliderShape::CapsuleY {
            half_height,
            radius,
        })
    }

    /// 设置是否为触发器（Sensor）。
    #[must_use]
    pub const fn with_sensor(mut self, is_sensor: bool) -> Self {
        self.is_sensor = is_sensor;
        self
    }

    /// 设置摩擦系数。
    #[must_use]
    pub const fn with_friction(mut self, friction: f32) -> Self {
        self.friction = friction;
        self
    }

    /// 设置弹性恢复系数。
    #[must_use]
    pub const fn with_restitution(mut self, restitution: f32) -> Self {
        self.restitution = restitution;
        self
    }

    /// 设置密度。
    #[must_use]
    pub const fn with_density(mut self, density: f32) -> Self {
        self.density = density;
        self
    }

    /// 设置是否开启事件派发。
    #[must_use]
    pub const fn with_active_events(mut self, active_events: bool) -> Self {
        self.active_events = active_events;
        self
    }

    /// 设置碰撞分组。
    #[must_use]
    pub const fn with_collision_groups(mut self, groups: CollisionGroups) -> Self {
        self.collision_groups = groups;
        self
    }

    /// 设置局部偏移。
    #[must_use]
    pub const fn with_local_offset(mut self, offset: Vec3) -> Self {
        self.local_offset = offset;
        self
    }
}

/// ECS 外力与冲量输入组件。
///
/// 每次 `FixedUpdate` 步进前被推入物理管线；其中 `impulse` 与 `angular_impulse`
/// 会在消费后自动清零，持续外力 `force` / `torque` 保留直至调用方清零。
#[derive(Debug, Default, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct ExternalForce {
    /// 持续作用在质心上的线性外力（牛顿）。
    pub force: Vec3,
    /// 持续作用在刚体上的外力矩。
    pub torque: Vec3,
    /// 单次生效的线性冲量（消费后清零）。
    pub impulse: Vec3,
    /// 单次生效的角冲量（消费后清零）。
    pub angular_impulse: Vec3,
}

impl ExternalForce {
    /// 构造仅含持续线性外力的组件。
    #[must_use]
    pub const fn from_force(force: Vec3) -> Self {
        Self {
            force,
            torque: Vec3::ZERO,
            impulse: Vec3::ZERO,
            angular_impulse: Vec3::ZERO,
        }
    }

    /// 构造仅含单次线性冲量的组件。
    #[must_use]
    pub const fn from_impulse(impulse: Vec3) -> Self {
        Self {
            force: Vec3::ZERO,
            torque: Vec3::ZERO,
            impulse,
            angular_impulse: Vec3::ZERO,
        }
    }
}

/// 碰撞或触发器事件阶段。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum CollisionEventKind {
    /// 两个碰撞体开始接触或进入触发区。
    Started,
    /// 两个碰撞体结束接触或离开触发区。
    Stopped,
}

/// 刚体碰撞进入/离开事件（通过 `EventBus<CollisionEvent>` 派发）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CollisionEvent {
    /// 规范化排序后的第一个实体（保证 `entity_a <= entity_b`）。
    pub entity_a: Entity,
    /// 规范化排序后的第二个实体。
    pub entity_b: Entity,
    /// 碰撞开始或结束。
    pub kind: CollisionEventKind,
}

/// 触发器（Sensor）进入/离开事件（通过 `EventBus<SensorEvent>` 派发）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SensorEvent {
    /// 触发器所属实体。
    pub sensor_entity: Entity,
    /// 进入或离开触发器的另一方实体。
    pub other_entity: Entity,
    /// 触发器进入或离开。
    pub kind: CollisionEventKind,
}

/// 当前帧持续接触中的规范化刚体接触对（停留态，按 `(entity_a, entity_b)` 全序排列）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ActiveContact {
    /// 规范化排序后的第一个实体（保证 `entity_a <= entity_b`）。
    pub entity_a: Entity,
    /// 规范化排序后的第二个实体。
    pub entity_b: Entity,
}

/// 当前帧持续重叠中的规范化触发器（Sensor）交互对（停留态，按 `(sensor_entity, other_entity)` 全序排列）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ActiveSensorOverlap {
    /// 触发器所属实体（当双方均为触发器时保证 `sensor_entity <= other_entity`）。
    pub sensor_entity: Entity,
    /// 与触发器保持重叠的另一方实体。
    pub other_entity: Entity,
}

/// 场景空间查询过滤器。
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct QueryFilterConfig {
    /// 排除指定实体的刚体与碰撞体（例如射线发射者自身或角色自身）。
    pub exclude_entity: Option<Entity>,
    /// 是否排除动态刚体。
    pub exclude_dynamic: bool,
    /// 是否排除静态刚体。
    pub exclude_fixed: bool,
    /// 是否排除运动学刚体。
    pub exclude_kinematic: bool,
    /// 是否排除触发器（Sensor）。
    pub exclude_sensors: bool,
    /// 可选碰撞分组过滤。
    pub collision_groups: Option<CollisionGroups>,
}

impl QueryFilterConfig {
    /// 排除指定实体。
    #[must_use]
    pub const fn exclude_entity(mut self, entity: Entity) -> Self {
        self.exclude_entity = Some(entity);
        self
    }

    /// 排除触发器（Sensor）。
    #[must_use]
    pub const fn exclude_sensors(mut self) -> Self {
        self.exclude_sensors = true;
        self
    }

    /// 排除动态刚体。
    #[must_use]
    pub const fn exclude_dynamic(mut self) -> Self {
        self.exclude_dynamic = true;
        self
    }

    /// 排除静态刚体。
    #[must_use]
    pub const fn exclude_fixed(mut self) -> Self {
        self.exclude_fixed = true;
        self
    }

    /// 排除运动学刚体。
    #[must_use]
    pub const fn exclude_kinematic(mut self) -> Self {
        self.exclude_kinematic = true;
        self
    }

    /// 设置碰撞分组过滤。
    #[must_use]
    pub const fn with_collision_groups(mut self, groups: CollisionGroups) -> Self {
        self.collision_groups = Some(groups);
        self
    }

    /// 设置层级过滤掩码（仅匹配所属分组 `memberships` 与 `layer_mask` 有交集的碰撞体）。
    #[must_use]
    pub const fn with_layer_mask(mut self, layer_mask: u32) -> Self {
        self.collision_groups = Some(CollisionGroups::new(u32::MAX, layer_mask));
        self
    }

    /// 构造面向相机弹簧臂遮挡检测的默认过滤器：
    /// 排除触发器（Sensor）、动态刚体以及可选的目标角色实体，仅检测静态/运动学场景阻挡体。
    #[must_use]
    pub const fn camera_obstacles(exclude_character: Option<Entity>) -> Self {
        Self {
            exclude_entity: exclude_character,
            exclude_dynamic: true,
            exclude_fixed: false,
            exclude_kinematic: false,
            exclude_sensors: true,
            collision_groups: None,
        }
    }
}

/// 射线检测命中结果。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RaycastHit {
    /// 命中的 ECS 实体。
    pub entity: Entity,
    /// 命中距离（沿射线方向参数 `toi`）。
    pub distance: f32,
    /// 世界空间命中点。
    pub point: Vec3,
    /// 世界空间表面外法线。
    pub normal: Vec3,
}

/// 形状投射（Shapecast）命中结果。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ShapecastHit {
    /// 命中的 ECS 实体。
    pub entity: Entity,
    /// 首次接触的 `time_of_impact`。
    pub distance: f32,
    /// 命中点在被击中碰撞体上的世界坐标。
    pub witness_world: Vec3,
    /// 命中点在投射形状局部空间中的坐标。
    pub witness_local: Vec3,
    /// 被击中碰撞体在命中点的世界外法线。
    pub normal: Vec3,
}

/// 球体扫掠查询描述（纯 CPU 无头原语，供上层组合层桥接至 `render::CameraObstacleQuery`）。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SphereCastQuery {
    /// 扫掠起点（世界空间，通常为相机注视锚点）。
    pub origin: Vec3,
    /// 扫掠方向（内部自动确定性单位化；零向量或非有限值返回 `None`）。
    pub direction: Vec3,
    /// 最大扫掠距离（单位：米，须为正有限值）。
    pub max_distance: f32,
    /// 球体探针半径（单位：米，须为正有限值；相机弹簧臂推荐 `(near * 1.5).max(0.20)`）。
    pub radius: f32,
    /// 空间查询过滤器。
    pub filter: QueryFilterConfig,
}

impl SphereCastQuery {
    /// 构造默认过滤器的球体扫掠查询。
    #[must_use]
    pub const fn new(origin: Vec3, direction: Vec3, max_distance: f32, radius: f32) -> Self {
        Self {
            origin,
            direction,
            max_distance,
            radius,
            filter: QueryFilterConfig {
                exclude_entity: None,
                exclude_dynamic: false,
                exclude_fixed: false,
                exclude_kinematic: false,
                exclude_sensors: true,
                collision_groups: None,
            },
        }
    }

    /// 构造相机遮挡探针球体扫掠查询（自动过滤 Sensor、动态刚体与目标角色自身）。
    #[must_use]
    pub const fn for_camera(
        origin: Vec3,
        direction: Vec3,
        max_distance: f32,
        probe_radius: f32,
        exclude_character: Option<Entity>,
    ) -> Self {
        Self {
            origin,
            direction,
            max_distance,
            radius: probe_radius,
            filter: QueryFilterConfig::camera_obstacles(exclude_character),
        }
    }

    /// 覆盖空间查询过滤器。
    #[must_use]
    pub const fn with_filter(mut self, filter: QueryFilterConfig) -> Self {
        self.filter = filter;
        self
    }
}

/// 球体扫掠命中结果。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SphereCastHit {
    /// 命中的 ECS 实体。
    pub entity: Entity,
    /// 球心沿单位扫掠方向前进的首次接触距离（单位：米，`0.0 <= distance <= max_distance`）。
    pub distance: f32,
    /// 命中点在被击中表面上的世界坐标。
    pub point: Vec3,
    /// 被击中表面在命中点的世界空间外法线。
    pub normal: Vec3,
}

/// 确定性空间重叠查询命中结果（按 `(distance.to_bits(), entity_id)` 升序排列）。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct OverlapHit {
    /// 命中的 ECS 实体。
    pub entity: Entity,
    /// 查询中心到命中碰撞体表面的确定性距离（米，查询中心位于碰撞体内部时为 `0.0`）。
    pub distance: f32,
    /// 命中碰撞体上距离查询中心最近的世界空间点。
    pub closest_point: Vec3,
}

/// 确定性形状扫掠（Sweep）命中结果（按 `(distance.to_bits(), entity_id)` 升序排列）。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SweepHit {
    /// 命中的 ECS 实体。
    pub entity: Entity,
    /// 沿单位扫掠方向前进的首次接触距离（单位：米，`0.0 <= distance <= max_distance`）。
    pub distance: f32,
    /// 命中点在被击中表面上的世界坐标。
    pub point: Vec3,
    /// 被击中表面在命中点的世界空间外法线。
    pub normal: Vec3,
}

/// 地面或墙面法线探测命中结果。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SurfaceProbeHit {
    /// 命中的 ECS 实体。
    pub entity: Entity,
    /// 沿探测方向到接触表面的距离（单位：米）。
    pub distance: f32,
    /// 接触表面的世界空间命中点。
    pub point: Vec3,
    /// 接触表面的世界空间单位外法线。
    pub normal: Vec3,
    /// 表面法线与参考上方向 `up` 的夹角（弧度，`0.0..=PI`）。
    pub slope_angle_radians: f32,
}

/// 确定性批量射线查询条目（携带稳定业务键 `query_id`，保证输出与输入顺序无关）。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct BatchRaycastQuery {
    /// 调用方指定的确定性查询键（结果按 `query_id` 升序排列）。
    pub query_id: u64,
    /// 射线起点（世界空间）。
    pub origin: Vec3,
    /// 射线方向（内部自动确定性单位化；零向量或非有限值返回 `None`）。
    pub direction: Vec3,
    /// 最大检测距离（单位：米，须为正有限值）。
    pub max_distance: f32,
    /// 当起点位于实体内部时是否视为立即命中（`distance = 0.0`）。
    pub solid: bool,
    /// 空间查询过滤器。
    pub filter: QueryFilterConfig,
}

impl BatchRaycastQuery {
    /// 构造批量射线查询条目（默认 `solid = true`，默认全通查询过滤器）。
    #[must_use]
    pub const fn new(query_id: u64, origin: Vec3, direction: Vec3, max_distance: f32) -> Self {
        Self {
            query_id,
            origin,
            direction,
            max_distance,
            solid: true,
            filter: QueryFilterConfig {
                exclude_entity: None,
                exclude_dynamic: false,
                exclude_fixed: false,
                exclude_kinematic: false,
                exclude_sensors: false,
                collision_groups: None,
            },
        }
    }

    /// 设置起点位于实体内部时是否立即命中。
    #[must_use]
    pub const fn with_solid(mut self, solid: bool) -> Self {
        self.solid = solid;
        self
    }

    /// 覆盖空间查询过滤器。
    #[must_use]
    pub const fn with_filter(mut self, filter: QueryFilterConfig) -> Self {
        self.filter = filter;
        self
    }
}

/// 确定性批量射线查询单条结果（按 `query_id` 升序排列，输入顺序无关）。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct BatchRaycastResult {
    /// 对应输入条目的确定性查询键。
    pub query_id: u64,
    /// 最近命中结果（同距按 `entity_id` 确定性决胜；未命中或输入非法时为 `None`）。
    pub hit: Option<RaycastHit>,
}

/// 确定性批量球体扫掠查询条目（携带稳定业务键 `query_id`，保证输出与输入顺序无关）。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct BatchSphereSweepQuery {
    /// 调用方指定的确定性查询键（结果按 `query_id` 升序排列）。
    pub query_id: u64,
    /// 扫掠起点（世界空间）。
    pub origin: Vec3,
    /// 球体半径（单位：米，须为正有限值）。
    pub radius: f32,
    /// 扫掠方向（内部自动确定性单位化；零向量或非有限值返回 `None`）。
    pub direction: Vec3,
    /// 最大扫掠距离（单位：米，须为正有限值）。
    pub max_distance: f32,
    /// 空间查询过滤器。
    pub filter: QueryFilterConfig,
}

impl BatchSphereSweepQuery {
    /// 构造批量球体扫掠查询条目（默认全通查询过滤器）。
    #[must_use]
    pub const fn new(
        query_id: u64,
        origin: Vec3,
        radius: f32,
        direction: Vec3,
        max_distance: f32,
    ) -> Self {
        Self {
            query_id,
            origin,
            radius,
            direction,
            max_distance,
            filter: QueryFilterConfig {
                exclude_entity: None,
                exclude_dynamic: false,
                exclude_fixed: false,
                exclude_kinematic: false,
                exclude_sensors: false,
                collision_groups: None,
            },
        }
    }

    /// 覆盖空间查询过滤器。
    #[must_use]
    pub const fn with_filter(mut self, filter: QueryFilterConfig) -> Self {
        self.filter = filter;
        self
    }
}

/// 确定性批量通用形状投射（Shapecast）查询条目（携带稳定业务键 `query_id`）。
#[derive(Debug, Clone, PartialEq)]
pub struct BatchShapecastQuery {
    /// 调用方指定的确定性查询键（结果按 `query_id` 升序排列）。
    pub query_id: u64,
    /// 待投射碰撞几何形状。
    pub shape: ColliderShape,
    /// 投射起点（世界空间）。
    pub origin: Vec3,
    /// 投射形状初始旋转（非有限四元数将导致该条查询安全返回 `None`）。
    pub rotation: Quat,
    /// 投射方向（内部自动确定性单位化；零向量或非有限值返回 `None`）。
    pub direction: Vec3,
    /// 最大投射距离（单位：米，须为正有限值）。
    pub max_distance: f32,
    /// 空间查询过滤器。
    pub filter: QueryFilterConfig,
}

impl BatchShapecastQuery {
    /// 构造批量通用形状投射查询条目（默认全通查询过滤器）。
    #[must_use]
    pub const fn new(
        query_id: u64,
        shape: ColliderShape,
        origin: Vec3,
        rotation: Quat,
        direction: Vec3,
        max_distance: f32,
    ) -> Self {
        Self {
            query_id,
            shape,
            origin,
            rotation,
            direction,
            max_distance,
            filter: QueryFilterConfig {
                exclude_entity: None,
                exclude_dynamic: false,
                exclude_fixed: false,
                exclude_kinematic: false,
                exclude_sensors: false,
                collision_groups: None,
            },
        }
    }

    /// 覆盖空间查询过滤器。
    #[must_use]
    pub const fn with_filter(mut self, filter: QueryFilterConfig) -> Self {
        self.filter = filter;
        self
    }
}

/// 确定性批量形状/球体扫掠查询单条结果（按 `query_id` 升序排列，输入顺序无关）。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct BatchSweepResult {
    /// 对应输入条目的确定性查询键。
    pub query_id: u64,
    /// 最近命中结果（同距按 `entity_id` 确定性决胜；未命中或输入非法时为 `None`）。
    pub hit: Option<SweepHit>,
}
