//! 物理世界单轨封装（`rapier3d 0.36.x`）：负责刚体/碰撞体句柄私有托管、
//! 四步确定性单向同步管线、场景查询、球体扫掠、KCC 驱动与字节级无损快照恢复。

use crate::determinism::{
    det_acos, det_cos, det_extract_twist_angle, det_quat_from_axis_angle, det_sqrt,
};
use crate::kcc::{KccCollision, KccConfig, KccMoveResult, KccState};
use crate::types::{
    ActiveContact, ActiveSensorOverlap, BatchRaycastQuery, BatchRaycastResult, BatchShapecastQuery,
    BatchSphereSweepQuery, BatchSweepResult, Collider, ColliderShape, CollisionEvent,
    CollisionEventKind, CollisionGroups, ExternalForce, OverlapHit, PhysicsConfig, PhysicsError,
    QueryFilterConfig, RaycastHit, RigidBody, RigidBodyType, SensorEvent, ShapecastHit,
    SphereCastHit, SphereCastQuery, SurfaceProbeHit, SweepHit,
};
use glam::{Quat, Vec3};
use rapier3d::control::CharacterCollision;
use rapier3d::dynamics::{
    CCDSolver, ImpulseJointSet, IntegrationParameters, IslandManager, MultibodyJointSet,
    RigidBodyActivation, RigidBodyBuilder, RigidBodyHandle, RigidBodySet,
    RigidBodyType as RapierBodyType, SoftBodySet, SoftBodyTearEvent,
};
use rapier3d::geometry::{
    BroadPhaseBvh, ColliderBuilder, ColliderHandle, ColliderSet,
    CollisionEvent as RapierCollisionEvent, CollisionEventFlags, ContactPair, Group,
    InteractionGroups, InteractionTestMode, NarrowPhase, Ray, SharedShape,
};
use rapier3d::math::{Pose, Rotation, Vector};
use rapier3d::parry::bounding_volume::BoundingVolume;
use rapier3d::parry::query::ShapeCastOptions;
use rapier3d::pipeline::{
    ActiveEvents, EventHandler, PhysicsPipeline, QueryFilter, QueryFilterFlags,
};
use rapier3d::prelude::ActiveCollisionTypes;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;
use unbound_engine_core::{
    DirtyDomain, DirtySet, Entity, EventRegistry, PieParticipant, Transform, World,
};

/// 刚体线速度安全上限（m/s），兼顾高速投射物（如 200..500 m/s）与数值防溢出。
const MAX_LINEAR_SPEED: f32 = 1.0e4;
/// 刚体角速度安全上限（rad/s）。
const MAX_ANGULAR_SPEED: f32 = 1.0e3;
/// 单步外力/外力矩安全上限（N / N·m）。
const MAX_FORCE_MAGNITUDE: f32 = 1.0e9;
/// 单次线性/角冲量安全上限（N·s）。
const MAX_IMPULSE_MAGNITUDE: f32 = 1.0e8;
/// 附加质量安全下限/上限（kg），防止极小质量求逆溢出或极大质量导致求解器退化。
const MIN_SAFE_MASS: f32 = 1.0e-4;
const MAX_SAFE_MASS: f32 = 1.0e6;
/// 碰撞体非零密度安全下限/上限（kg/m^3）。
const MIN_SAFE_DENSITY: f32 = 1.0e-4;
const MAX_SAFE_DENSITY: f32 = 1.0e6;
/// 阻尼、重力缩放、摩擦与弹性恢复系数的安全上界。
const MAX_SAFE_DAMPING: f32 = 1.0e4;
const MAX_SAFE_GRAVITY_SCALE: f32 = 1.0e3;
const MAX_SAFE_FRICTION: f32 = 1.0e3;
const MAX_SAFE_RESTITUTION: f32 = 2.0;
/// 启用 CCD 的高速刚体自适应子步触发阈值（m/s）。
const HIGH_SPEED_CCD_THRESHOLD: f32 = 50.0;
const EXTREME_SPEED_CCD_THRESHOLD: f32 = 100.0;

/// 单步物理推进收集到的有序碰撞与触发器事件。
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct StepEvents {
    /// 普通刚体碰撞进入/离开事件（已按确定性顺序排列）。
    pub collisions: Vec<CollisionEvent>,
    /// 触发器（Sensor）进入/离开事件（已按确定性顺序排列）。
    pub sensors: Vec<SensorEvent>,
}

/// 内部事件采集器：在 `PhysicsPipeline::step` 期间收集原始碰撞句柄对。
struct RawEventCollector {
    events: Mutex<Vec<RawCollisionRecord>>,
}

#[derive(Debug, Clone, Copy)]
struct RawCollisionRecord {
    h1: (u32, u32),
    h2: (u32, u32),
    started: bool,
    is_sensor: bool,
}

impl RawEventCollector {
    fn new() -> Self {
        Self {
            events: Mutex::new(Vec::new()),
        }
    }

    fn take_all(&self) -> Vec<RawCollisionRecord> {
        match self.events.lock() {
            Ok(mut guard) => std::mem::take(&mut *guard),
            Err(poisoned) => std::mem::take(&mut *poisoned.into_inner()),
        }
    }
}

impl EventHandler for RawEventCollector {
    fn handle_collision_event(
        &self,
        _bodies: &RigidBodySet,
        _colliders: &ColliderSet,
        event: RapierCollisionEvent,
        _contact_pair: Option<&ContactPair>,
    ) {
        let (h1, h2, flags, started) = match event {
            RapierCollisionEvent::Started(a, b, flags) => (a, b, flags, true),
            RapierCollisionEvent::Stopped(a, b, flags) => (a, b, flags, false),
        };
        let record = RawCollisionRecord {
            h1: h1.into_raw_parts(),
            h2: h2.into_raw_parts(),
            started,
            is_sensor: flags.contains(CollisionEventFlags::SENSOR),
        };
        if let Ok(mut guard) = self.events.lock() {
            guard.push(record);
        }
    }

    fn handle_contact_force_event(
        &self,
        _dt: f32,
        _bodies: &RigidBodySet,
        _colliders: &ColliderSet,
        _contact_pair: &ContactPair,
        _total_force_magnitude: f32,
    ) {
        // 接触力阈值事件按需扩展，M1/M2 聚焦碰撞与传感器进入/离开事件。
    }

    fn handle_soft_body_tear_event(&self, _soft_bodies: &SoftBodySet, _event: &SoftBodyTearEvent) {
        // 不启用柔体撕裂事件。
    }
}

/// 可完整序列化的物理世界状态（用于确定性快照与 PIE 零泄漏回滚）。
#[derive(Serialize, Deserialize)]
struct PhysicsWorldState {
    gravity: Vector,
    integration_parameters: IntegrationParameters,
    islands: IslandManager,
    broad_phase: BroadPhaseBvh,
    narrow_phase: NarrowPhase,
    bodies: RigidBodySet,
    colliders: ColliderSet,
    impulse_joints: ImpulseJointSet,
    multibody_joints: MultibodyJointSet,
    soft_bodies: SoftBodySet,
    ccd_solver: CCDSolver,
    entity_to_body: BTreeMap<u64, RigidBodyHandle>,
    body_to_entity: BTreeMap<(u32, u32), u64>,
    entity_to_collider: BTreeMap<u64, ColliderHandle>,
    collider_to_entity: BTreeMap<(u32, u32), u64>,
    step_count: u64,
}

/// 物理世界与全部 KCC 状态的组合快照（序列化借用视图）。
#[derive(Serialize)]
struct FullPhysicsSnapshotRef<'a> {
    world: &'a PhysicsWorldState,
    kcc_states: &'a BTreeMap<u64, KccState>,
}

/// 物理世界与全部 KCC 状态的组合快照（反序列化所有权载体）。
#[derive(Deserialize)]
struct FullPhysicsSnapshot {
    world: PhysicsWorldState,
    kcc_states: BTreeMap<u64, KccState>,
}

/// 单轨 `rapier3d 0.36.x` 物理世界资源。
///
/// 私有托管全部刚体与碰撞体句柄，严禁句柄泄漏至玩法组件；
/// 所有 ECS 对账、外力推入、回写与事件派发均严格按有序 `Entity` 顺序执行。
impl PhysicsWorldState {
    fn from_config(config: &PhysicsConfig) -> Self {
        let mut integration_parameters = IntegrationParameters::default();
        if config.fixed_dt.is_finite() && config.fixed_dt > 0.0 {
            integration_parameters.dt = config.fixed_dt;
        }
        integration_parameters.max_ccd_substeps = config.max_ccd_substeps.max(1);
        integration_parameters.num_solver_iterations = config.num_solver_iterations.max(1);

        Self {
            gravity: to_rapier_vec(sanitize_finite_vec3(config.gravity)),
            integration_parameters,
            islands: IslandManager::new(),
            broad_phase: BroadPhaseBvh::new(),
            narrow_phase: NarrowPhase::new(),
            bodies: RigidBodySet::new(),
            colliders: ColliderSet::new(),
            impulse_joints: ImpulseJointSet::new(),
            multibody_joints: MultibodyJointSet::new(),
            soft_bodies: SoftBodySet::new(),
            ccd_solver: CCDSolver::new(),
            entity_to_body: BTreeMap::new(),
            body_to_entity: BTreeMap::new(),
            entity_to_collider: BTreeMap::new(),
            collider_to_entity: BTreeMap::new(),
            step_count: 0,
        }
    }
}

pub struct PhysicsWorld {
    pipeline: PhysicsPipeline,
    state: PhysicsWorldState,
    initial_config: PhysicsConfig,
    pie_snapshot: Option<Vec<u8>>,
}

impl Default for PhysicsWorld {
    fn default() -> Self {
        Self::new(PhysicsConfig::default())
    }
}

impl PhysicsWorld {
    /// 根据给定配置创建全新的无头确定性物理世界。
    #[must_use]
    pub fn new(config: PhysicsConfig) -> Self {
        let state = PhysicsWorldState::from_config(&config);
        Self {
            pipeline: PhysicsPipeline::new(),
            state,
            initial_config: config,
            pie_snapshot: None,
        }
    }

    /// 返回当前重力向量。
    #[must_use]
    pub fn gravity(&self) -> Vec3 {
        from_rapier_vec(self.state.gravity)
    }

    /// 设置全局重力向量（非有限输入安全清洗为零向量）。
    pub fn set_gravity(&mut self, gravity: Vec3) {
        self.state.gravity = to_rapier_vec(sanitize_finite_vec3(gravity));
    }

    /// 返回已执行的固定物理步进次数。
    #[must_use]
    pub const fn step_count(&self) -> u64 {
        self.state.step_count
    }

    /// 返回当前注册的刚体数量。
    #[must_use]
    pub fn body_count(&self) -> usize {
        self.state.entity_to_body.len()
    }

    /// 返回当前注册的碰撞体数量。
    #[must_use]
    pub fn collider_count(&self) -> usize {
        self.state.entity_to_collider.len()
    }

    /// 查询指定实体当前在物理世界中的位姿（缩放恒为 `Vec3::ONE`）。
    #[must_use]
    pub fn body_transform(&self, entity: Entity) -> Option<Transform> {
        let bits = entity.to_bits().get();
        if let Some(&handle) = self.state.entity_to_body.get(&bits) {
            let body = self.state.bodies.get(handle)?;
            return Some(from_rapier_pose(body.position(), Vec3::ONE));
        }
        let col_handle = self.state.entity_to_collider.get(&bits)?;
        let collider = self.state.colliders.get(*col_handle)?;
        Some(from_rapier_pose(collider.position(), Vec3::ONE))
    }

    /// 查询指定实体在本 Tick 步进后的目标位姿（运动学刚体取 `next_position`，其余取当前 `position`）。
    #[must_use]
    fn body_next_transform(&self, entity: Entity) -> Option<Transform> {
        let bits = entity.to_bits().get();
        if let Some(&handle) = self.state.entity_to_body.get(&bits) {
            let body = self.state.bodies.get(handle)?;
            let pose = if body.is_kinematic() {
                body.next_position()
            } else {
                body.position()
            };
            return Some(from_rapier_pose(pose, Vec3::ONE));
        }
        let col_handle = self.state.entity_to_collider.get(&bits)?;
        let collider = self.state.colliders.get(*col_handle)?;
        Some(from_rapier_pose(collider.position(), Vec3::ONE))
    }

    /// 查询指定实体刚体的当前线速度。
    #[must_use]
    pub fn body_linear_velocity(&self, entity: Entity) -> Option<Vec3> {
        let bits = entity.to_bits().get();
        let handle = self.state.entity_to_body.get(&bits)?;
        let body = self.state.bodies.get(*handle)?;
        Some(from_rapier_vec(body.linvel()))
    }

    /// 查询指定实体刚体的当前角速度。
    #[must_use]
    pub fn body_angular_velocity(&self, entity: Entity) -> Option<Vec3> {
        let bits = entity.to_bits().get();
        let handle = self.state.entity_to_body.get(&bits)?;
        let body = self.state.bodies.get(*handle)?;
        Some(from_rapier_vec(body.angvel()))
    }

    /// 查询指定实体刚体当前是否处于休眠状态（未注册返回 `None`）。
    #[must_use]
    pub fn is_body_sleeping(&self, entity: Entity) -> Option<bool> {
        let bits = entity.to_bits().get();
        let handle = self.state.entity_to_body.get(&bits)?;
        let body = self.state.bodies.get(*handle)?;
        Some(body.is_sleeping())
    }

    /// 确定性唤醒指定实体的动态刚体（同步激活其所属求解岛）。
    pub fn wake_up_body(&mut self, entity: Entity) -> Result<(), PhysicsError> {
        let bits = entity.to_bits().get();
        let handle = *self
            .state
            .entity_to_body
            .get(&bits)
            .ok_or(PhysicsError::EntityNotRegistered(entity))?;
        if self.state.bodies.get(handle).is_none() {
            return Err(PhysicsError::EntityNotRegistered(entity));
        }
        self.state
            .islands
            .wake_up(&mut self.state.bodies, handle, true);
        Ok(())
    }

    /// 将指定实体的动态刚体显式置为休眠状态。
    pub fn sleep_body(&mut self, entity: Entity) -> Result<(), PhysicsError> {
        let bits = entity.to_bits().get();
        let handle = *self
            .state
            .entity_to_body
            .get(&bits)
            .ok_or(PhysicsError::EntityNotRegistered(entity))?;
        let body = self
            .state
            .bodies
            .get_mut(handle)
            .ok_or(PhysicsError::EntityNotRegistered(entity))?;
        if body.is_dynamic() {
            body.sleep();
        }
        Ok(())
    }

    /// 查询指定实体当前生效的碰撞分组掩码。
    #[must_use]
    pub fn collision_groups(&self, entity: Entity) -> Option<CollisionGroups> {
        let bits = entity.to_bits().get();
        let handle = self.state.entity_to_collider.get(&bits)?;
        let collider = self.state.colliders.get(*handle)?;
        let groups = collider.collision_groups();
        Some(CollisionGroups::new(
            groups.memberships.bits(),
            groups.filter.bits(),
        ))
    }

    /// 动态切换指定实体碰撞体的碰撞分组掩码，并确定性唤醒自身与邻接动态刚体。
    pub fn set_collision_groups(
        &mut self,
        entity: Entity,
        groups: CollisionGroups,
    ) -> Result<(), PhysicsError> {
        let bits = entity.to_bits().get();
        let handle = *self
            .state
            .entity_to_collider
            .get(&bits)
            .ok_or(PhysicsError::EntityNotRegistered(entity))?;
        let neighbors = self.collect_neighbor_dynamic_bodies(handle);
        let parent = {
            let collider = self
                .state
                .colliders
                .get_mut(handle)
                .ok_or(PhysicsError::EntityNotRegistered(entity))?;
            collider.set_collision_groups(to_rapier_groups(groups));
            collider.parent()
        };
        self.wake_body_and_neighbors(parent, &neighbors);
        Ok(())
    }

    /// 动态切换指定实体碰撞体的触发器（Sensor）标志，并确定性唤醒自身与邻接动态刚体。
    pub fn set_collider_sensor(
        &mut self,
        entity: Entity,
        is_sensor: bool,
    ) -> Result<(), PhysicsError> {
        let bits = entity.to_bits().get();
        let handle = *self
            .state
            .entity_to_collider
            .get(&bits)
            .ok_or(PhysicsError::EntityNotRegistered(entity))?;
        let neighbors = self.collect_neighbor_dynamic_bodies(handle);
        let parent = {
            let collider = self
                .state
                .colliders
                .get_mut(handle)
                .ok_or(PhysicsError::EntityNotRegistered(entity))?;
            collider.set_sensor(is_sensor);
            collider.set_active_collision_types(sensor_active_collision_types(is_sensor));
            collider.parent()
        };
        self.wake_body_and_neighbors(parent, &neighbors);
        Ok(())
    }

    /// 返回当前帧所有处于持续接触（停留态）的规范化刚体接触对（按 `(entity_a, entity_b)` 全序排列）。
    #[must_use]
    pub fn active_contacts(&self) -> Vec<ActiveContact> {
        let mut contacts = BTreeSet::new();
        for pair in self.state.narrow_phase.contact_pairs() {
            if !pair.has_any_active_contact() {
                continue;
            }
            let Some(entity_1) = self.entity_from_collider_parts(pair.collider1.into_raw_parts())
            else {
                continue;
            };
            let Some(entity_2) = self.entity_from_collider_parts(pair.collider2.into_raw_parts())
            else {
                continue;
            };
            if entity_1 == entity_2 {
                continue;
            }
            let (entity_a, entity_b) = canonicalize_entity_pair(entity_1, entity_2);
            contacts.insert(ActiveContact { entity_a, entity_b });
        }
        contacts.into_iter().collect()
    }

    /// 返回当前帧所有处于持续重叠（停留态）的规范化触发器交互对（按 `(sensor_entity, other_entity)` 全序排列）。
    #[must_use]
    pub fn active_sensor_overlaps(&self) -> Vec<ActiveSensorOverlap> {
        let mut overlaps = BTreeSet::new();
        for (h1, h2, intersecting) in self.state.narrow_phase.intersection_pairs() {
            if !intersecting {
                continue;
            }
            let Some(entity_1) = self.entity_from_collider_parts(h1.into_raw_parts()) else {
                continue;
            };
            let Some(entity_2) = self.entity_from_collider_parts(h2.into_raw_parts()) else {
                continue;
            };
            if entity_1 == entity_2 {
                continue;
            }
            let c1_is_sensor = self
                .state
                .colliders
                .get(h1)
                .is_some_and(rapier3d::geometry::Collider::is_sensor);
            let c2_is_sensor = self
                .state
                .colliders
                .get(h2)
                .is_some_and(rapier3d::geometry::Collider::is_sensor);
            let (sensor_entity, other_entity) =
                canonicalize_sensor_pair(entity_1, c1_is_sensor, entity_2, c2_is_sensor);
            overlaps.insert(ActiveSensorOverlap {
                sensor_entity,
                other_entity,
            });
        }
        overlaps.into_iter().collect()
    }

    /// 查询两个实体当前是否处于持续刚体接触（停留态）。
    #[must_use]
    pub fn is_in_contact(&self, a: Entity, b: Entity) -> bool {
        if a == b {
            return false;
        }
        let (Some(&h1), Some(&h2)) = (
            self.state.entity_to_collider.get(&a.to_bits().get()),
            self.state.entity_to_collider.get(&b.to_bits().get()),
        ) else {
            return false;
        };
        self.state
            .narrow_phase
            .contact_pair(h1, h2)
            .is_some_and(ContactPair::has_any_active_contact)
    }

    /// 查询触发器与另一实体当前是否处于持续重叠（停留态）。
    #[must_use]
    pub fn is_sensor_overlapping(&self, sensor: Entity, other: Entity) -> bool {
        if sensor == other {
            return false;
        }
        let (Some(&h1), Some(&h2)) = (
            self.state.entity_to_collider.get(&sensor.to_bits().get()),
            self.state.entity_to_collider.get(&other.to_bits().get()),
        ) else {
            return false;
        };
        self.state.narrow_phase.intersection_pair(h1, h2) == Some(true)
    }

    /// 设置指定实体刚体的线速度（自动清洗非有限值并钳制至安全速度上限）。
    pub fn set_linear_velocity(
        &mut self,
        entity: Entity,
        velocity: Vec3,
    ) -> Result<(), PhysicsError> {
        let bits = entity.to_bits().get();
        let handle = *self
            .state
            .entity_to_body
            .get(&bits)
            .ok_or(PhysicsError::EntityNotRegistered(entity))?;
        let safe_vel = sanitize_and_clamp_vec3(velocity, MAX_LINEAR_SPEED);
        let body = self
            .state
            .bodies
            .get_mut(handle)
            .ok_or(PhysicsError::EntityNotRegistered(entity))?;
        body.set_linvel(to_rapier_vec(safe_vel), true);
        if safe_vel != Vec3::ZERO {
            self.state
                .islands
                .wake_up(&mut self.state.bodies, handle, true);
        }
        Ok(())
    }

    /// 设置指定实体刚体的角速度（自动清洗非有限值并钳制至安全角速度上限）。
    pub fn set_angular_velocity(
        &mut self,
        entity: Entity,
        velocity: Vec3,
    ) -> Result<(), PhysicsError> {
        let bits = entity.to_bits().get();
        let handle = *self
            .state
            .entity_to_body
            .get(&bits)
            .ok_or(PhysicsError::EntityNotRegistered(entity))?;
        let safe_vel = sanitize_and_clamp_vec3(velocity, MAX_ANGULAR_SPEED);
        let body = self
            .state
            .bodies
            .get_mut(handle)
            .ok_or(PhysicsError::EntityNotRegistered(entity))?;
        body.set_angvel(to_rapier_vec(safe_vel), true);
        if safe_vel != Vec3::ZERO {
            self.state
                .islands
                .wake_up(&mut self.state.bodies, handle, true);
        }
        Ok(())
    }

    /// 对指定实体刚体施加瞬时线性冲量（零/非有限冲量安全忽略，极端冲量受上界与速度钳制保护）。
    pub fn apply_impulse(&mut self, entity: Entity, impulse: Vec3) -> Result<(), PhysicsError> {
        let bits = entity.to_bits().get();
        let handle = *self
            .state
            .entity_to_body
            .get(&bits)
            .ok_or(PhysicsError::EntityNotRegistered(entity))?;
        let safe_impulse = sanitize_and_clamp_vec3(impulse, MAX_IMPULSE_MAGNITUDE);
        if safe_impulse == Vec3::ZERO {
            return Ok(());
        }
        let body = self
            .state
            .bodies
            .get_mut(handle)
            .ok_or(PhysicsError::EntityNotRegistered(entity))?;
        body.apply_impulse(to_rapier_vec(safe_impulse), true);
        clamp_body_velocities(body);
        self.state
            .islands
            .wake_up(&mut self.state.bodies, handle, true);
        Ok(())
    }

    /// 对指定实体刚体施加瞬时角冲量（零/非有限冲量安全忽略，极端冲量受上界与速度钳制保护）。
    pub fn apply_torque_impulse(
        &mut self,
        entity: Entity,
        impulse: Vec3,
    ) -> Result<(), PhysicsError> {
        let bits = entity.to_bits().get();
        let handle = *self
            .state
            .entity_to_body
            .get(&bits)
            .ok_or(PhysicsError::EntityNotRegistered(entity))?;
        let safe_impulse = sanitize_and_clamp_vec3(impulse, MAX_IMPULSE_MAGNITUDE);
        if safe_impulse == Vec3::ZERO {
            return Ok(());
        }
        let body = self
            .state
            .bodies
            .get_mut(handle)
            .ok_or(PhysicsError::EntityNotRegistered(entity))?;
        body.apply_torque_impulse(to_rapier_vec(safe_impulse), true);
        clamp_body_velocities(body);
        self.state
            .islands
            .wake_up(&mut self.state.bodies, handle, true);
        Ok(())
    }

    /// 对指定实体刚体施加外力（零/非有限外力安全忽略，极端外力受上界保护）。
    pub fn apply_force(&mut self, entity: Entity, force: Vec3) -> Result<(), PhysicsError> {
        let bits = entity.to_bits().get();
        let handle = *self
            .state
            .entity_to_body
            .get(&bits)
            .ok_or(PhysicsError::EntityNotRegistered(entity))?;
        let safe_force = sanitize_and_clamp_vec3(force, MAX_FORCE_MAGNITUDE);
        if safe_force == Vec3::ZERO {
            return Ok(());
        }
        let body = self
            .state
            .bodies
            .get_mut(handle)
            .ok_or(PhysicsError::EntityNotRegistered(entity))?;
        body.add_force(to_rapier_vec(safe_force), true);
        self.state
            .islands
            .wake_up(&mut self.state.bodies, handle, true);
        Ok(())
    }

    /// 切换指定实体刚体的连续碰撞检测（CCD）开关。
    pub fn set_ccd_enabled(&mut self, entity: Entity, enabled: bool) -> Result<(), PhysicsError> {
        let bits = entity.to_bits().get();
        let handle = *self
            .state
            .entity_to_body
            .get(&bits)
            .ok_or(PhysicsError::EntityNotRegistered(entity))?;
        let body = self
            .state
            .bodies
            .get_mut(handle)
            .ok_or(PhysicsError::EntityNotRegistered(entity))?;
        body.enable_ccd(enabled);
        Ok(())
    }

    /// 返回当前配置的连续碰撞检测（CCD）最大子步数。
    #[must_use]
    pub const fn max_ccd_substeps(&self) -> usize {
        self.state.integration_parameters.max_ccd_substeps
    }

    /// 设置连续碰撞检测（CCD）最大子步数（至少为 1）。
    pub fn set_max_ccd_substeps(&mut self, substeps: usize) {
        self.state.integration_parameters.max_ccd_substeps = substeps.max(1);
    }

    /// 第 1 步：按确定性 `Entity` 顺序对账 ECS 增删改并清理孤儿句柄，再推入运动学/外力命令。
    pub fn sync_from_ecs(&mut self, world: &mut World, dirty: &mut DirtySet) {
        let alive_entities = world.entities_sorted();
        let mut active_body_bits = BTreeSet::new();
        let mut active_collider_bits = BTreeSet::new();

        for &entity in &alive_entities {
            let bits = entity.to_bits().get();
            if world.get::<RigidBody>(entity).is_ok() {
                active_body_bits.insert(bits);
            }
            if world.get::<Collider>(entity).is_ok() {
                active_collider_bits.insert(bits);
            }
        }

        // 先清理孤儿碰撞体句柄。
        let stale_colliders: Vec<u64> = self
            .state
            .entity_to_collider
            .keys()
            .copied()
            .filter(|bits| !active_collider_bits.contains(bits))
            .collect();
        for bits in stale_colliders {
            self.remove_collider_by_bits(bits);
        }

        // 再清理孤儿刚体句柄（若该实体仍保留 Collider，会同步清除旧挂载映射并在下方重建为独立碰撞体）。
        let stale_bodies: Vec<u64> = self
            .state
            .entity_to_body
            .keys()
            .copied()
            .filter(|bits| !active_body_bits.contains(bits))
            .collect();
        for bits in stale_bodies {
            self.remove_body_by_bits(bits);
        }

        // 消费本步待同步的脏集合。
        let dirty_transforms: BTreeSet<u64> = dirty
            .take(DirtyDomain::Transform)
            .into_iter()
            .map(|e| e.to_bits().get())
            .collect();
        let dirty_physics: BTreeSet<u64> = dirty
            .take(DirtyDomain::Physics)
            .into_iter()
            .map(|e| e.to_bits().get())
            .collect();

        // 按有序实体顺序同步刚体新增与变更。
        for &entity in &alive_entities {
            let bits = entity.to_bits().get();
            let body_comp = match world.get::<RigidBody>(entity) {
                Ok(comp) => (*comp).clone(),
                Err(_) => continue,
            };
            let transform = world
                .get::<Transform>(entity)
                .map(|t| *t)
                .unwrap_or(Transform::IDENTITY);

            if let Some(&handle) = self.state.entity_to_body.get(&bits) {
                let is_transform_dirty = dirty_transforms.contains(&bits);
                let is_physics_dirty = dirty_physics.contains(&bits);
                if let Some(body) = self.state.bodies.get_mut(handle) {
                    if is_transform_dirty {
                        let pose = to_rapier_pose(&transform);
                        match body_comp.body_type {
                            RigidBodyType::KinematicPositionBased => {
                                body.set_next_kinematic_position(pose);
                            }
                            RigidBodyType::Fixed | RigidBodyType::KinematicVelocityBased => {
                                body.set_position(pose, true);
                            }
                            RigidBodyType::Dynamic => {
                                // 动态刚体遵循单向回写原则，仅在显式标记 Physics 脏位时传送。
                                if is_physics_dirty {
                                    body.set_position(pose, true);
                                }
                            }
                        }
                    }
                    if is_physics_dirty {
                        body.set_linear_damping(sanitize_damping(body_comp.linear_damping));
                        body.set_angular_damping(sanitize_damping(body_comp.angular_damping));
                        body.set_gravity_scale(
                            sanitize_gravity_scale(body_comp.gravity_scale),
                            true,
                        );
                        body.set_linvel(
                            to_rapier_vec(sanitize_and_clamp_vec3(
                                body_comp.linear_velocity,
                                MAX_LINEAR_SPEED,
                            )),
                            true,
                        );
                        body.set_angvel(
                            to_rapier_vec(sanitize_and_clamp_vec3(
                                body_comp.angular_velocity,
                                MAX_ANGULAR_SPEED,
                            )),
                            true,
                        );
                        body.enable_ccd(body_comp.ccd_enabled);
                        if !body_comp.can_sleep {
                            *body.activation_mut() = RigidBodyActivation::cannot_sleep();
                        } else if body.activation().normalized_linear_threshold < 0.0 {
                            *body.activation_mut() = RigidBodyActivation::active();
                        }
                    }
                }
                if is_physics_dirty && !body_comp.can_sleep {
                    self.state
                        .islands
                        .wake_up(&mut self.state.bodies, handle, true);
                }
            } else {
                let rb = build_rapier_body(&body_comp, &transform);
                let handle = self.state.bodies.insert(rb);
                self.state.entity_to_body.insert(bits, handle);
                self.state
                    .body_to_entity
                    .insert(handle.into_raw_parts(), bits);
            }
        }

        // 按有序实体顺序同步碰撞体新增与独立碰撞体位姿更新。
        for &entity in &alive_entities {
            let bits = entity.to_bits().get();
            let collider_comp = match world.get::<Collider>(entity) {
                Ok(comp) => (*comp).clone(),
                Err(_) => continue,
            };
            let transform = world
                .get::<Transform>(entity)
                .map(|t| *t)
                .unwrap_or(Transform::IDENTITY);
            let parent_body = self.state.entity_to_body.get(&bits).copied();

            if let Some(&handle) = self.state.entity_to_collider.get(&bits) {
                if parent_body.is_none()
                    && dirty_transforms.contains(&bits)
                    && let Some(collider) = self.state.colliders.get_mut(handle)
                {
                    let world_pose = to_rapier_pose(&Transform {
                        translation: transform.translation
                            + transform.rotation * collider_comp.local_offset,
                        rotation: transform.rotation * collider_comp.local_rotation,
                        scale: Vec3::ONE,
                    });
                    collider.set_position(world_pose);
                }
                if dirty_physics.contains(&bits) {
                    let neighbors = self.collect_neighbor_dynamic_bodies(handle);
                    let parent = if let Some(collider) = self.state.colliders.get_mut(handle) {
                        collider.set_collision_groups(to_rapier_groups(
                            collider_comp.collision_groups,
                        ));
                        collider.set_sensor(collider_comp.is_sensor);
                        collider.set_active_collision_types(sensor_active_collision_types(
                            collider_comp.is_sensor,
                        ));
                        collider.set_active_events(if collider_comp.active_events {
                            ActiveEvents::COLLISION_EVENTS
                        } else {
                            ActiveEvents::empty()
                        });
                        collider.set_friction(sanitize_friction(collider_comp.friction));
                        collider.set_restitution(sanitize_restitution(collider_comp.restitution));
                        collider.parent()
                    } else {
                        None
                    };
                    self.wake_body_and_neighbors(parent, &neighbors);
                }
            } else if let Ok(built) =
                build_rapier_collider(&collider_comp, &transform, parent_body.is_some())
            {
                let handle = if let Some(body_handle) = parent_body {
                    self.state.colliders.insert_with_parent(
                        built,
                        body_handle,
                        &mut self.state.bodies,
                    )
                } else {
                    self.state.colliders.insert(built)
                };
                self.state.entity_to_collider.insert(bits, handle);
                self.state
                    .collider_to_entity
                    .insert(handle.into_raw_parts(), bits);
            }
        }

        // 按有序实体顺序刷新动态刚体外力并消费一次性冲量（组件被移除时同步清零残留力）。
        for &entity in &alive_entities {
            let bits = entity.to_bits().get();
            let Some(&handle) = self.state.entity_to_body.get(&bits) else {
                continue;
            };
            let Some(body) = self.state.bodies.get_mut(handle) else {
                continue;
            };
            if body.is_dynamic() {
                body.reset_forces(false);
                body.reset_torques(false);
            }
            let Ok(mut ext) = world.get_mut::<ExternalForce>(entity) else {
                continue;
            };
            let force = sanitize_and_clamp_vec3(ext.force, MAX_FORCE_MAGNITUDE);
            let torque = sanitize_and_clamp_vec3(ext.torque, MAX_FORCE_MAGNITUDE);
            let impulse = sanitize_and_clamp_vec3(ext.impulse, MAX_IMPULSE_MAGNITUDE);
            let angular_impulse =
                sanitize_and_clamp_vec3(ext.angular_impulse, MAX_IMPULSE_MAGNITUDE);
            let mut should_wake = false;
            if force != Vec3::ZERO {
                body.add_force(to_rapier_vec(force), true);
                should_wake = true;
            }
            if torque != Vec3::ZERO {
                body.add_torque(to_rapier_vec(torque), true);
                should_wake = true;
            }
            if impulse != Vec3::ZERO || !ext.impulse.is_finite() {
                if impulse != Vec3::ZERO {
                    body.apply_impulse(to_rapier_vec(impulse), true);
                    clamp_body_velocities(body);
                    should_wake = true;
                }
                ext.impulse = Vec3::ZERO;
            }
            if angular_impulse != Vec3::ZERO || !ext.angular_impulse.is_finite() {
                if angular_impulse != Vec3::ZERO {
                    body.apply_torque_impulse(to_rapier_vec(angular_impulse), true);
                    clamp_body_velocities(body);
                    should_wake = true;
                }
                ext.angular_impulse = Vec3::ZERO;
            }
            if should_wake {
                self.state
                    .islands
                    .wake_up(&mut self.state.bodies, handle, true);
            }
        }
    }

    /// 第 2 步：以固定步长推进一次物理求解并返回有序碰撞/传感器事件。
    pub fn step(&mut self, dt: f32) -> StepEvents {
        if dt.is_finite() && dt > 0.0 {
            self.state.integration_parameters.dt = dt.clamp(1.0e-5, 1.0);
        }

        // 记录动态刚体步进前安全位姿并检测高速 CCD 刚体，确保异常极端碰撞零 NaN 传播
        // 且高速 CCD 投射物在单步多次反弹下不穿透薄墙（不改写持久化 IntegrationParameters）。
        let mut prev_dynamic_poses: Vec<(RigidBodyHandle, Pose)> = Vec::new();
        let mut max_ccd_speed_sq = 0.0_f32;
        for &handle in self.state.entity_to_body.values() {
            if let Some(body) = self.state.bodies.get(handle)
                && body.is_dynamic()
            {
                prev_dynamic_poses.push((handle, *body.position()));
                if body.is_ccd_enabled() {
                    let v = from_rapier_vec(body.linvel());
                    if v.is_finite() {
                        let speed_sq = v.length_squared();
                        if speed_sq.is_finite() && speed_sq > max_ccd_speed_sq {
                            max_ccd_speed_sq = speed_sq;
                        }
                    }
                }
            }
        }

        let mut step_params = self.state.integration_parameters;
        if max_ccd_speed_sq > EXTREME_SPEED_CCD_THRESHOLD * EXTREME_SPEED_CCD_THRESHOLD {
            step_params.max_ccd_substeps = step_params.max_ccd_substeps.max(8);
        } else if max_ccd_speed_sq > HIGH_SPEED_CCD_THRESHOLD * HIGH_SPEED_CCD_THRESHOLD {
            step_params.max_ccd_substeps = step_params.max_ccd_substeps.max(4);
        }

        let collector = RawEventCollector::new();
        self.pipeline.step(
            self.state.gravity,
            &step_params,
            &mut self.state.islands,
            &mut self.state.broad_phase,
            &mut self.state.narrow_phase,
            &mut self.state.bodies,
            &mut self.state.colliders,
            &mut self.state.impulse_joints,
            &mut self.state.multibody_joints,
            &mut self.state.soft_bodies,
            &mut self.state.ccd_solver,
            &(),
            &collector,
        );
        self.sanitize_dynamic_bodies_post_step(&prev_dynamic_poses);
        self.state.step_count = self.state.step_count.saturating_add(1);

        let raw_events = collector.take_all();
        let mut step_events = StepEvents::default();

        for raw in raw_events {
            let Some(entity_1) = self.entity_from_collider_parts(raw.h1) else {
                continue;
            };
            let Some(entity_2) = self.entity_from_collider_parts(raw.h2) else {
                continue;
            };
            if entity_1 == entity_2 {
                continue;
            }
            let kind = if raw.started {
                CollisionEventKind::Started
            } else {
                CollisionEventKind::Stopped
            };

            if raw.is_sensor {
                let c1_is_sensor = self
                    .state
                    .colliders
                    .get(ColliderHandle::from_raw_parts(raw.h1.0, raw.h1.1))
                    .is_some_and(rapier3d::geometry::Collider::is_sensor);
                let c2_is_sensor = self
                    .state
                    .colliders
                    .get(ColliderHandle::from_raw_parts(raw.h2.0, raw.h2.1))
                    .is_some_and(rapier3d::geometry::Collider::is_sensor);
                let (sensor_entity, other_entity) =
                    canonicalize_sensor_pair(entity_1, c1_is_sensor, entity_2, c2_is_sensor);
                step_events.sensors.push(SensorEvent {
                    sensor_entity,
                    other_entity,
                    kind,
                });
            } else {
                let (entity_a, entity_b) = canonicalize_entity_pair(entity_1, entity_2);
                step_events.collisions.push(CollisionEvent {
                    entity_a,
                    entity_b,
                    kind,
                });
            }
        }

        // 对事件列表按确定性全序排列并去重，确保跨运行事件序列 100% 一致。
        step_events.collisions.sort();
        step_events.collisions.dedup();
        step_events.sensors.sort();
        step_events.sensors.dedup();

        step_events
    }

    /// 第 3 步：单向回写动态与运动学刚体的最新位姿到 ECS `Transform` 组件。
    pub fn sync_to_ecs(&self, world: &mut World, dirty: &mut DirtySet) {
        for (&bits, &handle) in &self.state.entity_to_body {
            let Some(entity) = Entity::from_bits(bits) else {
                continue;
            };
            let Some(body) = self.state.bodies.get(handle) else {
                continue;
            };
            if !body.is_dynamic() && !body.is_kinematic() {
                continue;
            }
            let pose = body.position();
            if let Ok(mut transform) = world.get_mut::<Transform>(entity) {
                let new_pos = from_rapier_vec(pose.translation);
                let new_rot = from_rapier_rot(pose.rotation);
                if transform.translation != new_pos || transform.rotation != new_rot {
                    transform.translation = new_pos;
                    transform.rotation = new_rot;
                    dirty.mark(DirtyDomain::Transform, entity);
                }
            }
            if let Ok(mut rb) = world.get_mut::<RigidBody>(entity) {
                rb.linear_velocity = from_rapier_vec(body.linvel());
                rb.angular_velocity = from_rapier_vec(body.angvel());
            }
        }
    }

    /// 第 4 步：将有序物理事件派发至 `EventRegistry` 中的对应 `EventBus`。
    pub fn dispatch_events(events: StepEvents, registry: &mut EventRegistry) {
        for event in events.collisions {
            registry.send(event);
        }
        for event in events.sensors {
            registry.send(event);
        }
    }

    /// 移动指定的 3D 运动学角色实体（无外部推箱回调的便捷入口）。
    pub fn move_character(
        &mut self,
        entity: Entity,
        config: &KccConfig,
        state: &mut KccState,
        desired_translation: Vec3,
        jump_pressed: bool,
        dt: f32,
    ) -> Result<KccMoveResult, PhysicsError> {
        self.move_character_with_callback(
            entity,
            config,
            state,
            desired_translation,
            jump_pressed,
            dt,
            |_| {},
        )
    }

    /// 移动指定的 3D 运动学角色实体，支持斜坡攀爬/滑落、自动上台阶、贴地吸附、
    /// 高速 4 子步防穿、动态平台单权威位姿/偏航跟随与推动动态刚体回调。
    #[expect(
        clippy::too_many_arguments,
        reason = "KCC movement entry requires explicit entity, config, state, input, dt, and push callback"
    )]
    pub fn move_character_with_callback(
        &mut self,
        entity: Entity,
        config: &KccConfig,
        state: &mut KccState,
        desired_translation: Vec3,
        jump_pressed: bool,
        dt: f32,
        mut on_push_dynamic: impl FnMut(&KccCollision),
    ) -> Result<KccMoveResult, PhysicsError> {
        let bits = entity.to_bits().get();
        let body_handle = *self
            .state
            .entity_to_body
            .get(&bits)
            .ok_or(PhysicsError::EntityNotRegistered(entity))?;
        let collider_handle = *self
            .state
            .entity_to_collider
            .get(&bits)
            .ok_or(PhysicsError::EntityNotRegistered(entity))?;

        let character_shape = self
            .state
            .colliders
            .get(collider_handle)
            .ok_or(PhysicsError::EntityNotRegistered(entity))?
            .shared_shape()
            .clone();

        let mut current_pose = *self
            .state
            .bodies
            .get(body_handle)
            .ok_or(PhysicsError::EntityNotRegistered(entity))?
            .position();

        let desired_translation = sanitize_finite_vec3(desired_translation);
        let dt = sanitize_dt(dt, self.state.integration_parameters.dt);
        if !state.vertical_velocity.is_finite() {
            state.vertical_velocity = 0.0;
        }
        if let Some((prev_pos, prev_rot)) = state.last_support_pose
            && (!prev_pos.is_finite() || !prev_rot.is_finite())
        {
            state.last_support_pose = None;
        }

        let local_extents = character_shape.compute_local_aabb().extents();
        let approx_radius = (local_extents.x.min(local_extents.z) * 0.5).max(0.1);
        let max_substeps = usize::from(config.max_horizontal_substeps.max(1));
        let up = det_normalize_vec3(config.up).unwrap_or(Vec3::Y);
        let offset_abs = config.offset.resolve(local_extents.y);
        let support_probe_dist = offset_abs + 0.06;
        let (max_slope_climb_angle, min_slope_slide_angle) = config.sanitized_slope_angles();
        let min_walkable_cos = det_cos(max_slope_climb_angle).max(0.5);
        let min_slide_cos = det_cos(min_slope_slide_angle).clamp(0.05, min_walkable_cos);

        // 1. Evaluate integer-tick coyote time and jump buffer windows.
        let was_grounded = state.grounded;
        let had_jump_buffer_this_tick = state.jump_buffer_ticks_remaining > 0 || jump_pressed;
        let mut jumped = state.tick_jump_window(config, jump_pressed);

        let mut total_effective = Vec3::ZERO;
        let mut platform_delta = Vec3::ZERO;
        let mut platform_yaw_delta = 0.0_f32;
        let mut substeps_executed: u8 = 0;

        // 2. Apply single-authority prev_iso -> curr_pose carry if the support already moved.
        if state.grounded
            && !jumped
            && let (Some(support_ent), Some((prev_pos, prev_rot))) =
                (state.support_entity(), state.last_support_pose)
            && let Some(curr_support) = self.body_transform(support_ent)
            && (curr_support.translation != prev_pos || curr_support.rotation != prev_rot)
        {
            let char_pos = from_rapier_vec(current_pose.translation);
            let (raw_delta, raw_yaw) = compute_platform_carry(
                char_pos,
                prev_pos,
                prev_rot,
                curr_support.translation,
                curr_support.rotation,
                up,
            );
            let (applied_delta, carry_steps) = self.sweep_platform_carry(
                config,
                &character_shape,
                &mut current_pose,
                raw_delta,
                dt,
                up,
                approx_radius,
                max_substeps,
                body_handle,
                collider_handle,
                support_ent,
            );
            total_effective += applied_delta;
            platform_delta += applied_delta;
            platform_yaw_delta += raw_yaw;
            substeps_executed = substeps_executed.max(carry_steps);
        }

        // 3. Character desired translation with deterministic horizontal substeps.
        let suppress_snap = jumped || state.should_suppress_snap(desired_translation, up);
        let suppress_autostep = state.is_sliding_down_slope && !was_grounded && !jumped;
        let controller = config.to_rapier_controller_with_options(suppress_snap, suppress_autostep);
        let substeps = compute_substeps(desired_translation, up, approx_radius, max_substeps);
        substeps_executed = substeps_executed.max(substeps as u8);

        let sub_dt = dt / (substeps as f32);
        let mut sub_desired = desired_translation / (substeps as f32);
        let filter = QueryFilter::default()
            .exclude_rigid_body(body_handle)
            .exclude_collider(collider_handle)
            .exclude_sensors();

        // Temporarily zero velocity on KinematicPositionBased bodies during Step 3 so Rapier's
        // move_shape neither stalls on moving platforms nor double-applies our prev_iso carry.
        // Rapier ignores set_linvel/set_angvel on KinematicPositionBased bodies, so we briefly
        // toggle to KinematicVelocityBased while zeroing and restoring.
        let mut saved_kinematic_vels: Vec<(RigidBodyHandle, Pose, Vector, Vector)> = Vec::new();
        for &handle in self.state.entity_to_body.values() {
            if handle == body_handle {
                continue;
            }
            if let Some(body) = self.state.bodies.get_mut(handle)
                && body.body_type() == RapierBodyType::KinematicPositionBased
            {
                let linvel = body.linvel();
                let angvel = body.angvel();
                if linvel != Vector::ZERO || angvel != Vector::ZERO {
                    let next_pos = *body.next_position();
                    saved_kinematic_vels.push((handle, next_pos, linvel, angvel));
                    body.set_body_type(RapierBodyType::KinematicVelocityBased, false);
                    body.set_linvel(Vector::ZERO, false);
                    body.set_angvel(Vector::ZERO, false);
                }
            }
        }

        const CEILING_NORMAL_DOT_THRESHOLD: f32 = -0.5;
        let mut grounded = false;
        let mut is_sliding_down_slope = false;
        let mut hit_ceiling = false;
        let mut accumulated_wall_normals: Vec<Vec3> = Vec::new();
        let mut raw_collisions: Vec<CharacterCollision> = Vec::new();
        let mut public_collisions: Vec<KccCollision> = Vec::new();

        for _ in 0..substeps {
            let mut step_raw_collisions: Vec<CharacterCollision> = Vec::new();
            let movement = {
                let query_pipeline = self.state.broad_phase.as_query_pipeline(
                    self.state.narrow_phase.query_dispatcher(),
                    &self.state.bodies,
                    &self.state.colliders,
                    filter,
                );
                controller.move_shape(
                    sub_dt,
                    &query_pipeline,
                    character_shape.as_ref(),
                    &current_pose,
                    to_rapier_vec(sub_desired),
                    |collision| step_raw_collisions.push(collision),
                )
            };

            let mut step_trans = sanitize_finite_vec3(from_rapier_vec(movement.translation));
            let mut step_grounded = movement.grounded;
            let mut step_sliding = movement.is_sliding_down_slope;

            // Steep-slope + stair junction anti-jitter: if an ungrounded character sliding on a
            // steep slope (> min_slope_slide_angle) gets kicked upward without jumping, re-solve
            // this substep with a slide-only controller (autostep & snap disabled). Grounded stair
            // climbs keep `step_grounded == true` and are never interrupted.
            let hit_steep_slope = step_raw_collisions.iter().any(|c| {
                let cos_up = sanitize_finite_vec3(from_rapier_vec(c.hit.normal1)).dot(up);
                cos_up > 0.05 && cos_up < min_slide_cos
            });
            if !jumped
                && !step_grounded
                && hit_steep_slope
                && (step_sliding || state.is_sliding_down_slope)
                && sub_desired.dot(up) <= 0.0
                && step_trans.dot(up) > 0.01
            {
                let slide_only = config.to_rapier_slide_only_controller();
                let mut retry_collisions: Vec<CharacterCollision> = Vec::new();
                let retry = {
                    let query_pipeline = self.state.broad_phase.as_query_pipeline(
                        self.state.narrow_phase.query_dispatcher(),
                        &self.state.bodies,
                        &self.state.colliders,
                        filter,
                    );
                    slide_only.move_shape(
                        sub_dt,
                        &query_pipeline,
                        character_shape.as_ref(),
                        &current_pose,
                        to_rapier_vec(sub_desired),
                        |collision| retry_collisions.push(collision),
                    )
                };
                step_trans = sanitize_finite_vec3(from_rapier_vec(retry.translation));
                step_grounded = retry.grounded;
                step_sliding = true;
                step_raw_collisions = retry_collisions;
            }

            // Recover from Rapier floor-snag when the capsule rests slightly inside `offset`
            // of a walkable surface and `move_shape` stalls with zero horizontal progress.
            let horiz_desired = sub_desired - up * sub_desired.dot(up);
            let horiz_applied = step_trans - up * step_trans.dot(up);
            let floor_only_hits = !step_raw_collisions.is_empty()
                && step_raw_collisions.iter().all(|c| {
                    sanitize_finite_vec3(from_rapier_vec(c.hit.normal1)).dot(up) >= min_walkable_cos
                });
            if step_grounded
                && floor_only_hits
                && horiz_desired.length_squared() > 1.0e-8
                && horiz_applied.length_squared() <= horiz_desired.length_squared() * 0.01
            {
                let lift = (offset_abs * 0.15).clamp(0.001, 0.005);
                let query_pipeline = self.state.broad_phase.as_query_pipeline(
                    self.state.narrow_phase.query_dispatcher(),
                    &self.state.bodies,
                    &self.state.colliders,
                    filter,
                );
                let ceiling_blocked = query_pipeline
                    .cast_shape(
                        &current_pose,
                        to_rapier_vec(up),
                        character_shape.as_ref(),
                        ShapeCastOptions {
                            max_time_of_impact: lift + 1.0e-4,
                            target_distance: 0.0,
                            stop_at_penetration: true,
                            compute_impact_geometry_on_penetration: true,
                        },
                    )
                    .is_some();
                if !ceiling_blocked {
                    let mut lifted_pose = current_pose;
                    lifted_pose.translation += to_rapier_vec(up * lift);
                    let mut retry_collisions: Vec<CharacterCollision> = Vec::new();
                    let retry = controller.move_shape(
                        sub_dt,
                        &query_pipeline,
                        character_shape.as_ref(),
                        &lifted_pose,
                        to_rapier_vec(sub_desired),
                        |collision| retry_collisions.push(collision),
                    );
                    let retry_trans = sanitize_finite_vec3(from_rapier_vec(retry.translation));
                    let retry_horiz = retry_trans - up * retry_trans.dot(up);
                    if retry_horiz.length_squared() > horiz_applied.length_squared() {
                        step_trans = up * lift + retry_trans;
                        step_grounded = retry.grounded;
                        step_sliding = retry.is_sliding_down_slope;
                        step_raw_collisions = retry_collisions;
                    }
                }
            }

            // Low ceiling bonk detection: zero positive vertical velocity and strip upward
            // motion on remaining substeps to prevent ceiling sticking.
            let desired_up = sub_desired.dot(up);
            if desired_up > 1.0e-5
                && step_raw_collisions.iter().any(|c| {
                    sanitize_finite_vec3(from_rapier_vec(c.hit.normal1)).dot(up)
                        <= CEILING_NORMAL_DOT_THRESHOLD
                })
            {
                hit_ceiling = true;
                if state.vertical_velocity > 0.0 {
                    state.vertical_velocity = 0.0;
                }
                state.suppress_snap_ticks = 0;
                sub_desired -= up * desired_up;
            }

            // Record distinct horizontal wall normals deterministically across substeps for
            // inner-corner slide recovery.
            for collision in &step_raw_collisions {
                let normal = sanitize_finite_vec3(from_rapier_vec(collision.hit.normal1));
                if normal.dot(up).abs() < min_walkable_cos {
                    let horiz = normal - up * normal.dot(up);
                    if let Some(h_normal) = det_normalize_vec3(horiz)
                        && accumulated_wall_normals.len() < 4
                        && accumulated_wall_normals
                            .iter()
                            .all(|existing| existing.dot(h_normal) < 0.85)
                    {
                        accumulated_wall_normals.push(h_normal);
                    }
                }
            }

            current_pose.translation += to_rapier_vec(step_trans);
            total_effective += step_trans;
            grounded = step_grounded;
            is_sliding_down_slope = step_sliding || (is_sliding_down_slope && !step_grounded);

            if config.slide
                && (step_raw_collisions.len() >= 2 || accumulated_wall_normals.len() >= 2)
            {
                let corner_delta = self.resolve_narrow_corner_residual(
                    config,
                    &character_shape,
                    &mut current_pose,
                    sub_desired,
                    step_trans,
                    sub_dt,
                    up,
                    min_walkable_cos,
                    filter,
                    &step_raw_collisions,
                    &accumulated_wall_normals,
                );
                total_effective += corner_delta;
            }

            for c in &step_raw_collisions {
                if let Some(hit_entity) = self.entity_from_collider_parts(c.handle.into_raw_parts())
                {
                    let is_dynamic = self
                        .state
                        .colliders
                        .get(c.handle)
                        .and_then(rapier3d::geometry::Collider::parent)
                        .and_then(|p| self.state.bodies.get(p))
                        .is_some_and(rapier3d::dynamics::RigidBody::is_dynamic);

                    let info = KccCollision {
                        hit_entity,
                        point: sanitize_finite_vec3(from_rapier_vec(c.hit.witness1)),
                        normal: sanitize_finite_vec3(from_rapier_vec(c.hit.normal1)),
                        is_dynamic,
                    };
                    if is_dynamic {
                        on_push_dynamic(&info);
                    }
                    public_collisions.push(info);
                }
            }
            raw_collisions.extend(step_raw_collisions);
        }

        // 3b. Deterministic steep-slope sliding pass: guarantees smooth downhill slide without
        //     jitter or climbing when pushing into slopes steeper than min_slope_slide_angle.
        if !jumped && (!grounded || is_sliding_down_slope) && desired_translation.dot(up) <= 0.0 {
            let (slide_delta, slid) = self.apply_steep_slope_slide(
                config,
                &character_shape,
                &mut current_pose,
                desired_translation,
                total_effective,
                dt,
                up,
                min_slide_cos,
                filter,
                &public_collisions,
            );
            total_effective += slide_delta;
            if slid {
                is_sliding_down_slope = true;
            }
        }

        for (handle, next_pos, linvel, angvel) in saved_kinematic_vels {
            if let Some(body) = self.state.bodies.get_mut(handle) {
                body.set_linvel(linvel, false);
                body.set_angvel(angvel, false);
                body.set_body_type(RapierBodyType::KinematicPositionBased, false);
                body.set_next_kinematic_position(next_pos);
            }
        }

        // 4. Deterministic step-down snap for downhill transitions and stationary grounding.
        let mut probed_support: Option<Entity> = None;
        if was_grounded && !jumped && !suppress_snap && !grounded && !is_sliding_down_slope {
            if let Some(snap_dist) = config.step_down_snap_distance(local_extents.y)
                && let Some((ent, normal, toi)) = self.probe_support_below(
                    &character_shape,
                    &current_pose,
                    up,
                    snap_dist + offset_abs,
                    filter,
                )
                && normal.dot(up) >= min_walkable_cos
            {
                let drop = (toi - offset_abs).max(0.0);
                if drop.is_finite() && drop <= snap_dist {
                    let snap_delta = -up * drop;
                    current_pose.translation += to_rapier_vec(snap_delta);
                    total_effective += snap_delta;
                    grounded = true;
                    probed_support = Some(ent);
                }
            } else if desired_translation.length_squared() <= 1.0e-12
                && let Some((ent, normal, _)) = self.probe_support_below(
                    &character_shape,
                    &current_pose,
                    up,
                    support_probe_dist,
                    filter,
                )
                && normal.dot(up) >= min_walkable_cos
            {
                grounded = true;
                probed_support = Some(ent);
            }
        }

        // 5. Consume buffered jump immediately on landing tick.
        if !jumped && !was_grounded && grounded && had_jump_buffer_this_tick {
            state.trigger_buffered_landing_jump(config);
            jumped = true;
            grounded = false;
        }

        // Keep grounded == false during post-jump snap suppression window.
        let final_grounded = if jumped || state.suppress_snap_ticks > 0 {
            false
        } else {
            grounded
        };

        // 6. Identify authoritative ground support entity (handles multi-platform handoffs).
        let support = if final_grounded {
            self.resolve_ground_support(
                &character_shape,
                &current_pose,
                up,
                local_extents.y * 0.5 + support_probe_dist,
                support_probe_dist,
                min_walkable_cos,
                filter,
                &public_collisions,
                probed_support,
            )
        } else {
            None
        };

        // 7. 若脚下支撑体为本 Tick 即将随 step() 推进的运动学平台（next_position != position），
        //    在角色相对平台完成位移后再以排除支撑体过滤单次施加 curr_pose -> next_pose 增量，
        //    确保本 Tick 结束后角色与平台零滞后对齐且绝无双重累加。
        if final_grounded
            && !jumped
            && let Some(support_ent) = support
            && let (Some(curr_support), Some(next_support)) = (
                self.body_transform(support_ent),
                self.body_next_transform(support_ent),
            )
            && (next_support.translation != curr_support.translation
                || next_support.rotation != curr_support.rotation)
        {
            let char_pos = from_rapier_vec(current_pose.translation);
            let (raw_delta, raw_yaw) = compute_platform_carry(
                char_pos,
                curr_support.translation,
                curr_support.rotation,
                next_support.translation,
                next_support.rotation,
                up,
            );
            let (applied_delta, carry_steps) = self.sweep_platform_carry(
                config,
                &character_shape,
                &mut current_pose,
                raw_delta,
                dt,
                up,
                approx_radius,
                max_substeps,
                body_handle,
                collider_handle,
                support_ent,
            );
            total_effective += applied_delta;
            platform_delta += applied_delta;
            platform_yaw_delta += raw_yaw;
            substeps_executed = substeps_executed.max(carry_steps);
        }

        // 8. 施加平台偏航增量至角色朝向（同时回传给 KccState / KccMoveResult 供锁定旋转场景使用）。
        if platform_yaw_delta.abs() > 1.0e-7 {
            let yaw_quat = det_quat_from_axis_angle(up, platform_yaw_delta);
            let next_rot = det_normalize_quat(yaw_quat * from_rapier_rot(current_pose.rotation));
            current_pose.rotation = to_rapier_rot(next_rot);
        }

        // 9. 推动沿途撞击到的动态刚体。
        if config.apply_impulses_to_dynamic_bodies && !raw_collisions.is_empty() {
            let mut query_pipeline_mut = self.state.broad_phase.as_query_pipeline_mut(
                self.state.narrow_phase.query_dispatcher(),
                &mut self.state.bodies,
                &mut self.state.colliders,
                filter,
            );
            let safe_mass = if config.character_mass.is_finite() {
                config.character_mass.max(1.0)
            } else {
                70.0
            };
            controller.solve_character_collision_impulses(
                dt,
                &mut query_pipeline_mut,
                character_shape.as_ref(),
                safe_mass,
                &raw_collisions,
            );
        }

        // 10. 更新运动学刚体目标位姿与 KCC 接地/支撑体 prev_iso 状态。
        if let Some(body) = self.state.bodies.get_mut(body_handle) {
            body.set_next_kinematic_position(current_pose);
        }

        state.grounded = final_grounded;
        state.is_sliding_down_slope = is_sliding_down_slope;
        state.hit_ceiling = hit_ceiling;
        if hit_ceiling && state.vertical_velocity > 0.0 {
            state.vertical_velocity = 0.0;
        }
        state.last_effective_translation = total_effective;
        state.last_platform_delta = platform_delta;
        state.last_platform_yaw_delta = platform_yaw_delta;
        state.set_support_entity(support);
        state.last_support_pose = support
            .and_then(|ent| self.body_next_transform(ent))
            .map(|t| (t.translation, t.rotation));

        state.finish_tick();

        Ok(KccMoveResult {
            effective_translation: total_effective,
            platform_delta,
            platform_yaw_delta,
            substeps_executed: substeps_executed.max(1),
            grounded: state.grounded,
            is_sliding_down_slope,
            jumped,
            hit_ceiling,
            collisions: public_collisions,
        })
    }

    /// 射线检测：返回最近命中的碰撞体实体、距离、命中点与表面法线。
    #[must_use]
    pub fn raycast(
        &self,
        origin: Vec3,
        direction: Vec3,
        max_distance: f32,
        solid: bool,
        filter: &QueryFilterConfig,
    ) -> Option<RaycastHit> {
        let dir = det_normalize_vec3(direction)?;
        if !origin.is_finite() || !max_distance.is_finite() || max_distance <= 0.0 {
            return None;
        }
        let ray = Ray::new(to_rapier_vec(origin), to_rapier_vec(dir));
        let query_pipeline = self.state.broad_phase.as_query_pipeline(
            self.state.narrow_phase.query_dispatcher(),
            &self.state.bodies,
            &self.state.colliders,
            self.build_query_filter(filter),
        );
        let (handle, intersection) =
            query_pipeline.cast_ray_and_get_normal(&ray, max_distance, solid)?;
        let entity = self.entity_from_collider_parts(handle.into_raw_parts())?;
        let point = from_rapier_vec(ray.point_at(intersection.time_of_impact));
        Some(RaycastHit {
            entity,
            distance: intersection.time_of_impact,
            point,
            normal: from_rapier_vec(intersection.normal),
        })
    }

    /// 射线穿透检测：返回射线路径上命中的所有实体，按 `(distance, entity)` 确定性排序。
    #[must_use]
    pub fn raycast_all(
        &self,
        origin: Vec3,
        direction: Vec3,
        max_distance: f32,
        solid: bool,
        filter: &QueryFilterConfig,
    ) -> Vec<RaycastHit> {
        let Some(dir) = det_normalize_vec3(direction) else {
            return Vec::new();
        };
        if !origin.is_finite() || !max_distance.is_finite() || max_distance <= 0.0 {
            return Vec::new();
        }
        let ray = Ray::new(to_rapier_vec(origin), to_rapier_vec(dir));
        let query_pipeline = self.state.broad_phase.as_query_pipeline(
            self.state.narrow_phase.query_dispatcher(),
            &self.state.bodies,
            &self.state.colliders,
            self.build_query_filter(filter),
        );
        let mut hits = Vec::new();
        for (handle, _, intersection) in query_pipeline.intersect_ray(ray, max_distance, solid) {
            if let Some(entity) = self.entity_from_collider_parts(handle.into_raw_parts()) {
                let distance = canonical_distance(intersection.time_of_impact);
                hits.push(RaycastHit {
                    entity,
                    distance,
                    point: sanitize_finite_vec3(from_rapier_vec(ray.point_at(distance))),
                    normal: sanitize_finite_vec3(from_rapier_vec(intersection.normal)),
                });
            }
        }
        hits.sort_by_key(|hit| deterministic_hit_key(hit.distance, hit.entity));
        hits
    }

    /// 形状投射（Shapecast / 扫掠检测）：返回首个命中的碰撞体实体与接触几何。
    #[must_use]
    pub fn shapecast(
        &self,
        shape: &ColliderShape,
        origin: Vec3,
        rotation: Quat,
        velocity: Vec3,
        max_toi: f32,
        filter: &QueryFilterConfig,
    ) -> Option<ShapecastHit> {
        if !origin.is_finite()
            || !rotation.is_finite()
            || !velocity.is_finite()
            || !max_toi.is_finite()
            || max_toi <= 0.0
        {
            return None;
        }
        let shared = build_shared_shape(shape).ok()?;
        let pose = to_rapier_pose(&Transform {
            translation: origin,
            rotation,
            scale: Vec3::ONE,
        });
        let options = ShapeCastOptions {
            max_time_of_impact: max_toi,
            target_distance: 0.0,
            stop_at_penetration: true,
            compute_impact_geometry_on_penetration: true,
        };
        let query_pipeline = self.state.broad_phase.as_query_pipeline(
            self.state.narrow_phase.query_dispatcher(),
            &self.state.bodies,
            &self.state.colliders,
            self.build_query_filter(filter),
        );
        let (handle, hit) =
            query_pipeline.cast_shape(&pose, to_rapier_vec(velocity), shared.as_ref(), options)?;
        let entity = self.entity_from_collider_parts(handle.into_raw_parts())?;
        Some(ShapecastHit {
            entity,
            distance: hit.time_of_impact,
            witness_world: from_rapier_vec(hit.witness1),
            witness_local: from_rapier_vec(hit.witness2),
            normal: from_rapier_vec(hit.normal1),
        })
    }

    /// 纯 CPU 无头球体扫掠查询原语（`SphereCast`）：从 `origin` 沿单位方向 `direction`
    /// 扫掠半径为 `radius` 的球体至多 `max_distance` 米，返回首个命中的实体与精确接触距离。
    ///
    /// 若起点已与阻挡体发生穿透，立即返回 `distance = 0.0` 以防近裁剪面穿模。
    #[must_use]
    pub fn sphere_cast(
        &self,
        origin: Vec3,
        direction: Vec3,
        max_distance: f32,
        radius: f32,
        filter: &QueryFilterConfig,
    ) -> Option<SphereCastHit> {
        let dir = det_normalize_vec3(direction)?;
        if !origin.is_finite()
            || !max_distance.is_finite()
            || max_distance <= 0.0
            || !radius.is_finite()
            || radius <= 0.0
        {
            return None;
        }
        let hit = self.shapecast(
            &ColliderShape::Ball { radius },
            origin,
            Quat::IDENTITY,
            dir,
            max_distance,
            filter,
        )?;
        Some(SphereCastHit {
            entity: hit.entity,
            distance: hit.distance.clamp(0.0, max_distance),
            point: hit.witness_world,
            normal: hit.normal,
        })
    }

    /// 使用结构化 [`SphereCastQuery`] 执行球体扫掠查询。
    #[must_use]
    pub fn sphere_cast_query(&self, query: &SphereCastQuery) -> Option<SphereCastHit> {
        self.sphere_cast(
            query.origin,
            query.direction,
            query.max_distance,
            query.radius,
            &query.filter,
        )
    }

    /// 面向 `render::CameraObstacleQuery` 的相机遮挡球体扫掠便捷桥接：
    /// 若在 `max_distance` 内命中阻挡体，直接返回球心首次接触距离（米）。
    #[must_use]
    pub fn camera_sphere_cast_distance(
        &self,
        origin: Vec3,
        direction: Vec3,
        max_distance: f32,
        probe_radius: f32,
        filter: &QueryFilterConfig,
    ) -> Option<f32> {
        self.sphere_cast(origin, direction, max_distance, probe_radius, filter)
            .map(|hit| hit.distance)
    }

    /// 形状重叠查询：返回与给定形状相交的所有实体（按 `Entity` 升序排列）。
    #[must_use]
    pub fn intersect_shape(
        &self,
        shape: &ColliderShape,
        position: Vec3,
        rotation: Quat,
        filter: &QueryFilterConfig,
    ) -> Vec<Entity> {
        if !position.is_finite() || !rotation.is_finite() {
            return Vec::new();
        }
        let Ok(shared) = build_shared_shape(shape) else {
            return Vec::new();
        };
        let pose = to_rapier_pose(&Transform {
            translation: position,
            rotation,
            scale: Vec3::ONE,
        });
        let query_pipeline = self.state.broad_phase.as_query_pipeline(
            self.state.narrow_phase.query_dispatcher(),
            &self.state.bodies,
            &self.state.colliders,
            self.build_query_filter(filter),
        );
        let mut entities = BTreeSet::new();
        for (handle, _) in query_pipeline.intersect_shape(pose, shared.as_ref()) {
            if let Some(entity) = self.entity_from_collider_parts(handle.into_raw_parts()) {
                entities.insert(entity);
            }
        }
        entities.into_iter().collect()
    }

    /// 点包含查询：返回包含给定世界空间点的所有碰撞体实体（按 `Entity` 升序排列）。
    #[must_use]
    pub fn intersect_point(&self, point: Vec3, filter: &QueryFilterConfig) -> Vec<Entity> {
        if !point.is_finite() {
            return Vec::new();
        }
        let query_pipeline = self.state.broad_phase.as_query_pipeline(
            self.state.narrow_phase.query_dispatcher(),
            &self.state.bodies,
            &self.state.colliders,
            self.build_query_filter(filter),
        );
        let mut entities = BTreeSet::new();
        for (handle, _) in query_pipeline.intersect_point(to_rapier_vec(point)) {
            if let Some(entity) = self.entity_from_collider_parts(handle.into_raw_parts()) {
                entities.insert(entity);
            }
        }
        entities.into_iter().collect()
    }

    /// 确定性通用形状重叠查询：返回所有相交碰撞体并严格按 `(distance.to_bits(), entity_id)` 升序排列。
    #[must_use]
    pub fn overlap_shape(
        &self,
        shape: &ColliderShape,
        position: Vec3,
        rotation: Quat,
        filter: &QueryFilterConfig,
    ) -> Vec<OverlapHit> {
        if !position.is_finite() || !rotation.is_finite() {
            return Vec::new();
        }
        let Ok(shared) = build_shared_shape(shape) else {
            return Vec::new();
        };
        let pose = to_rapier_pose(&Transform {
            translation: position,
            rotation,
            scale: Vec3::ONE,
        });
        let query_pipeline = self.state.broad_phase.as_query_pipeline(
            self.state.narrow_phase.query_dispatcher(),
            &self.state.bodies,
            &self.state.colliders,
            self.build_query_filter(filter),
        );
        let query_center = to_rapier_vec(position);
        let mut best_by_entity: BTreeMap<u64, OverlapHit> = BTreeMap::new();

        for (handle, collider) in query_pipeline.intersect_shape(pose, shared.as_ref()) {
            let Some(entity) = self.entity_from_collider_parts(handle.into_raw_parts()) else {
                continue;
            };
            let projection =
                collider
                    .shape()
                    .project_point(collider.position(), query_center, true);
            let closest_point = sanitize_finite_vec3(from_rapier_vec(projection.point));
            let distance = if projection.is_inside {
                0.0
            } else {
                canonical_distance(det_sqrt((closest_point - position).length_squared()))
            };
            let hit = OverlapHit {
                entity,
                distance,
                closest_point,
            };
            let bits = entity.to_bits().get();
            match best_by_entity.get(&bits) {
                Some(existing)
                    if deterministic_hit_key(existing.distance, existing.entity)
                        <= deterministic_hit_key(hit.distance, hit.entity) => {}
                _ => {
                    best_by_entity.insert(bits, hit);
                }
            }
        }

        let mut hits: Vec<OverlapHit> = best_by_entity.into_values().collect();
        hits.sort_by_key(|hit| deterministic_hit_key(hit.distance, hit.entity));
        hits
    }

    /// 确定性球体重叠查询（按 `(distance.to_bits(), entity_id)` 升序排列）。
    #[must_use]
    pub fn overlap_sphere(
        &self,
        center: Vec3,
        radius: f32,
        filter: &QueryFilterConfig,
    ) -> Vec<OverlapHit> {
        self.overlap_shape(
            &ColliderShape::Ball { radius },
            center,
            Quat::IDENTITY,
            filter,
        )
    }

    /// 确定性胶囊体重叠查询（沿局部 Y 轴竖直胶囊经 `rotation` 旋转，按 `(distance.to_bits(), entity_id)` 排序）。
    #[must_use]
    pub fn overlap_capsule(
        &self,
        center: Vec3,
        rotation: Quat,
        half_height: f32,
        radius: f32,
        filter: &QueryFilterConfig,
    ) -> Vec<OverlapHit> {
        self.overlap_shape(
            &ColliderShape::CapsuleY {
                half_height,
                radius,
            },
            center,
            rotation,
            filter,
        )
    }

    /// 确定性 AABB 重叠查询（按 `(distance.to_bits(), entity_id)` 升序排列；非法/倒置包围盒返回空）。
    #[must_use]
    pub fn overlap_aabb(
        &self,
        min: Vec3,
        max: Vec3,
        filter: &QueryFilterConfig,
    ) -> Vec<OverlapHit> {
        let Some((center, half_extents)) = aabb_center_and_half_extents(min, max) else {
            return Vec::new();
        };
        self.overlap_shape(
            &ColliderShape::Cuboid { half_extents },
            center,
            Quat::IDENTITY,
            filter,
        )
    }

    /// 确定性通用形状全命中扫掠查询：返回路径上所有命中并严格按 `(distance.to_bits(), entity_id)` 升序排列。
    #[must_use]
    pub fn sweep_shape_all(
        &self,
        shape: &ColliderShape,
        origin: Vec3,
        rotation: Quat,
        direction: Vec3,
        max_distance: f32,
        filter: &QueryFilterConfig,
    ) -> Vec<SweepHit> {
        let Some(dir) = det_normalize_vec3(direction) else {
            return Vec::new();
        };
        if !origin.is_finite()
            || !rotation.is_finite()
            || !max_distance.is_finite()
            || max_distance <= 0.0
        {
            return Vec::new();
        }
        let Ok(shared) = build_shared_shape(shape) else {
            return Vec::new();
        };

        let start_pose = to_rapier_pose(&Transform {
            translation: origin,
            rotation,
            scale: Vec3::ONE,
        });
        let end_pose = to_rapier_pose(&Transform {
            translation: origin + dir * max_distance,
            rotation,
            scale: Vec3::ONE,
        });
        let swept_aabb = shared
            .compute_aabb(&start_pose)
            .merged(&shared.compute_aabb(&end_pose));

        let broad_pipeline = self.state.broad_phase.as_query_pipeline(
            self.state.narrow_phase.query_dispatcher(),
            &self.state.bodies,
            &self.state.colliders,
            self.build_query_filter(filter),
        );
        let mut candidates: BTreeMap<u64, ColliderHandle> = BTreeMap::new();
        for (handle, _) in broad_pipeline.intersect_aabb_conservative(swept_aabb) {
            if let Some(entity) = self.entity_from_collider_parts(handle.into_raw_parts()) {
                candidates.insert(entity.to_bits().get(), handle);
            }
        }

        let options = ShapeCastOptions {
            max_time_of_impact: max_distance,
            target_distance: 0.0,
            stop_at_penetration: true,
            compute_impact_geometry_on_penetration: true,
        };
        let mut hits = Vec::new();

        for (entity_bits, target_handle) in candidates {
            let Some(entity) = Entity::from_bits(entity_bits) else {
                continue;
            };
            let predicate =
                |handle: ColliderHandle, _: &rapier3d::geometry::Collider| handle == target_handle;
            let target_pipeline = self.state.broad_phase.as_query_pipeline(
                self.state.narrow_phase.query_dispatcher(),
                &self.state.bodies,
                &self.state.colliders,
                QueryFilter::default().predicate(&predicate),
            );
            if let Some((_, hit)) = target_pipeline.cast_shape(
                &start_pose,
                to_rapier_vec(dir),
                shared.as_ref(),
                options,
            ) {
                let distance = canonical_distance(hit.time_of_impact.clamp(0.0, max_distance));
                let point = sanitize_finite_vec3(from_rapier_vec(hit.witness1));
                let normal = det_normalize_vec3(from_rapier_vec(hit.normal1)).unwrap_or(Vec3::ZERO);
                hits.push(SweepHit {
                    entity,
                    distance,
                    point,
                    normal,
                });
            }
        }

        hits.sort_by_key(|hit| deterministic_hit_key(hit.distance, hit.entity));
        hits
    }

    /// 确定性通用形状最近扫掠查询（同距按 `entity_id` 严格确定性决胜）。
    #[must_use]
    pub fn sweep_shape(
        &self,
        shape: &ColliderShape,
        origin: Vec3,
        rotation: Quat,
        direction: Vec3,
        max_distance: f32,
        filter: &QueryFilterConfig,
    ) -> Option<SweepHit> {
        self.sweep_shape_all(shape, origin, rotation, direction, max_distance, filter)
            .into_iter()
            .next()
    }

    /// 确定性球体全命中扫掠查询（按 `(distance.to_bits(), entity_id)` 升序排列）。
    #[must_use]
    pub fn sweep_sphere_all(
        &self,
        origin: Vec3,
        radius: f32,
        direction: Vec3,
        max_distance: f32,
        filter: &QueryFilterConfig,
    ) -> Vec<SweepHit> {
        self.sweep_shape_all(
            &ColliderShape::Ball { radius },
            origin,
            Quat::IDENTITY,
            direction,
            max_distance,
            filter,
        )
    }

    /// 确定性球体最近扫掠查询（同距按 `entity_id` 确定性决胜）。
    #[must_use]
    pub fn sweep_sphere(
        &self,
        origin: Vec3,
        radius: f32,
        direction: Vec3,
        max_distance: f32,
        filter: &QueryFilterConfig,
    ) -> Option<SweepHit> {
        self.sweep_sphere_all(origin, radius, direction, max_distance, filter)
            .into_iter()
            .next()
    }

    /// 确定性胶囊体全命中扫掠查询（按 `(distance.to_bits(), entity_id)` 升序排列）。
    #[must_use]
    #[expect(
        clippy::too_many_arguments,
        reason = "capsule sweep requires explicit origin, orientation, dimensions, direction, distance, and filter"
    )]
    pub fn sweep_capsule_all(
        &self,
        origin: Vec3,
        rotation: Quat,
        half_height: f32,
        radius: f32,
        direction: Vec3,
        max_distance: f32,
        filter: &QueryFilterConfig,
    ) -> Vec<SweepHit> {
        self.sweep_shape_all(
            &ColliderShape::CapsuleY {
                half_height,
                radius,
            },
            origin,
            rotation,
            direction,
            max_distance,
            filter,
        )
    }

    /// 确定性胶囊体最近扫掠查询（同距按 `entity_id` 确定性决胜）。
    #[must_use]
    #[expect(
        clippy::too_many_arguments,
        reason = "capsule sweep requires explicit origin, orientation, dimensions, direction, distance, and filter"
    )]
    pub fn sweep_capsule(
        &self,
        origin: Vec3,
        rotation: Quat,
        half_height: f32,
        radius: f32,
        direction: Vec3,
        max_distance: f32,
        filter: &QueryFilterConfig,
    ) -> Option<SweepHit> {
        self.sweep_capsule_all(
            origin,
            rotation,
            half_height,
            radius,
            direction,
            max_distance,
            filter,
        )
        .into_iter()
        .next()
    }

    /// 确定性 AABB 全命中扫掠查询（按 `(distance.to_bits(), entity_id)` 升序排列）。
    #[must_use]
    pub fn sweep_aabb_all(
        &self,
        min: Vec3,
        max: Vec3,
        direction: Vec3,
        max_distance: f32,
        filter: &QueryFilterConfig,
    ) -> Vec<SweepHit> {
        let Some((center, half_extents)) = aabb_center_and_half_extents(min, max) else {
            return Vec::new();
        };
        self.sweep_shape_all(
            &ColliderShape::Cuboid { half_extents },
            center,
            Quat::IDENTITY,
            direction,
            max_distance,
            filter,
        )
    }

    /// 确定性 AABB 最近扫掠查询（同距按 `entity_id` 确定性决胜）。
    #[must_use]
    pub fn sweep_aabb(
        &self,
        min: Vec3,
        max: Vec3,
        direction: Vec3,
        max_distance: f32,
        filter: &QueryFilterConfig,
    ) -> Option<SweepHit> {
        self.sweep_aabb_all(min, max, direction, max_distance, filter)
            .into_iter()
            .next()
    }

    /// 确定性批量射线查询：对输入切片按 `(query_id, canonical_query_key)` 排序后执行，
    /// 输出严格按确定性键升序排列且与输入顺序无关；对非有限坐标/零方向/负距离零 panic 返回 `None`。
    #[must_use]
    pub fn raycast_batch(&self, queries: &[BatchRaycastQuery]) -> Vec<BatchRaycastResult> {
        let mut order: Vec<usize> = (0..queries.len()).collect();
        order.sort_by_key(|&idx| {
            let q = &queries[idx];
            (
                q.query_id,
                canonical_vec3_bits(q.origin),
                canonical_vec3_bits(q.direction),
                canonical_f32_bits(q.max_distance),
                q.solid,
                query_filter_sort_key(&q.filter),
            )
        });

        let mut results = Vec::with_capacity(order.len());
        for idx in order {
            let q = &queries[idx];
            let hit = self
                .raycast_all(q.origin, q.direction, q.max_distance, q.solid, &q.filter)
                .into_iter()
                .next();
            results.push(BatchRaycastResult {
                query_id: q.query_id,
                hit,
            });
        }
        results
    }

    /// 确定性批量球体扫掠查询：对输入切片按 `(query_id, canonical_query_key)` 排序后执行，
    /// 输出严格按确定性键升序排列且与输入顺序无关；对非有限输入/零方向/非正半径或距离零 panic 返回 `None`。
    #[must_use]
    pub fn sweep_sphere_batch(&self, queries: &[BatchSphereSweepQuery]) -> Vec<BatchSweepResult> {
        let mut order: Vec<usize> = (0..queries.len()).collect();
        order.sort_by_key(|&idx| {
            let q = &queries[idx];
            (
                q.query_id,
                canonical_vec3_bits(q.origin),
                canonical_f32_bits(q.radius),
                canonical_vec3_bits(q.direction),
                canonical_f32_bits(q.max_distance),
                query_filter_sort_key(&q.filter),
            )
        });

        let mut results = Vec::with_capacity(order.len());
        for idx in order {
            let q = &queries[idx];
            let hit = self.sweep_sphere(q.origin, q.radius, q.direction, q.max_distance, &q.filter);
            results.push(BatchSweepResult {
                query_id: q.query_id,
                hit,
            });
        }
        results
    }

    /// 确定性批量通用形状投射（Shapecast）查询：对输入切片按 `(query_id, canonical_query_key)` 排序后执行，
    /// 输出严格按确定性键升序排列且与输入顺序无关；对非法几何/非有限输入/零方向/负距离零 panic 返回 `None`。
    #[must_use]
    pub fn shapecast_batch(&self, queries: &[BatchShapecastQuery]) -> Vec<BatchSweepResult> {
        let mut order: Vec<usize> = (0..queries.len()).collect();
        order.sort_by_key(|&idx| {
            let q = &queries[idx];
            (
                q.query_id,
                canonical_vec3_bits(q.origin),
                canonical_quat_bits(q.rotation),
                canonical_vec3_bits(q.direction),
                canonical_f32_bits(q.max_distance),
                query_filter_sort_key(&q.filter),
            )
        });

        let mut results = Vec::with_capacity(order.len());
        for idx in order {
            let q = &queries[idx];
            let hit = self.sweep_shape(
                &q.shape,
                q.origin,
                q.rotation,
                q.direction,
                q.max_distance,
                &q.filter,
            );
            results.push(BatchSweepResult {
                query_id: q.query_id,
                hit,
            });
        }
        results
    }

    /// 确定性地面法线探测：沿 `-up` 执行球体扫掠（`probe_radius == 0.0` 时退化为射线），
    /// 返回最近且坡度角 `<= max_slope_angle` 的可行走地面信息。
    #[must_use]
    pub fn probe_ground(
        &self,
        origin: Vec3,
        probe_radius: f32,
        max_distance: f32,
        up: Vec3,
        max_slope_angle: f32,
        filter: &QueryFilterConfig,
    ) -> Option<SurfaceProbeHit> {
        let unit_up = det_normalize_vec3(up)?;
        if !origin.is_finite()
            || !probe_radius.is_finite()
            || probe_radius < 0.0
            || !max_distance.is_finite()
            || max_distance <= 0.0
            || !max_slope_angle.is_finite()
        {
            return None;
        }
        let min_ground_cos = det_cos(max_slope_angle.clamp(0.0, std::f32::consts::FRAC_PI_2));

        let candidates: Vec<SweepHit> = if probe_radius > 0.0 {
            self.sweep_sphere_all(origin, probe_radius, -unit_up, max_distance, filter)
        } else {
            self.raycast_all(origin, -unit_up, max_distance, true, filter)
                .into_iter()
                .map(|hit| SweepHit {
                    entity: hit.entity,
                    distance: hit.distance,
                    point: hit.point,
                    normal: det_normalize_vec3(hit.normal).unwrap_or(Vec3::ZERO),
                })
                .collect()
        };

        for hit in candidates {
            let Some(normal) = det_normalize_vec3(hit.normal) else {
                continue;
            };
            let cos_up = normal.dot(unit_up);
            if cos_up >= min_ground_cos {
                return Some(SurfaceProbeHit {
                    entity: hit.entity,
                    distance: hit.distance,
                    point: hit.point,
                    normal,
                    slope_angle_radians: det_acos(cos_up),
                });
            }
        }
        None
    }

    /// 确定性墙面法线探测：沿 `direction` 执行球体扫掠（`probe_radius == 0.0` 时退化为射线），
    /// 返回最近且相对 `up` 夹角满足 `|normal · up| <= cos(min_wall_angle)` 的墙面信息。
    #[must_use]
    #[expect(
        clippy::too_many_arguments,
        reason = "wall probe requires explicit origin, direction, radius, distance, up axis, min wall angle, and filter"
    )]
    pub fn probe_wall(
        &self,
        origin: Vec3,
        direction: Vec3,
        probe_radius: f32,
        max_distance: f32,
        up: Vec3,
        min_wall_angle: f32,
        filter: &QueryFilterConfig,
    ) -> Option<SurfaceProbeHit> {
        let unit_dir = det_normalize_vec3(direction)?;
        let unit_up = det_normalize_vec3(up)?;
        if !origin.is_finite()
            || !probe_radius.is_finite()
            || probe_radius < 0.0
            || !max_distance.is_finite()
            || max_distance <= 0.0
            || !min_wall_angle.is_finite()
        {
            return None;
        }
        let max_wall_abs_cos = det_cos(min_wall_angle.clamp(0.0, std::f32::consts::FRAC_PI_2));

        let candidates: Vec<SweepHit> = if probe_radius > 0.0 {
            self.sweep_sphere_all(origin, probe_radius, unit_dir, max_distance, filter)
        } else {
            self.raycast_all(origin, unit_dir, max_distance, true, filter)
                .into_iter()
                .map(|hit| SweepHit {
                    entity: hit.entity,
                    distance: hit.distance,
                    point: hit.point,
                    normal: det_normalize_vec3(hit.normal).unwrap_or(Vec3::ZERO),
                })
                .collect()
        };

        for hit in candidates {
            let Some(normal) = det_normalize_vec3(hit.normal) else {
                continue;
            };
            let cos_up = normal.dot(unit_up);
            if cos_up.abs() <= max_wall_abs_cos {
                return Some(SurfaceProbeHit {
                    entity: hit.entity,
                    distance: hit.distance,
                    point: hit.point,
                    normal,
                    slope_angle_radians: det_acos(cos_up),
                });
            }
        }
        None
    }

    /// 将当前物理世界完整状态序列化为紧凑的确定性二进制快照（MessagePack）。
    pub fn to_snapshot_bytes(&self) -> Result<Vec<u8>, PhysicsError> {
        rmp_serde::to_vec(&self.state)
            .map_err(|err| PhysicsError::SnapshotSerialize(err.to_string()))
    }

    /// 从快照字节流重建完全隔离的物理世界，校验内部句柄表一致性后可直接继续确定性步进。
    pub fn from_snapshot_bytes(bytes: &[u8]) -> Result<Self, PhysicsError> {
        let state: PhysicsWorldState = rmp_serde::from_slice(bytes)
            .map_err(|err| PhysicsError::SnapshotDeserialize(err.to_string()))?;
        validate_state_integrity(&state)?;
        let initial_config = PhysicsConfig {
            gravity: from_rapier_vec(state.gravity),
            fixed_dt: state.integration_parameters.dt,
            max_ccd_substeps: state.integration_parameters.max_ccd_substeps,
            num_solver_iterations: state.integration_parameters.num_solver_iterations,
        };
        Ok(Self {
            pipeline: PhysicsPipeline::new(),
            state,
            initial_config,
            pie_snapshot: None,
        })
    }

    /// 将快照字节流原地恢复至当前 `PhysicsWorld` 实例，同时重置临时求解管线（支撑 PIE 零泄漏回滚）。
    pub fn restore_from_snapshot_bytes(&mut self, bytes: &[u8]) -> Result<(), PhysicsError> {
        let restored = Self::from_snapshot_bytes(bytes)?;
        self.pipeline = restored.pipeline;
        self.state = restored.state;
        Ok(())
    }

    /// 将物理世界与 ECS 中全部 `KccState` 组件打包序列化为单一确定性二进制快照。
    pub fn to_snapshot_with_kcc_bytes(&self, world: &World) -> Result<Vec<u8>, PhysicsError> {
        let mut kcc_states = BTreeMap::new();
        for entity in world.query_entities_sorted::<&KccState>() {
            if let Ok(state) = world.get::<KccState>(entity) {
                kcc_states.insert(entity.to_bits().get(), (*state).clone());
            }
        }
        let payload = FullPhysicsSnapshotRef {
            world: &self.state,
            kcc_states: &kcc_states,
        };
        rmp_serde::to_vec(&payload).map_err(|err| PhysicsError::SnapshotSerialize(err.to_string()))
    }

    /// 从组合快照字节流原地无损恢复物理世界、全部 `KccState` 组件，并单向回写 ECS 位姿与速度。
    pub fn restore_snapshot_with_kcc_bytes(
        &mut self,
        world: &mut World,
        dirty: &mut DirtySet,
        bytes: &[u8],
    ) -> Result<(), PhysicsError> {
        let snapshot: FullPhysicsSnapshot = rmp_serde::from_slice(bytes)
            .map_err(|err| PhysicsError::SnapshotDeserialize(err.to_string()))?;
        validate_state_integrity(&snapshot.world)?;

        self.pipeline = PhysicsPipeline::new();
        self.state = snapshot.world;

        for (bits, kcc_state) in snapshot.kcc_states {
            if let Some(entity) = Entity::from_bits(bits)
                && let Ok(mut world_state) = world.get_mut::<KccState>(entity)
            {
                *world_state = kcc_state;
            }
        }
        self.sync_to_ecs(world, dirty);
        Ok(())
    }

    /// 克隆一份完全隔离的物理世界副本（用于快照 PIE 试玩隔离）。
    pub fn clone_for_pie(&self) -> Result<Self, PhysicsError> {
        let bytes = self.to_snapshot_bytes()?;
        Self::from_snapshot_bytes(&bytes)
    }

    /// 计算物理世界完整快照的 `blake3` 摘要哈希（对齐分层世界哈希 `physics_hash`）。
    pub fn state_hash(&self) -> Result<[u8; 32], PhysicsError> {
        let bytes = self.to_snapshot_bytes()?;
        Ok(*blake3::hash(&bytes).as_bytes())
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "platform carry sweep requires explicit character pose, shape, delta, and support exclusion handles"
    )]
    fn sweep_platform_carry(
        &self,
        config: &KccConfig,
        character_shape: &SharedShape,
        current_pose: &mut Pose,
        carry_delta: Vec3,
        dt: f32,
        up: Vec3,
        approx_radius: f32,
        max_substeps: usize,
        body_handle: RigidBodyHandle,
        collider_handle: ColliderHandle,
        support_entity: Entity,
    ) -> (Vec3, u8) {
        if carry_delta.length_squared() <= 1.0e-12 {
            return (Vec3::ZERO, 0);
        }

        let support_bits = support_entity.to_bits().get();
        let support_body = self.state.entity_to_body.get(&support_bits).copied();
        let support_collider = self.state.entity_to_collider.get(&support_bits).copied();
        let predicate = |handle: ColliderHandle, collider: &rapier3d::geometry::Collider| -> bool {
            if handle == collider_handle || Some(handle) == support_collider {
                return false;
            }
            if let Some(parent) = collider.parent()
                && (parent == body_handle || Some(parent) == support_body)
            {
                return false;
            }
            true
        };
        let carry_filter = QueryFilter::default()
            .exclude_sensors()
            .predicate(&predicate);
        let carry_controller = config.to_rapier_controller(true);

        let substeps = compute_substeps(carry_delta, up, approx_radius, max_substeps);
        let sub_dt = dt / (substeps as f32);
        let sub_delta = carry_delta / (substeps as f32);
        let mut applied = Vec3::ZERO;

        for _ in 0..substeps {
            let query_pipeline = self.state.broad_phase.as_query_pipeline(
                self.state.narrow_phase.query_dispatcher(),
                &self.state.bodies,
                &self.state.colliders,
                carry_filter,
            );
            let movement = carry_controller.move_shape(
                sub_dt,
                &query_pipeline,
                character_shape.as_ref(),
                current_pose,
                to_rapier_vec(sub_delta),
                |_| {},
            );
            let step_applied = sanitize_finite_vec3(from_rapier_vec(movement.translation));
            current_pose.translation += to_rapier_vec(step_applied);
            applied += step_applied;
        }

        (applied, substeps as u8)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "narrow corner resolution requires pose, displacement, and collision context"
    )]
    fn resolve_narrow_corner_residual(
        &self,
        config: &KccConfig,
        character_shape: &SharedShape,
        current_pose: &mut Pose,
        sub_desired: Vec3,
        step_trans: Vec3,
        sub_dt: f32,
        up: Vec3,
        min_walkable_cos: f32,
        filter: QueryFilter<'_>,
        step_collisions: &[CharacterCollision],
        accumulated_wall_normals: &[Vec3],
    ) -> Vec3 {
        let mut wall_pair: Option<(Vec3, Vec3)> = None;
        let mut first_wall: Option<Vec3> = None;

        for collision in step_collisions {
            let normal = sanitize_finite_vec3(from_rapier_vec(collision.hit.normal1));
            if normal.dot(up).abs() >= min_walkable_cos {
                continue;
            }
            let horiz = normal - up * normal.dot(up);
            let Some(h_normal) = det_normalize_vec3(horiz) else {
                continue;
            };
            if let Some(n1) = first_wall {
                if n1.dot(h_normal) < 0.85 {
                    wall_pair = Some((n1, h_normal));
                    break;
                }
            } else {
                first_wall = Some(h_normal);
            }
        }

        if wall_pair.is_none() {
            for &h_normal in accumulated_wall_normals {
                if let Some(n1) = first_wall {
                    if n1.dot(h_normal) < 0.85 {
                        wall_pair = Some((n1, h_normal));
                        break;
                    }
                } else {
                    first_wall = Some(h_normal);
                }
            }
        }

        let Some((n1, n2)) = wall_pair else {
            return Vec3::ZERO;
        };

        let desired_horiz = sub_desired - up * sub_desired.dot(up);
        let applied_horiz = step_trans - up * step_trans.dot(up);
        let remaining_horiz = desired_horiz - applied_horiz;
        if remaining_horiz.length_squared() <= 1.0e-8 {
            return Vec3::ZERO;
        }

        let slide_vec = compute_corner_slide_vector(remaining_horiz, n1, n2);
        if !slide_vec.is_finite() || slide_vec.length_squared() <= 1.0e-8 {
            return Vec3::ZERO;
        }

        let slide_controller = config.to_rapier_slide_only_controller();
        let query_pipeline = self.state.broad_phase.as_query_pipeline(
            self.state.narrow_phase.query_dispatcher(),
            &self.state.bodies,
            &self.state.colliders,
            filter,
        );
        let movement = slide_controller.move_shape(
            sub_dt,
            &query_pipeline,
            character_shape.as_ref(),
            current_pose,
            to_rapier_vec(slide_vec),
            |_| {},
        );
        let delta = sanitize_finite_vec3(from_rapier_vec(movement.translation));
        current_pose.translation += to_rapier_vec(delta);
        delta
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "steep slope slide pass requires character pose, displacement, and collisions"
    )]
    fn apply_steep_slope_slide(
        &self,
        config: &KccConfig,
        character_shape: &SharedShape,
        current_pose: &mut Pose,
        desired_translation: Vec3,
        total_effective: Vec3,
        dt: f32,
        up: Vec3,
        min_slide_cos: f32,
        filter: QueryFilter<'_>,
        collisions: &[KccCollision],
    ) -> (Vec3, bool) {
        let mut steepest_normal: Option<(Vec3, f32)> = None;
        for col in collisions {
            let cos_angle = col.normal.dot(up);
            if cos_angle > 0.05 && cos_angle < min_slide_cos {
                match steepest_normal {
                    Some((_, best_cos)) if cos_angle >= best_cos => {}
                    _ => steepest_normal = Some((col.normal, cos_angle)),
                }
            }
        }

        let Some((slope_normal, cos_angle)) = steepest_normal else {
            return (Vec3::ZERO, false);
        };

        let Some(down_tangent) = det_normalize_vec3(-up + slope_normal * cos_angle) else {
            return (Vec3::ZERO, false);
        };

        let desired_down = (-desired_translation.dot(up)).max(0.0);
        if desired_down <= 1.0e-5 {
            return (Vec3::ZERO, true);
        }

        let sin_angle = det_sqrt((1.0 - cos_angle * cos_angle).max(0.0));
        let expected_slide = desired_down * sin_angle;
        let actual_slide = total_effective.dot(down_tangent).max(0.0);
        if actual_slide >= expected_slide * 0.5 {
            return (Vec3::ZERO, true);
        }

        let extra_slide = down_tangent * (expected_slide - actual_slide);
        if !extra_slide.is_finite() || extra_slide.length_squared() <= 1.0e-8 {
            return (Vec3::ZERO, true);
        }

        let slide_controller = config.to_rapier_slide_only_controller();
        let query_pipeline = self.state.broad_phase.as_query_pipeline(
            self.state.narrow_phase.query_dispatcher(),
            &self.state.bodies,
            &self.state.colliders,
            filter,
        );
        let movement = slide_controller.move_shape(
            dt,
            &query_pipeline,
            character_shape.as_ref(),
            current_pose,
            to_rapier_vec(extra_slide),
            |_| {},
        );
        let delta = sanitize_finite_vec3(from_rapier_vec(movement.translation));
        current_pose.translation += to_rapier_vec(delta);
        (delta, true)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "authoritative support resolution requires pose, collisions, and probe fallback"
    )]
    fn resolve_ground_support(
        &self,
        character_shape: &SharedShape,
        current_pose: &Pose,
        up: Vec3,
        center_ray_dist: f32,
        support_probe_dist: f32,
        min_walkable_cos: f32,
        filter: QueryFilter<'_>,
        public_collisions: &[KccCollision],
        probed_support: Option<Entity>,
    ) -> Option<Entity> {
        let mut first_walkable: Option<Entity> = None;
        let mut last_walkable: Option<Entity> = None;
        let mut has_multiple_walkables = false;

        for col in public_collisions {
            if col.normal.dot(up) >= min_walkable_cos {
                if let Some(first) = first_walkable {
                    if first != col.hit_entity {
                        has_multiple_walkables = true;
                    }
                } else {
                    first_walkable = Some(col.hit_entity);
                }
                last_walkable = Some(col.hit_entity);
            }
        }

        // Probe straight down from the final character center first so moving-platform
        // handoffs switch single-authority support on the exact tick the center crosses a seam.
        if let Some((ent, normal)) =
            self.probe_center_ray_below(current_pose, up, center_ray_dist, filter)
            && normal.dot(up) >= min_walkable_cos
        {
            return Some(ent);
        }

        if let Some(single) = first_walkable
            && !has_multiple_walkables
        {
            return Some(single);
        }

        if let Some(ent) = probed_support {
            return Some(ent);
        }

        self.probe_support_below(
            character_shape,
            current_pose,
            up,
            support_probe_dist,
            filter,
        )
        .filter(|(_, normal, _)| normal.dot(up) >= min_walkable_cos)
        .map(|(ent, _, _)| ent)
        .or(last_walkable)
    }

    fn probe_center_ray_below(
        &self,
        current_pose: &Pose,
        up: Vec3,
        max_distance: f32,
        filter: QueryFilter<'_>,
    ) -> Option<(Entity, Vec3)> {
        if !max_distance.is_finite() || max_distance <= 0.0 {
            return None;
        }
        let ray = Ray::new(current_pose.translation, to_rapier_vec(-up));
        let query_pipeline = self.state.broad_phase.as_query_pipeline(
            self.state.narrow_phase.query_dispatcher(),
            &self.state.bodies,
            &self.state.colliders,
            filter,
        );
        let (handle, intersection) =
            query_pipeline.cast_ray_and_get_normal(&ray, max_distance, true)?;
        let entity = self.entity_from_collider_parts(handle.into_raw_parts())?;
        let normal = sanitize_finite_vec3(from_rapier_vec(intersection.normal));
        Some((entity, normal))
    }

    fn probe_support_below(
        &self,
        character_shape: &SharedShape,
        current_pose: &Pose,
        up: Vec3,
        probe_distance: f32,
        filter: QueryFilter<'_>,
    ) -> Option<(Entity, Vec3, f32)> {
        if !probe_distance.is_finite() || probe_distance <= 0.0 {
            return None;
        }
        let options = ShapeCastOptions {
            max_time_of_impact: probe_distance,
            target_distance: 0.0,
            stop_at_penetration: true,
            compute_impact_geometry_on_penetration: true,
        };
        let query_pipeline = self.state.broad_phase.as_query_pipeline(
            self.state.narrow_phase.query_dispatcher(),
            &self.state.bodies,
            &self.state.colliders,
            filter,
        );
        let (handle, hit) = query_pipeline.cast_shape(
            current_pose,
            to_rapier_vec(-up),
            character_shape.as_ref(),
            options,
        )?;
        let entity = self.entity_from_collider_parts(handle.into_raw_parts())?;
        let normal = sanitize_finite_vec3(from_rapier_vec(hit.normal1));
        Some((entity, normal, hit.time_of_impact))
    }

    fn collect_neighbor_dynamic_bodies(
        &self,
        target_collider: ColliderHandle,
    ) -> Vec<RigidBodyHandle> {
        let mut neighbor_bodies: BTreeMap<u64, RigidBodyHandle> = BTreeMap::new();
        for pair in self.state.narrow_phase.contact_pairs_with(target_collider) {
            let other_col = if pair.collider1 == target_collider {
                pair.collider2
            } else {
                pair.collider1
            };
            if let Some(other_collider) = self.state.colliders.get(other_col)
                && let Some(other_body_handle) = other_collider.parent()
                && let Some(other_body) = self.state.bodies.get(other_body_handle)
                && other_body.is_dynamic()
                && let Some(&other_bits) = self
                    .state
                    .body_to_entity
                    .get(&other_body_handle.into_raw_parts())
            {
                neighbor_bodies.insert(other_bits, other_body_handle);
            }
        }
        neighbor_bodies.into_values().collect()
    }

    fn wake_body_and_neighbors(
        &mut self,
        parent: Option<RigidBodyHandle>,
        neighbors: &[RigidBodyHandle],
    ) {
        if let Some(parent_handle) = parent
            && self
                .state
                .bodies
                .get(parent_handle)
                .is_some_and(rapier3d::dynamics::RigidBody::is_dynamic)
        {
            self.state
                .islands
                .wake_up(&mut self.state.bodies, parent_handle, true);
        }
        for &neighbor_handle in neighbors {
            if self.state.bodies.get(neighbor_handle).is_some() {
                self.state
                    .islands
                    .wake_up(&mut self.state.bodies, neighbor_handle, true);
            }
        }
    }

    fn remove_body_by_bits(&mut self, bits: u64) {
        // 移除前先按确定性 Entity 顺序收集所有接触邻体（含固定支撑体上方的休眠动态刚体）。
        let neighbors = self
            .state
            .entity_to_collider
            .get(&bits)
            .copied()
            .map(|col| self.collect_neighbor_dynamic_bodies(col))
            .unwrap_or_default();

        // 移除刚体时 Rapier 会连带移除附属碰撞体，因此需同步清理映射表避免残留悬空句柄。
        if let Some(collider_handle) = self.state.entity_to_collider.remove(&bits) {
            self.state
                .collider_to_entity
                .remove(&collider_handle.into_raw_parts());
        }
        if let Some(handle) = self.state.entity_to_body.remove(&bits) {
            self.state.body_to_entity.remove(&handle.into_raw_parts());
            self.state.bodies.remove(
                handle,
                &mut self.state.islands,
                &mut self.state.colliders,
                &mut self.state.impulse_joints,
                &mut self.state.multibody_joints,
                &mut self.state.soft_bodies,
                true,
            );
        }
        self.wake_body_and_neighbors(None, &neighbors);
    }

    fn remove_collider_by_bits(&mut self, bits: u64) {
        if let Some(handle) = self.state.entity_to_collider.remove(&bits) {
            let neighbors = self.collect_neighbor_dynamic_bodies(handle);
            self.state
                .collider_to_entity
                .remove(&handle.into_raw_parts());
            self.state.colliders.remove(
                handle,
                &mut self.state.islands,
                &mut self.state.bodies,
                &mut self.state.soft_bodies,
                true,
            );
            self.wake_body_and_neighbors(None, &neighbors);
        }
    }

    fn entity_from_collider_parts(&self, parts: (u32, u32)) -> Option<Entity> {
        let bits = *self.state.collider_to_entity.get(&parts)?;
        Entity::from_bits(bits)
    }

    fn sanitize_dynamic_bodies_post_step(&mut self, prev_poses: &[(RigidBodyHandle, Pose)]) {
        for &(handle, prev_pose) in prev_poses {
            let Some(body) = self.state.bodies.get_mut(handle) else {
                continue;
            };
            if !body.is_dynamic() {
                continue;
            }
            let pos = body.position();
            let trans = from_rapier_vec(pos.translation);
            let rot = from_rapier_rot(pos.rotation);
            if !trans.is_finite() || !rot.is_finite() {
                let fallback_trans = sanitize_finite_vec3(from_rapier_vec(prev_pose.translation));
                let fallback_rot = det_normalize_quat(from_rapier_rot(prev_pose.rotation));
                body.set_position(
                    Pose::from_parts(to_rapier_vec(fallback_trans), to_rapier_rot(fallback_rot)),
                    false,
                );
                body.set_linvel(Vector::ZERO, false);
                body.set_angvel(Vector::ZERO, false);
                continue;
            }
            clamp_body_velocities(body);
        }
    }

    fn build_query_filter(&self, cfg: &QueryFilterConfig) -> QueryFilter<'_> {
        let mut filter = QueryFilter::default();
        if cfg.exclude_dynamic {
            filter.flags |= QueryFilterFlags::EXCLUDE_DYNAMIC;
        }
        if cfg.exclude_fixed {
            filter.flags |= QueryFilterFlags::EXCLUDE_FIXED;
        }
        if cfg.exclude_kinematic {
            filter.flags |= QueryFilterFlags::EXCLUDE_KINEMATIC;
        }
        if cfg.exclude_sensors {
            filter.flags |= QueryFilterFlags::EXCLUDE_SENSORS;
        }
        if let Some(groups) = cfg.collision_groups {
            filter = filter.groups(to_rapier_groups(groups));
        }
        if let Some(entity) = cfg.exclude_entity {
            let bits = entity.to_bits().get();
            if let Some(&body_handle) = self.state.entity_to_body.get(&bits) {
                filter = filter.exclude_rigid_body(body_handle);
            }
            if let Some(&collider_handle) = self.state.entity_to_collider.get(&bits) {
                filter = filter.exclude_collider(collider_handle);
            }
        }
        filter
    }
}

impl PieParticipant for PhysicsWorld {
    fn participant_name(&self) -> &'static str {
        "physics"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = self.to_snapshot_bytes().ok();
    }

    fn reset_pie_state(&mut self) {
        self.pipeline = PhysicsPipeline::new();
        self.state = PhysicsWorldState::from_config(&self.initial_config);
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(bytes) = self.pie_snapshot.take() {
            let _ = self.restore_from_snapshot_bytes(&bytes);
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self).unwrap_or([0; 32])
    }
}

fn validate_state_integrity(state: &PhysicsWorldState) -> Result<(), PhysicsError> {
    if state.entity_to_body.len() != state.body_to_entity.len() {
        return Err(PhysicsError::SnapshotDeserialize(
            "mismatched entity_to_body and body_to_entity table sizes".to_owned(),
        ));
    }
    for (&bits, &handle) in &state.entity_to_body {
        if state.bodies.get(handle).is_none()
            || state.body_to_entity.get(&handle.into_raw_parts()) != Some(&bits)
        {
            return Err(PhysicsError::SnapshotDeserialize(
                "dangling or inconsistent rigid body handle in snapshot".to_owned(),
            ));
        }
    }
    if state.entity_to_collider.len() != state.collider_to_entity.len() {
        return Err(PhysicsError::SnapshotDeserialize(
            "mismatched entity_to_collider and collider_to_entity table sizes".to_owned(),
        ));
    }
    for (&bits, &handle) in &state.entity_to_collider {
        if state.colliders.get(handle).is_none()
            || state.collider_to_entity.get(&handle.into_raw_parts()) != Some(&bits)
        {
            return Err(PhysicsError::SnapshotDeserialize(
                "dangling or inconsistent collider handle in snapshot".to_owned(),
            ));
        }
    }
    Ok(())
}

#[inline]
fn canonical_distance(distance: f32) -> f32 {
    if !distance.is_finite() || distance <= 0.0 {
        0.0
    } else {
        distance
    }
}

#[inline]
fn deterministic_hit_key(distance: f32, entity: Entity) -> (u32, u64) {
    (
        canonical_distance(distance).to_bits(),
        entity.to_bits().get(),
    )
}

fn aabb_center_and_half_extents(min: Vec3, max: Vec3) -> Option<(Vec3, Vec3)> {
    if !min.is_finite() || !max.is_finite() {
        return None;
    }
    if min.x > max.x || min.y > max.y || min.z > max.z {
        return None;
    }
    let center = (min + max) * 0.5;
    let raw_half = (max - min) * 0.5;
    if !center.is_finite() || !raw_half.is_finite() {
        return None;
    }
    let half_extents = raw_half.max(Vec3::splat(1.0e-5));
    Some((center, half_extents))
}

#[inline]
fn canonical_f32_bits(v: f32) -> u32 {
    if v.is_nan() {
        u32::MAX
    } else if v == 0.0 {
        0.0_f32.to_bits()
    } else {
        v.to_bits()
    }
}

#[inline]
fn canonical_vec3_bits(v: Vec3) -> [u32; 3] {
    [
        canonical_f32_bits(v.x),
        canonical_f32_bits(v.y),
        canonical_f32_bits(v.z),
    ]
}

#[inline]
fn canonical_quat_bits(q: Quat) -> [u32; 4] {
    [
        canonical_f32_bits(q.x),
        canonical_f32_bits(q.y),
        canonical_f32_bits(q.z),
        canonical_f32_bits(q.w),
    ]
}

#[inline]
fn query_filter_sort_key(filter: &QueryFilterConfig) -> (u64, u8, u64) {
    let exclude_bits = filter.exclude_entity.map_or(0, |e| e.to_bits().get());
    let flags = u8::from(filter.exclude_dynamic)
        | (u8::from(filter.exclude_fixed) << 1)
        | (u8::from(filter.exclude_kinematic) << 2)
        | (u8::from(filter.exclude_sensors) << 3)
        | (u8::from(filter.collision_groups.is_some()) << 4);
    let groups_bits = filter.collision_groups.map_or(0, |g| {
        (u64::from(g.memberships) << 32) | u64::from(g.filters)
    });
    (exclude_bits, flags, groups_bits)
}

fn sanitize_finite_vec3(v: Vec3) -> Vec3 {
    if v.is_finite() { v } else { Vec3::ZERO }
}

fn sanitize_and_clamp_vec3(v: Vec3, max_magnitude: f32) -> Vec3 {
    if !v.is_finite() {
        return Vec3::ZERO;
    }
    let len_sq = v.length_squared();
    if !len_sq.is_finite() {
        // 分量过大导致平方溢出时先按最大分量缩放再确定性单位化。
        let max_abs = v.x.abs().max(v.y.abs()).max(v.z.abs());
        if !max_abs.is_finite() || max_abs <= 0.0 {
            return Vec3::ZERO;
        }
        let scaled = v / max_abs;
        return det_normalize_vec3(scaled).map_or(Vec3::ZERO, |dir| dir * max_magnitude);
    }
    let limit_sq = max_magnitude * max_magnitude;
    if len_sq <= limit_sq {
        v
    } else {
        let len = det_sqrt(len_sq);
        if len > 0.0 && len.is_finite() {
            v * (max_magnitude / len)
        } else {
            Vec3::ZERO
        }
    }
}

fn clamp_body_velocities(body: &mut rapier3d::dynamics::RigidBody) {
    let linvel = from_rapier_vec(body.linvel());
    let lin_sq = linvel.length_squared();
    if !linvel.is_finite() || !lin_sq.is_finite() || lin_sq > MAX_LINEAR_SPEED * MAX_LINEAR_SPEED {
        let clamped = sanitize_and_clamp_vec3(linvel, MAX_LINEAR_SPEED);
        body.set_linvel(to_rapier_vec(clamped), false);
    }
    let angvel = from_rapier_vec(body.angvel());
    let ang_sq = angvel.length_squared();
    if !angvel.is_finite() || !ang_sq.is_finite() || ang_sq > MAX_ANGULAR_SPEED * MAX_ANGULAR_SPEED
    {
        let clamped = sanitize_and_clamp_vec3(angvel, MAX_ANGULAR_SPEED);
        body.set_angvel(to_rapier_vec(clamped), false);
    }
}

fn sanitize_finite_f32(v: f32, fallback: f32) -> f32 {
    if v.is_finite() { v } else { fallback }
}

fn sanitize_non_negative(v: f32) -> f32 {
    if v.is_finite() && v >= 0.0 { v } else { 0.0 }
}

fn sanitize_damping(v: f32) -> f32 {
    sanitize_non_negative(v).min(MAX_SAFE_DAMPING)
}

fn sanitize_gravity_scale(v: f32) -> f32 {
    sanitize_finite_f32(v, 1.0).clamp(-MAX_SAFE_GRAVITY_SCALE, MAX_SAFE_GRAVITY_SCALE)
}

fn sanitize_density(v: f32) -> f32 {
    if !v.is_finite() || v <= 0.0 {
        0.0
    } else {
        v.clamp(MIN_SAFE_DENSITY, MAX_SAFE_DENSITY)
    }
}

fn sanitize_friction(v: f32) -> f32 {
    sanitize_non_negative(v).min(MAX_SAFE_FRICTION)
}

fn sanitize_restitution(v: f32) -> f32 {
    sanitize_non_negative(v).min(MAX_SAFE_RESTITUTION)
}

fn sanitize_dt(dt: f32, fallback_dt: f32) -> f32 {
    if dt.is_finite() && dt > 0.0 {
        dt
    } else if fallback_dt.is_finite() && fallback_dt > 0.0 {
        fallback_dt
    } else {
        1.0 / 60.0
    }
}

/// Decomposes remaining horizontal displacement at a two-wall corner (acute or right angle)
/// without pushing into either wall plane or producing NaN.
fn compute_corner_slide_vector(remaining_horiz: Vec3, n1: Vec3, n2: Vec3) -> Vec3 {
    if !remaining_horiz.is_finite() || !n1.is_finite() || !n2.is_finite() {
        return Vec3::ZERO;
    }

    let max_len = det_sqrt(remaining_horiz.length_squared());
    if max_len <= 1.0e-6 {
        return Vec3::ZERO;
    }

    let clamp_to_remaining = |v: Vec3| -> Vec3 {
        let v = sanitize_finite_vec3(v);
        let len_sq = v.length_squared();
        if len_sq > max_len * max_len {
            let len = det_sqrt(len_sq);
            if len > 1.0e-6 {
                v * (max_len / len)
            } else {
                Vec3::ZERO
            }
        } else {
            v
        }
    };

    if n1.dot(n2) <= -0.995 {
        let parallel_slide = remaining_horiz - n1 * remaining_horiz.dot(n1);
        return clamp_to_remaining(parallel_slide);
    }

    let cand1 = remaining_horiz - n1 * remaining_horiz.dot(n1);
    let cand1_valid = cand1.dot(n2) >= -1.0e-4;

    let cand2 = remaining_horiz - n2 * remaining_horiz.dot(n2);
    let cand2_valid = cand2.dot(n1) >= -1.0e-4;

    match (cand1_valid, cand2_valid) {
        (true, true) => {
            if cand1.length_squared() >= cand2.length_squared() {
                clamp_to_remaining(cand1)
            } else {
                clamp_to_remaining(cand2)
            }
        }
        (true, false) => clamp_to_remaining(cand1),
        (false, true) => clamp_to_remaining(cand2),
        (false, false) => {
            // If steering outward along the corner bisector, permit smooth escape without lockup.
            if let Some(bisector) = det_normalize_vec3(n1 + n2) {
                let outward = remaining_horiz.dot(bisector);
                if outward > 1.0e-5 {
                    return clamp_to_remaining(bisector * outward);
                }
            }
            Vec3::ZERO
        }
    }
}

fn compute_substeps(
    displacement: Vec3,
    up: Vec3,
    approx_radius: f32,
    max_substeps: usize,
) -> usize {
    let horiz = displacement - up * displacement.dot(up);
    let horiz_dist = det_sqrt(horiz.length_squared());
    let threshold = 0.5 * approx_radius;
    if horiz_dist > threshold {
        let needed = (horiz_dist / threshold).ceil() as usize;
        needed.clamp(1, max_substeps.max(1))
    } else {
        1
    }
}

fn compute_platform_carry(
    char_pos: Vec3,
    prev_pos: Vec3,
    prev_rot: Quat,
    curr_pos: Vec3,
    curr_rot: Quat,
    up: Vec3,
) -> (Vec3, f32) {
    let rel = char_pos - prev_pos;
    let rot_delta = det_normalize_quat(curr_rot * prev_rot.inverse());
    let target_pos = curr_pos + rot_delta * rel;
    let delta = target_pos - char_pos;
    let yaw_delta = det_extract_twist_angle(rot_delta, up);
    (delta, yaw_delta)
}

fn det_normalize_vec3(v: Vec3) -> Option<Vec3> {
    if !v.is_finite() {
        return None;
    }
    let len_sq = v.length_squared();
    if !len_sq.is_finite() || len_sq <= 1.0e-12 {
        return None;
    }
    let inv = 1.0 / det_sqrt(len_sq);
    Some(v * inv)
}

fn det_normalize_quat(q: Quat) -> Quat {
    let len_sq = q.length_squared();
    if !len_sq.is_finite() || len_sq <= 1.0e-12 {
        Quat::IDENTITY
    } else {
        let inv = 1.0 / det_sqrt(len_sq);
        Quat::from_xyzw(q.x * inv, q.y * inv, q.z * inv, q.w * inv)
    }
}

fn to_rapier_vec(v: Vec3) -> Vector {
    Vector::new(v.x, v.y, v.z)
}

fn from_rapier_vec(v: Vector) -> Vec3 {
    Vec3::new(v.x, v.y, v.z)
}

fn to_rapier_rot(q: Quat) -> Rotation {
    let unit = det_normalize_quat(q);
    Rotation::from_xyzw(unit.x, unit.y, unit.z, unit.w)
}

fn from_rapier_rot(r: Rotation) -> Quat {
    Quat::from_xyzw(r.x, r.y, r.z, r.w)
}

fn to_rapier_pose(transform: &Transform) -> Pose {
    Pose::from_parts(
        to_rapier_vec(sanitize_finite_vec3(transform.translation)),
        to_rapier_rot(transform.rotation),
    )
}

fn from_rapier_pose(pose: &Pose, scale: Vec3) -> Transform {
    Transform {
        translation: from_rapier_vec(pose.translation),
        rotation: from_rapier_rot(pose.rotation),
        scale,
    }
}

#[inline]
fn canonicalize_entity_pair(a: Entity, b: Entity) -> (Entity, Entity) {
    if a <= b { (a, b) } else { (b, a) }
}

#[inline]
fn canonicalize_sensor_pair(
    entity_1: Entity,
    c1_is_sensor: bool,
    entity_2: Entity,
    c2_is_sensor: bool,
) -> (Entity, Entity) {
    match (c1_is_sensor, c2_is_sensor) {
        (true, false) => (entity_1, entity_2),
        (false, true) => (entity_2, entity_1),
        (true, true) | (false, false) => canonicalize_entity_pair(entity_1, entity_2),
    }
}

#[inline]
fn sensor_active_collision_types(is_sensor: bool) -> ActiveCollisionTypes {
    if is_sensor {
        ActiveCollisionTypes::default()
            | ActiveCollisionTypes::KINEMATIC_FIXED
            | ActiveCollisionTypes::KINEMATIC_KINEMATIC
    } else {
        ActiveCollisionTypes::default()
    }
}

fn to_rapier_groups(groups: CollisionGroups) -> InteractionGroups {
    InteractionGroups::new(
        Group::from_bits_truncate(groups.memberships),
        Group::from_bits_truncate(groups.filters),
        InteractionTestMode::And,
    )
}

fn build_rapier_body(comp: &RigidBody, transform: &Transform) -> rapier3d::dynamics::RigidBody {
    let mut builder = match comp.body_type {
        RigidBodyType::Fixed => RigidBodyBuilder::fixed(),
        RigidBodyType::Dynamic => RigidBodyBuilder::dynamic(),
        RigidBodyType::KinematicPositionBased => RigidBodyBuilder::kinematic_position_based(),
        RigidBodyType::KinematicVelocityBased => RigidBodyBuilder::kinematic_velocity_based(),
    };
    builder = builder
        .pose(to_rapier_pose(transform))
        .linear_damping(sanitize_damping(comp.linear_damping))
        .angular_damping(sanitize_damping(comp.angular_damping))
        .gravity_scale(sanitize_gravity_scale(comp.gravity_scale))
        .linvel(to_rapier_vec(sanitize_and_clamp_vec3(
            comp.linear_velocity,
            MAX_LINEAR_SPEED,
        )))
        .angvel(to_rapier_vec(sanitize_and_clamp_vec3(
            comp.angular_velocity,
            MAX_ANGULAR_SPEED,
        )))
        .ccd_enabled(comp.ccd_enabled)
        .can_sleep(comp.can_sleep);

    if comp.additional_mass.is_finite() && comp.additional_mass > 0.0 {
        builder = builder.additional_mass(comp.additional_mass.clamp(MIN_SAFE_MASS, MAX_SAFE_MASS));
    }
    if comp.lock_rotations {
        builder = builder.lock_rotations();
    }
    if comp.lock_translations {
        builder = builder.lock_translations();
    }
    builder.build()
}

fn build_shared_shape(shape: &ColliderShape) -> Result<SharedShape, PhysicsError> {
    match shape {
        ColliderShape::Ball { radius } => {
            if !radius.is_finite() || *radius <= 0.0 {
                return Err(PhysicsError::InvalidShape("ball radius must be positive"));
            }
            Ok(SharedShape::ball(*radius))
        }
        ColliderShape::Cuboid { half_extents } => {
            if !half_extents.is_finite()
                || half_extents.x <= 0.0
                || half_extents.y <= 0.0
                || half_extents.z <= 0.0
            {
                return Err(PhysicsError::InvalidShape(
                    "cuboid half_extents must be positive",
                ));
            }
            Ok(SharedShape::cuboid(
                half_extents.x,
                half_extents.y,
                half_extents.z,
            ))
        }
        ColliderShape::CapsuleY {
            half_height,
            radius,
        } => {
            if !half_height.is_finite()
                || *half_height < 0.0
                || !radius.is_finite()
                || *radius <= 0.0
            {
                return Err(PhysicsError::InvalidShape("capsule_y parameters invalid"));
            }
            Ok(SharedShape::capsule_y(*half_height, *radius))
        }
        ColliderShape::CapsuleX {
            half_height,
            radius,
        } => {
            if !half_height.is_finite()
                || *half_height < 0.0
                || !radius.is_finite()
                || *radius <= 0.0
            {
                return Err(PhysicsError::InvalidShape("capsule_x parameters invalid"));
            }
            Ok(SharedShape::capsule_x(*half_height, *radius))
        }
        ColliderShape::CapsuleZ {
            half_height,
            radius,
        } => {
            if !half_height.is_finite()
                || *half_height < 0.0
                || !radius.is_finite()
                || *radius <= 0.0
            {
                return Err(PhysicsError::InvalidShape("capsule_z parameters invalid"));
            }
            Ok(SharedShape::capsule_z(*half_height, *radius))
        }
        ColliderShape::Cylinder {
            half_height,
            radius,
        } => {
            if !half_height.is_finite()
                || *half_height <= 0.0
                || !radius.is_finite()
                || *radius <= 0.0
            {
                return Err(PhysicsError::InvalidShape("cylinder parameters invalid"));
            }
            Ok(SharedShape::cylinder(*half_height, *radius))
        }
        ColliderShape::Cone {
            half_height,
            radius,
        } => {
            if !half_height.is_finite()
                || *half_height <= 0.0
                || !radius.is_finite()
                || *radius <= 0.0
            {
                return Err(PhysicsError::InvalidShape("cone parameters invalid"));
            }
            Ok(SharedShape::cone(*half_height, *radius))
        }
        ColliderShape::TriMesh { vertices, indices } => {
            if vertices.iter().any(|v| !v.is_finite()) {
                return Err(PhysicsError::InvalidShape(
                    "trimesh vertices must be finite",
                ));
            }
            let rapier_verts: Vec<Vector> = vertices.iter().copied().map(to_rapier_vec).collect();
            SharedShape::trimesh(rapier_verts, indices.clone())
                .map_err(|_| PhysicsError::InvalidShape("trimesh construction failed"))
        }
        ColliderShape::ConvexHull { points } => {
            if points.iter().any(|p| !p.is_finite()) {
                return Err(PhysicsError::InvalidShape(
                    "convex_hull points must be finite",
                ));
            }
            let rapier_pts: Vec<Vector> = points.iter().copied().map(to_rapier_vec).collect();
            SharedShape::convex_hull(&rapier_pts).ok_or(PhysicsError::InvalidShape(
                "convex_hull requires valid points",
            ))
        }
    }
}

fn build_rapier_collider(
    comp: &Collider,
    transform: &Transform,
    has_parent: bool,
) -> Result<rapier3d::geometry::Collider, PhysicsError> {
    let shared = build_shared_shape(&comp.shape)?;
    let mut builder = ColliderBuilder::new(shared)
        .density(sanitize_density(comp.density))
        .friction(sanitize_friction(comp.friction))
        .restitution(sanitize_restitution(comp.restitution))
        .sensor(comp.is_sensor)
        .collision_groups(to_rapier_groups(comp.collision_groups));

    if comp.is_sensor {
        builder = builder.active_collision_types(sensor_active_collision_types(true));
    }
    if comp.active_events {
        builder = builder.active_events(ActiveEvents::COLLISION_EVENTS);
    }

    let safe_local_offset = sanitize_finite_vec3(comp.local_offset);
    let safe_local_rot = det_normalize_quat(comp.local_rotation);
    if has_parent {
        let local_pose = Pose::from_parts(
            to_rapier_vec(safe_local_offset),
            to_rapier_rot(safe_local_rot),
        );
        builder = builder.position(local_pose);
    } else {
        let safe_pos = sanitize_finite_vec3(transform.translation);
        let safe_rot = det_normalize_quat(transform.rotation);
        let world_pose = to_rapier_pose(&Transform {
            translation: safe_pos + safe_rot * safe_local_offset,
            rotation: safe_rot * safe_local_rot,
            scale: Vec3::ONE,
        });
        builder = builder.position(world_pose);
    }

    Ok(builder.build())
}
