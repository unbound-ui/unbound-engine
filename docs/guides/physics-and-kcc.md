# 物理世界确定性步进、KCC 角色控制与 PIE 复位实战指南

`unbound-engine-physics` 基于单轨 `rapier3d 0.36`（强制开启 `enhanced-determinism` + `serde-serialize`，严禁 `simd8`）构建无头确定性 3D 物理子系统。所有刚体与碰撞体句柄均由 `PhysicsWorld` 私有托管，严禁散存进玩法 ECS 组件，从架构上保证跨平台逐比特确定性与 PIE 零残留回滚。

本指南覆盖四项工程实战：**确定性物理步进与特性护栏**、**KCC 角色控制器（坡度/阶梯/防卡死/动态平台）**、**有序接触事件与空间查询原语**，以及 **PIE 二进制快照复位闭环**。

---

## 1. 物理世界确定性步进与特性护栏

### 1.1 编译与运行期确定性护栏

`crates/unbound-engine-physics/src/determinism.rs` 提供了编译期与运行期双重护栏，防止在依赖升级或特性组合变更时意外破坏跨平台浮点确定性：

- `is_enhanced_determinism_enabled()`：返回当前构建是否开启了 `enhanced-determinism` 特性。
- `verify_feature_combination(features: &[&str]) -> Result<(), DeterminismGuardError>`：校验特性列表必须包含 `enhanced-determinism` 且严禁同时包含 `simd8`（否则返回 `DeterminismGuardError::MissingEnhancedDeterminism` 或 `DeterminismGuardError::ConflictingSimd8AndDeterminism`）。
- 确定性三角与四元数原语：`det_sin`、`det_cos`、`det_sqrt`、`det_acos`、`det_atan2`、`det_quat_from_axis_angle`、`det_extract_twist_angle`，底层统一走 `libm` / `rapier3d::na` 确定性实现，避免不同平台 libc 数学库末位比特漂移。

### 1.2 四步单向固定步进管线

通过 `PhysicsPlugin::new(PhysicsConfig::default())` 将物理子系统挂载到 `EngineApp` 后，`physics_fixed_step` 会在每个 `Stage::FixedUpdate` Tick 严格执行以下 4 步单向管线：

| 步骤 | `PhysicsWorld` 方法 | 确定性保障 |
| :---: | :--- | :--- |
| 1 | `sync_from_ecs(&mut world, &mut dirty)` | 按 `Entity` 升序对账 ECS 增删改、清理孤儿刚体/碰撞体句柄，并推入运动学目标与 `ExternalForce` 外力/冲量 |
| 2 | 驱动全部 `KccConfig` + `KccInput` + `KccState` 实体 | 按 `Entity` 升序调用 `move_character`，结算扫掠位移、坡度、阶梯与动态平台增量 |
| 3 | `step(ctx.time.fixed_dt) -> StepEvents` | 恒定步长 `PhysicsConfig::fixed_dt`（默认 `1.0 / 60.0` 秒）推进求解器并收集有序事件 |
| 4 | `sync_to_ecs` + `dispatch_events` | 单向回写动态/运动学刚体位姿至 `Transform`（并标记 `DirtySet`），再向 `EventBus<CollisionEvent>` 与 `EventBus<SensorEvent>` 派发有序事件 |

### 1.3 核心 ECS 组件速查

| 组件 / 配置 | 常用构造与关键字段 | 说明 |
| :--- | :--- | :--- |
| `PhysicsConfig` | `gravity`（默认 `(0, -9.81, 0)`）、`fixed_dt`（`1/60`）、`max_ccd_substeps`、`num_solver_iterations` | 全局物理求解配置 |
| `RigidBody` | `dynamic()`、`fixed()`、`kinematic_position()`、`kinematic_velocity()`；链式配置 `with_additional_mass`、`with_linear_damping`、`with_gravity_scale`、`with_lock_rotations`、`with_ccd`、`with_can_sleep` | KCC 角色与移动平台推荐使用 `RigidBody::kinematic_position()` |
| `Collider` | `Collider::new(shape)`、`Collider::ball(r)`、`Collider::cuboid(hx, hy, hz)`；支持 `ColliderShape::{Ball, Cuboid, CapsuleY, CapsuleX, CapsuleZ, Cylinder, Cone, TriMesh, ConvexHull}` | 字段包含 `local_offset`、`local_rotation`、`density`、`friction`、`restitution`、`is_sensor`、`active_events`、`collision_groups` |
| `CollisionGroups` | `CollisionGroups::ALL`、`CollisionGroups::new(memberships, filters)` | 32 位成员掩码 + 32 位交互过滤掩码 |
| `ExternalForce` | `ExternalForce::from_force(f)`、`ExternalForce::from_impulse(j)` | 持续力/力矩与单次生效冲量（`impulse`/`angular_impulse` 消费后自动清零） |

---

## 2. KCC 角色控制器：坡度、阶梯、防卡死与动态平台

### 2.1 `KccConfig` 关键参数与默认契约

`KccConfig` 将角色移动中所有易产生抖动或穿墙的数值策略显式配置化，并采用**纯整数 Tick 窗口**替代浮点计时器以保确定性：

| 字段 | 默认值 | 工程作用 |
| :--- | :--- | :--- |
| `up` | `Vec3::Y` | 世界向上单位轴 |
| `offset` | `CharacterLength::Absolute(0.02)` | 角色与环境表面的安全间距，避免数值穿透 |
| `slide` | `true` | 命中墙体/障碍时沿接触切面滑动，防止贴墙卡死 |
| `normal_nudge_factor` | 引擎内置安全微推值 | 滑动解算时沿接触法线的微推因子，进一步消除零间隙死锁 |
| `autostep` | `Some(AutostepConfig { max_height: Absolute(0.35), min_width: Absolute(0.25), include_dynamic_bodies: false })` | 自动上台阶配置；默认不跨越动态刚体以防踩箱瞬移 |
| `max_slope_climb_angle` | `45°`（弧度） | 允许正常攀爬的最大坡角 |
| `min_slope_slide_angle` | `48°`（弧度） | 触发自动下滑的最小坡角，与攀爬角之间保留 `3°` 滞后死区防止坡面反复震荡 |
| `snap_to_ground` | `Some(CharacterLength::Absolute(0.35))` | 下坡与下台阶贴地吸附距离（起跳与上升期自动抑制） |
| `character_mass` / `apply_impulses_to_dynamic_bodies` | `70.0` / `true` | 撞击动态刚体时自动施加物理推力冲量 |
| `coyote_ticks` / `jump_buffer_ticks` | `6` Tick (`100ms` @60Hz) / `8` Tick (`133ms` @60Hz) | 土狼时间与落地前跳跃缓冲的纯整数 Tick 窗口 |
| `suppress_snap_on_jump_ticks` | `2` Tick | 起跳后抑制贴地吸附的 Tick 数，防止起跳瞬间被拉回地面 |
| `max_horizontal_substeps` | `4` | 单 Tick 高速水平位移自动拆分的确定性扫掠子步上限，防高速穿墙 |

### 2.2 整数 Tick 跳跃窗口与动态平台单权威增量

`KccState` 是纯数据状态组件（支持 `to_snapshot_bytes` / `from_snapshot_bytes` 无损快照）：

- **跳跃窗口**：每 Tick 调用 `KccState::tick_jump_window(&config, jump_pressed)`，起跳成功当 Tick 立即将 `coyote_ticks_remaining` 与 `jump_buffer_ticks_remaining` 双清零，并设置 `suppress_snap_ticks`；落地当 Tick 通过 `trigger_buffered_landing_jump` 实现“触地即跳”；移动结算后调用 `finish_tick()` 递减吸附抑制计数。
- **动态平台随动**：`KccState` 记录脚下支撑实体（`support_entity()` / `set_support_entity`）与上一 Tick 支撑位姿（`prev_support_iso()` / `set_prev_support_iso`），在 `move_character` 内单权威计算 `platform_delta` 与 `platform_yaw_delta`（绕 `up` 轴偏航增量），避免平台与角色各自重复叠加位移。

### 2.3 KCC 装配与推箱回调实战示例

```rust
use unbound_engine::core::{DirtySet, Transform, Vec3, World};
use unbound_engine::physics::{
    AutostepConfig, CharacterLength, Collider, ColliderShape, KccCollision, KccConfig, KccInput,
    KccState, PhysicsConfig, PhysicsWorld, RigidBody,
};

fn spawn_and_step_kcc(world: &mut World, dirty: &mut DirtySet) {
    let mut physics = PhysicsWorld::new(PhysicsConfig::default());

    // 1. 生成静态地面
    let _ground = world.spawn((
        Transform::from_translation(Vec3::new(0.0, -0.5, 0.0)),
        RigidBody::fixed(),
        Collider::cuboid(50.0, 0.5, 50.0),
    ));

    // 2. 生成 KCC 运动学胶囊角色
    let mut kcc_config = KccConfig::default();
    kcc_config.autostep = Some(AutostepConfig {
        max_height: CharacterLength::Absolute(0.35),
        min_width: CharacterLength::Absolute(0.25),
        include_dynamic_bodies: false,
    });

    let player = world.spawn((
        Transform::from_translation(Vec3::new(0.0, 1.0, 0.0)),
        RigidBody::kinematic_position().with_lock_rotations(true),
        Collider::new(ColliderShape::CapsuleY {
            half_height: 0.5,
            radius: 0.35,
        }),
        kcc_config.clone(),
        KccInput::from_translation(Vec3::new(0.12, -0.05, 0.0)),
        KccState::default(),
    ));

    // 3. 同步 ECS 至物理世界并执行带动态推箱回调的 KCC 移动
    physics.sync_from_ecs(world, dirty);
    let mut state = KccState::default();
    let mut pushed_entities = Vec::new();

    let result = physics
        .move_character_with_callback(
            player,
            &kcc_config,
            &mut state,
            Vec3::new(0.12, -0.05, 0.0),
            false,
            1.0 / 60.0,
            |hit: &KccCollision| {
                if hit.is_dynamic {
                    pushed_entities.push(hit.hit_entity);
                }
            },
        )
        .expect("player entity must be registered in PhysicsWorld");

    let _ = (result.effective_translation, result.grounded, result.substeps_executed);
}
```

> **提示**：当通过 `PhysicsPlugin` 驱动时，玩法系统只需在 `physics_fixed_step` 之前写入 `KccInput`，`physics_fixed_step` 会自动读取 `KccConfig` / `KccInput` / `KccState` 并回写结果；仅在需要自定义 `on_push_dynamic` 回调或手动无头编排时直接调用 `PhysicsWorld::move_character_with_callback`。

---

## 3. 接触事件与空间查询原语

### 3.1 确定性碰撞与触发器事件

`PhysicsWorld::step(dt)` 返回的 `StepEvents` 包含两类已按确定性顺序排列的事件：

- `StepEvents::collisions: Vec<CollisionEvent>`：每条事件保证 `entity_a <= entity_b`，通过 `kind: CollisionEventKind::{Started, Stopped}` 标识接触开始或结束。
- `StepEvents::sensors: Vec<SensorEvent>`：明确区分 `sensor_entity` 与 `other_entity`，同样携带 `CollisionEventKind`。

**易漏配置检查**：只有当碰撞体设置了 `active_events: true` 时才会采集事件；触发器区域还必须同时设置 `is_sensor: true`（仅检测重叠，不产生接触反作用力）。

```rust
use unbound_engine::core::EventRegistry;
use unbound_engine::physics::{CollisionEvent, CollisionEventKind, SensorEvent};

fn consume_physics_events(events: &mut EventRegistry) {
    if let Some(bus) = events.get_mut::<CollisionEvent>() {
        for ev in bus.drain() {
            if ev.kind == CollisionEventKind::Started {
                let _pair = (ev.entity_a, ev.entity_b);
            }
        }
    }
    if let Some(bus) = events.get_mut::<SensorEvent>() {
        for ev in bus.drain() {
            let _entered = ev.kind == CollisionEventKind::Started;
            let _ = (ev.sensor_entity, ev.other_entity);
        }
    }
}
```

### 3.2 空间查询与 `QueryFilterConfig`

`PhysicsWorld` 提供 6 类纯 CPU 无头空间查询，全部返回确定性排序结果：

| 方法 | 返回值 | 典型场景 |
| :--- | :--- | :--- |
| `raycast` / `raycast_all` | `Option<RaycastHit>` / `Vec<RaycastHit>`（按 `(distance, entity)` 排序） | 射线射击、视线判定、地面检测 |
| `shapecast` | `Option<ShapecastHit>` | 胶囊/盒体扫掠预判 |
| `sphere_cast` / `sphere_cast_query` | `Option<SphereCastHit>` | 球体扫掠（起点已穿透时立即返回 `distance = 0.0` 防近裁剪面穿模） |
| `camera_sphere_cast_distance` | `Option<f32>` | 直接桥接渲染层 `CameraObstacleQuery` 与 `QueryFilterConfig::camera_obstacles(Some(player))` |
| `intersect_shape` | `Vec<Entity>`（按 `Entity` 升序） | 爆炸范围、近战扇形/球形命中 |
| `intersect_point` | `Vec<Entity>`（按 `Entity` 升序） | 点包含判定、区域归属 |

---

## 4. PIE 零残留复位与二进制快照

进入与退出 PIE（Play-In-Editor）时，物理世界内部存在求解器热启动缓存、休眠岛、瞬态冲量与句柄映射表。严禁仅靠重建部分 ECS 组件尝试恢复物理态，必须使用以下两条官方路径之一：

### 4.1 独立快照与组合 KCC 快照

- **仅物理世界**：`PhysicsWorld::to_snapshot_bytes()` → `PhysicsWorld::restore_from_snapshot_bytes(&bytes)`（原地恢复并重置临时求解管线）或 `PhysicsWorld::clone_for_pie()`（生成完全隔离的试玩副本）。
- **物理世界 + 全量 `KccState` 原子打包**：
  - 捕获：`PhysicsWorld::to_snapshot_with_kcc_bytes(&world)`
  - 回滚：`PhysicsWorld::restore_snapshot_with_kcc_bytes(&mut world, &mut dirty, &bytes)`（自动还原物理世界、全部 `KccState` 组件并单向回写 ECS 位姿与速度）。
- **一致性校验**：前后分别比对 `PhysicsWorld::state_hash()` 返回的 32 字节 BLAKE3 摘要。

### 4.2 接入全引擎 `PhysicsPieParticipant`

在编辑态标准闭环中，直接使用 `unbound_engine::PhysicsPieParticipant`（`EnginePieParticipants` 的第 2 类参与者，`participant_name() == "physics"`）：

```rust
use unbound_engine::core::PieParticipant;
use unbound_engine::physics::PhysicsConfig;
use unbound_engine::PhysicsPieParticipant;

fn verify_physics_pie_roundtrip() {
    let mut part = PhysicsPieParticipant::new(PhysicsConfig::default());
    let before = part.state_hash();

    part.capture_pie_snapshot();
    // 试玩期推进若干固定步...
    let _ = part.world_mut().step(1.0 / 60.0);

    // 退出 PIE：先彻底清零瞬态，再逐字节还原快照
    part.reset_pie_state();
    part.restore_pie_snapshot();

    assert_eq!(before, part.state_hash());
}
```
