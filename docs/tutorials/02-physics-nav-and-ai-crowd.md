# 教程 02：物理、导航与大群 AI 避障及 PIE 零残留回滚

本教程在 [教程 01](./01-first-headless-simulation.md) 的无头确定性仿真基础上，串联 `unbound-engine-physics`（`PhysicsWorld`、3D KCC、确定性空间查询）、`unbound-engine-nav`（`FlowFieldGrid` 全整数流场、`NavRuntime` 3D 寻路与 ORCA 局部避障）以及 `PieSession` 同进程双 `World` 进出回滚零残留验收实践。

> **教程导航与前置阅读**
> - 上一篇：[教程 01：从零构建纯 CPU 无头确定性仿真应用](./01-first-headless-simulation.md)
> - 下一篇：[教程 03：资产打包校验、流式预算、原子存档槽位与 Hub 诊断](./03-asset-bundles-and-save-slots.md)
> - 专题指南与规范：[物理与 3D KCC 指南](../guides/physics-and-kcc.md) · [导航与流场指南](../guides/nav-and-flow-fields.md) · [PIE 生命周期与 Tick 调度顺序](../architecture/pie-lifecycle-and-tick-order.md) · [自定义 PIE 参与者实战](../cookbook/custom-pie-participant.md)

---

## 1. 架构协同原则：零 L1 互依

`unbound-engine-physics` 与 `unbound-engine-nav` 均为 L1 平级独立子系统，彼此之间**严禁直接依赖**。在应用层（或 L3 `unbound-engine::bridge`）中，两者通过统一的 ECS 组件与固定步长调度顺序协同：

1. **物理层（`PhysicsWorld`）**：负责刚体动力学、静态/动态碰撞体、3D KCC 贴地/斜坡/台阶移动，以及射线/球体/胶囊体确定性空间查询。
2. **导航层（`FlowFieldGrid` + `NavRuntime`）**：
   - 大群（百至千级单位）使用全整数 `FlowFieldGrid` + `SpatialHashGrid` 圆碰撞分离（`compute_crowd_velocities_into`）。
   - 复杂 3D 地形、窄门双向对冲或跨层 `AnimationLink` 使用 `rerecast`/`landmass` 驱动的 `NavRuntime`（内置 `dodgy_2d` ORCA 避障与 `DEADLOCK_STALL_TICKS = 30` 确定性破死锁）。
3. **PIE 回滚层（`PieSession` + `EnginePieParticipants`）**：进入试玩时自动捕获 `.scene.ron` 快照与全部参与子系统哈希，退出（含 `panic` 异常中止）时逐字节还原并校验零泄漏。

---

## 2. `PhysicsWorld`、3D KCC 与确定性空间查询

`assemble_headless_app` 已自动注册 `PhysicsPlugin` 并将 `PhysicsWorld` 放入 `app.resources()`。下面演示如何创建静态地面与角色碰撞体，使用 `PhysicsWorld::move_character` 驱动 3D KCC，并执行确定性射线、球体重叠与地面法线探测。

```rust
use unbound_engine::core::{Entity, Transform, Vec3};
use unbound_engine::physics::{
    Collider, KccConfig, KccState, PhysicsWorld, QueryFilterConfig, RigidBody,
};
use unbound_engine::{DEFAULT_ENGINE_RNG_SEED, assemble_headless_app};

pub fn setup_physics_arena() -> (unbound_engine::core::EngineApp, Entity) {
    let mut app = assemble_headless_app(DEFAULT_ENGINE_RNG_SEED);

    // 1. 生成静态地面（半尺寸 20m x 0.5m x 20m，顶面位于 y = 0.0）
    app.world_mut().spawn((
        Transform::from_translation(Vec3::new(0.0, -0.5, 0.0)),
        RigidBody::fixed(),
        Collider::cuboid(20.0, 0.5, 20.0),
    ));

    // 2. 生成可推动的动态木箱
    app.world_mut().spawn((
        Transform::from_translation(Vec3::new(3.0, 0.5, 0.0)),
        RigidBody::dynamic().with_additional_mass(20.0),
        Collider::cuboid(0.5, 0.5, 0.5),
    ));

    // 3. 生成 3D KCC 角色（运动学位置刚体 + 竖直胶囊碰撞体 + KccConfig / KccState）
    let hero = app.world_mut().spawn((
        Transform::from_translation(Vec3::new(0.0, 1.0, 0.0)),
        RigidBody::kinematic_position().with_lock_rotations(true),
        Collider::capsule_y(0.5, 0.35),
        KccConfig::default(),
        KccState::default(),
    ));

    // 先推进 1 个固定步让 PhysicsPlugin 完成 sync_from_ecs 注册刚体与碰撞体
    app.step_fixed_ticks(1);
    (app, hero)
}

pub fn step_kcc_and_spatial_queries(app: &mut unbound_engine::core::EngineApp, hero: Entity) {
    let dt = app.clock().fixed_dt();
    let config = app
        .world()
        .get::<KccConfig>(hero)
        .expect("hero has KccConfig")
        .clone();
    let mut state = app
        .world()
        .get::<KccState>(hero)
        .expect("hero has KccState")
        .clone();

    // 驱动 KCC 向前移动并带轻微重力下落（支持斜坡、自动上台阶、土狼时间与推箱冲量）
    let desired = Vec3::new(4.0 * dt, -9.81 * dt, 0.0);
    let move_result = {
        let physics = app
            .resources_mut()
            .get_mut::<PhysicsWorld>()
            .expect("PhysicsWorld resource");
        physics
            .move_character(hero, &config, &mut state, desired, false, dt)
            .expect("KCC move should succeed")
    };

    // 将更新后的 KccState 回写至 ECS（纳入 ecs_hash）
    *app.world_mut().get_mut::<KccState>(hero).expect("KccState") = state;
    let _grounded = move_result.grounded;

    // 确定性空间查询：全部按 (distance.to_bits(), entity_id) 确定性排序
    let physics = app.resources().get::<PhysicsWorld>().expect("PhysicsWorld");
    let filter = QueryFilterConfig::default()
        .exclude_entity(hero)
        .exclude_sensors();

    // 1) 视线射线检测
    let _los_hit = physics.raycast(Vec3::new(0.0, 1.2, 0.0), Vec3::X, 10.0, true, &filter);

    // 2) 半径 5m 球体感知重叠查询
    let nearby = physics.overlap_sphere(Vec3::new(0.0, 1.0, 0.0), 5.0, &filter);
    let _nearby_count = nearby.len();

    // 3) 地面法线与可通行坡度探测（45° 最大攀爬角）
    let _ground = physics.probe_ground(
        Vec3::new(0.0, 1.0, 0.0),
        0.25,
        2.0,
        Vec3::Y,
        45.0_f32.to_radians(),
        &filter,
    );
}
```

> **提示**：若需要监听 KCC 推动动态刚体的瞬间并触发音效或特效，可改用 `PhysicsWorld::move_character_with_callback(..., |collision| { ... })`；碰撞体分组过滤通过 `CollisionGroups::new(memberships, filters)` 与 `QueryFilterConfig::with_collision_groups` 精确控制。

---

## 3. `FlowFieldGrid` 大群流场与 `StaggeredScheduler` 分帧调度

面对数百上千个追击同一目标的 AI 单位，为每个单位独立运行 A* 开销过高。`unbound-engine-nav` 提供了**全整数代价流场** `FlowFieldGrid`（零浮点 Dijkstra 积分，正交代价 `CARDINAL_COST = 10`、对角代价 `DIAGONAL_COST = 14`），配合 `SpatialHashGrid` 圆分离与零分配 `CrowdFlowScratch`，可在纯 CPU 下稳定驱动大群单位且完全确定性。

```rust
use unbound_engine::core::spatial::{CircleBody, SpatialHashGrid};
use unbound_engine::core::{Vec2};
use unbound_engine::nav::{
    CrowdFlowScratch, FlowFieldGrid, GridCoord, ScheduledEntity, StaggeredScheduler,
    compute_crowd_velocities_into,
};

pub fn run_flow_field_crowd_step() {
    // 1. 创建 32x32 全整数流场（世界原点 (-16, -16)，单格 1.0m）
    let mut grid = FlowFieldGrid::new(32, 32, Vec2::new(-16.0, -16.0), 1.0)
        .expect("valid flow field dimensions");

    // 2. 设置障碍墙体与多目标汇点，并重建流场
    grid.fill_rect_blocked(GridCoord::new(14, 6), GridCoord::new(14, 24), true);
    grid.set_goals(&[GridCoord::new(26, 16)]);
    grid.set_min_rebuild_interval_ticks(8);
    grid.rebuild_if_needed(1);

    // 3. 构造大群单位圆体与零分配 scratch 缓冲
    let bodies: Vec<CircleBody> = (0..64)
        .map(|i| CircleBody {
            id: i as u64,
            position: Vec2::new(-10.0 + (i % 8) as f32 * 0.9, -4.0 + (i / 8) as f32 * 0.9),
            radius: 0.35,
        })
        .collect();

    let mut spatial = SpatialHashGrid::new(1.0);
    let mut scratch = CrowdFlowScratch::with_capacity(bodies.len());
    let mut velocities = Vec::with_capacity(bodies.len());

    // 4. 一次调用同时求解确定性圆分离与流场方向合成（move_speed = 3.5, separation_weight = 1.8）
    compute_crowd_velocities_into(
        &grid,
        &mut spatial,
        &bodies,
        3.5,
        1.8,
        &mut scratch,
        &mut velocities,
    );
    assert_eq!(velocities.len(), bodies.len());

    // 5. 若需对高开销 AI 决策分帧限流，配合 StaggeredScheduler（每 4 tick 轮转，单 tick 上限 16 单位）
    let mut scheduler = StaggeredScheduler::with_budget(4, 16).expect("valid stride");
    let candidates: Vec<ScheduledEntity> = bodies
        .iter()
        .map(|b| ScheduledEntity::with_default_priority(b.id))
        .collect();
    let due_ids = scheduler.select_next_due_entities(&candidates);
    assert!(due_ids.len() <= 16);
}
```

当动态障碍物在局内开关（例如城门关闭或路障倒塌）时，调用 `grid.apply_dynamic_obstacle_rect(...)` 标记脏区，再调用 `grid.rebuild_dirty_region_if_needed(current_tick)` 仅重算受影响区域，避免全图重算抖动。

---

## 4. `NavRuntime` 3D NavMesh 烘焙与群集局部避障

对于需要 3D 高度层、坡道、窄门双向让行或 `AnimationLink` 跨越的精英 AI 或小队单位，使用 `bake_navmesh` 离线（或加载期）烘焙 `NavMeshAsset`，挂载至 `NavRuntime` 后由 `landmass` + `dodgy_2d` ORCA 自动求解避障速度：

```rust
use unbound_engine::core::Vec3;
use unbound_engine::nav::{
    NavAgentConfig, NavMeshBakeConfig, NavMeshInputGeometry, NavRuntime, bake_navmesh,
};

pub fn run_3d_nav_crowd_avoidance() {
    // 1. 构造可行走平台几何并烘焙 3D NavMeshAsset（纯 CPU、libm 确定性）
    let mut geom = NavMeshInputGeometry::new();
    geom.add_horizontal_plate(-12.0, 12.0, -12.0, 12.0, 0.0);
    // 在场地中央放置一根阻挡柱体
    geom.add_box(Vec3::new(-1.0, 0.0, -1.0), Vec3::new(1.0, 3.0, 1.0));

    let asset = bake_navmesh(&geom, &NavMeshBakeConfig::default()).expect("bake navmesh");

    // 2. 挂载 Island 到 NavRuntime（Y-up 坐标系自动桥接至 landmass）
    let mut nav = NavRuntime::new(0.4);
    let _island = nav
        .add_island(&asset, Vec3::ZERO, 0.0)
        .expect("valid island");

    // 3. 添加两个对向行进的代理，验证 ORCA 避障与窄门确定性破死锁
    let cfg = NavAgentConfig {
        radius: 0.4,
        desired_speed: 3.5,
        max_speed: 5.0,
        target_reached_distance: Some(0.5),
    };
    let agent_a = nav.add_agent(Vec3::new(-6.0, 0.0, 0.0), cfg);
    let agent_b = nav.add_agent(Vec3::new(6.0, 0.0, 0.0), cfg);
    nav.set_agent_target(agent_a, Some(Vec3::new(6.0, 0.0, 0.0)))
        .expect("set target a");
    nav.set_agent_target(agent_b, Some(Vec3::new(-6.0, 0.0, 0.0)))
        .expect("set target b");

    // 4. 按 60Hz 固定步长推进寻路与安全边界钳制位移积分
    let dt = 1.0 / 60.0;
    for _ in 0..120 {
        nav.step(dt);
        for handle in [agent_a, agent_b] {
            if let Some(desired_vel) = nav.desired_velocity(handle) {
                let _new_pos = nav
                    .integrate_agent_motion(handle, desired_vel, dt)
                    .expect("integrate motion");
            }
        }
    }

    // 5. 导出确定性状态哈希（供 LayeredWorldHash::nav_hash 聚合）
    let _nav_hash = nav.deterministic_hash();
}
```

> **联动建议**：若代理同时受 `PhysicsWorld` KCC 约束，在每 tick 的 `Stage::FixedUpdate` 中按如下顺序衔接：
> 1. `nav.step(dt)` 计算每个代理的 `desired_velocity(handle)`；
> 2. 将 `desired_velocity * dt` 喂给 `physics.move_character(...)` 求解贴地与碰撞滑动；
> 3. 用 KCC 产出的真实位置与有效速度调用 `nav.sync_agent_state_clamped(handle, pos, vel)` 回写给 `NavRuntime`。

---

## 5. `PieSession` 同进程进出回滚与零残留验证

在编辑器或工具链中试玩关卡（Play-In-Editor，简称 PIE）时，最常见的隐患是试玩期间污染编辑态 `World`、Undo 栈、物理刚体、导航流场、RNG 或音频/UI 瞬态状态。

`unbound-engine`（启用 `--features editor` 或 `--features debug-overlay` 时导出 `unbound_engine::inspector`）通过 **`PieSession` + `EnginePieParticipants`** 提供全自动闭环保护：

- **进入 PIE（`PieSession::enter`）**：自动序列化编辑态 `.scene.ron` 快照、记录编辑态世界哈希与 Undo 栈深度、对全部 `PieParticipant` 调用 `capture_pie_snapshot()`，并克隆出隔离的 `play_app`。
- **受保护试玩步进（`PieSession::step_play_guarded`）**：在 `catch_unwind` 下执行试玩逻辑；即使玩法代码发生 `panic`，也只会将状态切为 `PieState::Aborted`，不会拖垮宿主进程。
- **退出 PIE（`PieSession::exit`）**：销毁 `play_app`，还原编辑态时钟，对所有参与者执行 `reset_pie_state()` + `restore_pie_snapshot()`，并比对退出前后哈希；若检测到任何污染，自动从 `.scene.ron` 快照硬重载，并返回结构化 `PieExitReport`。

```rust
// 需要启用 `unbound-engine` 的 `debug-overlay` 或 `editor` feature
#[cfg(any(feature = "debug-overlay", feature = "editor"))]
pub fn verify_pie_zero_leak_roundtrip() {
    use unbound_engine::assets::ComponentRegistry;
    use unbound_engine::core::{Transform, Vec3};
    use unbound_engine::inspector::{InspectorComponentRegistry, PieSession, PieStepOutcome};
    use unbound_engine::{DEFAULT_ENGINE_RNG_SEED, EnginePieParticipants, assemble_headless_app};

    let mut editing_app = assemble_headless_app(DEFAULT_ENGINE_RNG_SEED);
    editing_app
        .world_mut()
        .spawn((Transform::from_translation(Vec3::new(1.0, 0.0, 2.0)),));

    // 注册 9 类全量引擎 PIE 参与者（Core/Physics/Nav/Animation/Audio/Assets/Ui/Render/Input）
    let mut pie_bundle = EnginePieParticipants::new_headless(DEFAULT_ENGINE_RNG_SEED);
    let inspector = InspectorComponentRegistry::new();
    let spawner = ComponentRegistry::new();
    let undo_len_before = 3_usize;

    let mut session = PieSession::new();
    let mut play_app = {
        let mut participants = pie_bundle.participants_mut();
        session
            .enter(
                &editing_app,
                &inspector,
                &spawner,
                &mut participants,
                undo_len_before,
            )
            .expect("enter PIE")
    };

    // 在试玩沙盒中推进逻辑（模拟物理与导航状态推进，甚至容忍受控 panic）
    let outcome = session
        .step_play_guarded(&mut play_app, |app| {
            app.step_fixed_ticks(30);
        })
        .expect("guarded play step");
    assert_eq!(outcome, PieStepOutcome::Completed);

    // 退出 PIE 并校验全量零泄漏
    let report = {
        let mut participants = pie_bundle.participants_mut();
        session
            .exit(
                &mut editing_app,
                play_app,
                &inspector,
                &spawner,
                &mut participants,
                undo_len_before,
            )
            .expect("exit PIE")
    };

    assert!(
        report.is_zero_leak(),
        "PIE 退出检测到残留: leaked={:?}, world_matched={}",
        report.leaked_participants,
        report.world_hash_matched
    );
    assert!(pie_bundle.all_transient_states_clean());
}
```

> 若你的游戏额外引入了自定义全局缓存或状态机，请参阅 [自定义 PIE 参与者实战](../cookbook/custom-pie-participant.md)，为其实现 `PieParticipant` Trait 并一并传入 `participants` 切片即可纳入零泄漏门禁。

---

## 6. 下一步

至此，你已经打通了无头仿真、物理 KCC、导航流场/避障与 PIE 零残留回滚。下一步请阅读 [教程 03：资产打包校验、流式预算、原子存档槽位与 Hub 诊断](./03-asset-bundles-and-save-slots.md)，完成生产级资产管线、抗掉电存档槽位与 CI 诊断闭环。
