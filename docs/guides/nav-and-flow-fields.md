# 导航、Flow Field 代价场与多单位集成实战指南

`unbound-engine-nav` 同时提供面向百至千级同屏大群单位的**全整数 2D `FlowFieldGrid`** 与面向 3D 复杂关卡的 **`rerecast 1.0` + `landmass 0.9` 导航运行时 `NavRuntime`**，并配套 `StaggeredScheduler` 分帧降频调度器，全链路坚持纯 CPU 无头确定性与稳态零堆分配。

本指南聚焦四项实战主题：**`FlowFieldGrid` 全整数架构**、**双层代价场与刷新节流**、**历史黄金哈希兼容策略**，以及 **多单位大群与 3D `NavRuntime` 集成**。

---

## 1. `FlowFieldGrid` 全整数架构与核心原语

### 1.1 关键整数常量与类型

为了消除跨平台浮点误差对寻路平票决策的影响，`FlowFieldGrid` 的代价场、积分场与流向场全部基于确定性整数算术构建：

| 常量 / 类型 | 数值 / 语义 | 说明 |
| :--- | :--- | :--- |
| `CARDINAL_COST` | `10` (`u32`) | 正交四邻域基础移动代价 |
| `DIAGONAL_COST` | `14` (`u32`) | 对角四邻域基础移动代价（整数近似 $10\sqrt{2}$） |
| `DEFAULT_WALKABLE_COST` | `1` (`u8`) | 默认可行走地形基础代价倍率 |
| `IMPASSABLE_CELL` | `u8::MAX` (`255`) | 不可通行障碍物标记 |
| `UNREACHABLE_COST` | `u32::MAX` | 不可达网格单元的积分场哨兵值 |
| `DEFAULT_REBUILD_INTERVAL_TICKS` | `8` (`u64`) | 大群场景推荐的最小重建间隔（60 Hz 下约 `133ms`） |
| `GridCoord` | `{ x: u32, y: u32 }` | 网格列/行索引（对应世界 X/Y 平面坐标） |
| `FlowDir` | `{ dx: i8, dy: i8 }` | 离散 8 方向流向矢量；提供 `to_fixed_milli()`（正交 `1000` / 对角 `707`）与 `to_vec2()` |

### 1.2 稳态零堆分配、无切角与代理目标机制

`FlowFieldGrid::new(width, height, origin, cell_size)` 在构造期一次性预分配内部工作缓冲（`cost_field`、`extra_cost_field`、`integration_field`、`flow_field`、`goals_scratch`、`open_heap`、`bfs_queue`、`bfs_visited`），并做维度与总单元上限校验（失败返回 `FlowFieldError::{InvalidDimensions, InvalidCellSize, GridTooLarge}`）：

- **严格禁止对角切角**：生成流向场时，仅当两个正交邻格均可行走时才允许对角转移，避免大群单位卡在直角墙角。
- **确定性平票决胜**：8 方向邻域按固定顺序（前 4 个正交、后 4 个对角）扫描，积分代价值相同时优先选择正交方向并按固定索引决胜。
- **墙内目标自动降级**：若 `set_goals(&[...])` 传入的目标格恰好落在 `IMPASSABLE_CELL` 障碍内，`rebuild()` 会运行确定性 BFS 选取最近的可行走代理格，结果可通过 `resolved_goals()` 查验，防止整张流场失效。

---

## 2. 双层代价场与固定帧刷新预算

`FlowFieldGrid` 将静态地形障碍与动态环境惩罚解耦为两层整数代价场：

| 层级 | API | 适用场景与行为 |
| :--- | :--- | :--- |
| **静态基础代价场** (`u8`) | `set_cost(coord, cost)`、`set_blocked(coord, blocked)`、`fill_rect_blocked(min, max_inclusive, blocked)`、`cost(coord)`、`is_walkable(coord)` | 墙体、高地、道路权重；传入 `0` 会自动钳制为 `DEFAULT_WALKABLE_COST` |
| **动态穿越惩罚场** (`u16`) | `set_cell_traversal_cost(x, y, extra_cost)`、`cell_traversal_cost(x, y)`、`clear_extra_costs()` | 泥沼、火焰、毒雾等临时危险区；仅当存储值实际变化时标脏，**稳态零堆分配** |

### 重建节流控制

大群追踪移动目标时，无需每 Tick 全图重建 Dijkstra 积分场：

1. 调用 `grid.set_min_rebuild_interval_ticks(DEFAULT_REBUILD_INTERVAL_TICKS)`（默认每 8 Tick 重建一次）。
2. 每 Tick 调用 `grid.set_goals(&[player_cell])`（内部复用 `goals_scratch` 去重排序，仅目标网格坐标真正变化时才标脏）。
3. 调用 `grid.rebuild_if_needed(current_tick)`：仅当 `is_dirty()` 为真且距 `last_rebuild_tick()` 已满冷却间隔时执行重建并返回 `true`；需立即生效时可直接调用 `grid.rebuild()`，并通过 `rebuild_count()` 监控预算消耗。

---

## 3. 历史黄金哈希兼容策略

在 `swarm_slice` 等长期维护的黄金回放夹具中，引入新字段（例如动态穿越惩罚场 `extra_cost_field`）最容易破坏既有 `.replay` 的终态 `nav_hash`。`FlowFieldGrid::deterministic_hash(&self)` 采用了**零值省略的条件混入策略**：

```text
BLAKE3 摘要输入顺序：
1. width (u32 LE)
2. height (u32 LE)
3. cost_field (&[u8])
4. [条件混入] 仅当 extra_cost_field.iter().any(|&c| c != 0) 时：
   逐元素写入 extra_cost_field (u16 LE)
5. integration_field (逐元素 u32 LE)
6. flow_field (逐元素 [dx as u8, dy as u8])
```

### 工程兼容约束

- **默认全零零破坏**：任何未调用 `set_cell_traversal_cost`（或调用 `clear_extra_costs()` 归零）的网格，其 `deterministic_hash()` 与引入 `extra_cost_field` 之前的历史黄金回放**逐字节完全一致**。
- **启用动态代价后自动区分**：一旦任意单元格设置了非零 `extra_cost`，完整 `extra_cost_field` 立即参与哈希计算，确保即使流向恰好未变，代价场差异也会被 `LayeredWorldHash` 的 `HashLayer::Nav` 捕获。
- **PIE 零残留**：`FlowFieldGrid` 实现了 `PieParticipant`（`participant_name() == "unbound_engine_nav::flow_field"`），`reset_pie_state()` 会将 `extra_cost_field` 全量清零并重置积分场、流向场与重建计数，`restore_pie_snapshot()` 完整还原编辑态。

---

## 4. 多单位导航集成实战

### 4.1 大群 Flow Field + `SpatialHashGrid` 零分配速度合成

结合 `unbound_engine_core::SpatialHashGrid` 的圆碰撞分离力，可以零堆分配驱动上千同屏单位流式追击并自动散开，避免重叠堆叠成单点：

```rust
use unbound_engine::core::{CircleBody, SpatialHashGrid, Vec2};
use unbound_engine::nav::{
    CrowdFlowScratch, DEFAULT_REBUILD_INTERVAL_TICKS, FlowFieldGrid, GridCoord,
    compute_crowd_velocities_into,
};

fn step_swarm_navigation(
    grid: &mut FlowFieldGrid,
    spatial_grid: &mut SpatialHashGrid,
    bodies: &[CircleBody],
    player_world_pos: Vec2,
    current_tick: u64,
    scratch: &mut CrowdFlowScratch,
    out_velocities: &mut Vec<Vec2>,
) {
    // 1. 仅在玩家跨格时标脏，并受冷却预算节流重建
    grid.set_min_rebuild_interval_ticks(DEFAULT_REBUILD_INTERVAL_TICKS);
    if let Some(goal) = grid.world_to_grid(player_world_pos) {
        grid.set_goals(&[goal]);
    }
    let _rebuilt = grid.rebuild_if_needed(current_tick);

    // 2. 零分配批量合成 Flow Field 方向 + 确定性圆分离力
    compute_crowd_velocities_into(
        grid,
        spatial_grid,
        bodies,
        4.5, // move_speed (m/s)
        2.0, // separation_weight
        scratch,
        out_velocities,
    );
}
```

对于单个实体的自定义合成，也可直接调用 `combine_flow_and_separation(grid, position, move_speed, separation_push, separation_weight)`（自动清洗 `NaN`/`Inf` 并将合速度钳制在 `move_speed` 内）。

### 4.2 分帧降频调度（`StaggeredScheduler`）

当 AI 索敌、视野探测或重型路径重算无需每帧全量执行时，使用 `StaggeredScheduler` 将实体均匀分摊到 `stride` 帧中：

- 核心判定原语：`is_due_on_tick(tick, entity_slot, stride)`，采用回绕加法 `(tick + entity_slot) % stride == 0`，避免大 Tick 溢出。
- 确定性预算截断：通过 `StaggeredScheduler::with_budget(stride, max_budget_per_tick)` 构造带单帧上限的调度器；调用 `select_due_into(tick, candidates, &mut out)`（按 `(Reverse(priority), entity_slot)` 确定性排序）或 `select_next_due_into(candidates, &mut out)`（自动推进 `rotation_cursor()`）。
- 负载分布自检：调用 `bucket_distribution(&entity_slots)` 验证各帧桶是否均衡。`StaggeredScheduler` 同样实现了 `PieParticipant`。

### 4.3 3D `NavRuntime` 多代理、破死锁与 `AnimationLink`

针对立体多层场景或需要精确局部避障（ORCA）的英雄/精英单位，使用 `NavPlugin` 与 `NavRuntime`：

| 能力 | 核心 API | 行为保障 |
| :--- | :--- | :--- |
| 离线烘焙与加载 | `NavMeshInputGeometry`、`NavMeshBakeConfig`、`bake_navmesh`、`NavMeshAsset::{to_bytes, from_bytes, save_to_file, load_from_file}` | 基于 `rerecast 1.0`（`libm` 确定性数学），文件头魔数 `NAVMESH_MAGIC` (`UBNM`)、版本 `NAVMESH_FORMAT_VERSION` (`1`) |
| Y-up 坐标桥接 | `YUpCoordinateSystem` | 零开销将引擎 Y-up 映射为 `landmass` Z-up `(x, -z, y)` |
| 多 Agent 避障与边界回拉 | `NavRuntime::{add_island, add_agent, set_agent_target, step, desired_velocity, sync_agent_state_clamped, integrate_agent_motion}` | ORCA 速度越界时二分回拉至合法 NavMesh，防止被挤出可行走面 |
| 窄门对称破死锁 | `DEADLOCK_STALL_TICKS`（`30` Tick @60Hz）、`agent_stall_ticks`、`agent_deadlock_active`、`deadlock_break_count` | 连续停滞达 30 Tick 时自动介入让行/优先通行窗口打破死锁 |
| 跨层动作链接 | `add_animation_link`、`begin_animation_link_traversal`、`advance_animation_link_traversal`、`abort_animation_link_traversal`、`sample_link_arc` | 严格执行 `AnimationLinkPhase::{Idle, Approaching, Traversing, Recovering}` 四态机，死亡时调用 `cancel_agent_for_death` 安全回落 |
