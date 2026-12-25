# PIE 生命周期与四阶段确定性调度规范

> 本文档是 `unbound-engine` **运行期调度契约**与 **Play-In-Editor（PIE）零泄漏状态机**的权威架构规范，对应源码基准为 `crates/unbound-engine-core`（L0）、各 L1 子系统插件、`crates/unbound-engine-inspector`（L2）与 `crates/unbound-engine`（L3）。
> 若需动手扩展自定义子系统的 PIE 接入，请直接参阅实战手册 [自定义 `PieParticipant` 接入实战](../cookbook/custom-pie-participant.md)。

---

## 1. 四阶段确定性调度模型（`Stage`）

`EngineApp`（`unbound_engine::core::EngineApp`）将引擎主循环固定划分为四个串行阶段，按 `Stage` 枚举声明顺序依次推进：

| 顺序 | 阶段（`Stage`） | 执行频率 | 职责边界 |
| --- | --- | --- | --- |
| 1 | `Stage::Init` | 幂等仅执行一次（首次 `initialize()` / `step_frame()` 前） | 资源与初始状态装配；禁止写入跨帧瞬态依赖 |
| 2 | `Stage::FixedUpdate` | 每帧 `0..N` 次（默认 `fixed_dt = 1.0 / 60.0` s） | **所有决定性仿真逻辑**：输入采样、物理积分与碰撞、动画状态机、导航与群体寻路、AI 决策、游戏玩法状态推进 |
| 3 | `Stage::Update` | 每帧固定 1 次 | 依赖 `alpha` 的视觉插值、UI 动效与 HUD 刷新、音频命令消费等非决定性或表现层更新 |
| 4 | `Stage::RenderExtract` | 每帧固定 1 次 | 将 ECS / 相机 / UI 锚点增量同步至渲染提取层；**严禁回写任何仿真状态** |

### 1.1 同一阶段内的确定性排序规则

通过 `EngineApp::add_system_with_order(stage, order, name, func)` 注册的系统在同一 `Stage` 内按 `(order, sequence)` **升序**排列：

- `order: i32` 数值越小越先执行；`EngineApp::add_system` 默认 `order = 0`。
- 相同 `order` 下按注册先后顺序 `sequence: usize` 稳定排序，杜绝哈希表遍历带来的非确定性。

### 1.2 固定时间步长与帧推进契约

`FixedTimestepClock`（`unbound_engine::core::FixedTimestepClock`）管理累加器与防螺旋死亡钳位：

- 默认参数：`fixed_dt = 1.0 / 60.0`（60 Hz）、`max_frame_dt = 0.1`（单帧最大钳位 100 ms）、`time_scale = 1.0`。
- `advance(delta_seconds) -> u32`：先将 `delta_seconds` 钳位至 `[0.0, max_frame_dt]`，累加 `unscaled_elapsed`，再乘以 `time_scale` 写入累加器，并在 `while accumulator + 1e-6 >= fixed_dt` 循环中扣减步长并递增 `tick`。
- `EngineApp::step_frame(delta_seconds) -> FrameReport` 的精确执行序列：
  1. `self.initialize()`（幂等触发 `Stage::Init`）；
  2. `steps = self.clock.advance(delta_seconds)`；
  3. 循环 `step_idx in 0..steps` 运行 `Stage::FixedUpdate`，其中 `TimeContext.is_first_fixed_tick_in_frame = (step_idx == 0)`、`fixed_steps_this_frame = steps`、`alpha = 0.0`；
  4. 运行 `Stage::Update`（携带当前插值系数 `alpha = clock.interpolation_alpha()`）；
  5. 运行 `Stage::RenderExtract`；
  6. 调用 `self.events.swap_all()` 翻转双缓冲事件队列（清空上一帧读缓冲，将本帧写缓冲切换为下一帧读缓冲）；
  7. 递增 `frame_count` 并返回 `FrameReport`。
- **无头确定性步进**：`EngineApp::step_fixed_ticks(ticks)` 绕过墙钟波动，每个 tick 严格调用 `clock.advance_one_fixed_step()`，并依次执行 1 次 `FixedUpdate` -> `Update`（`alpha = 0.0`）-> `RenderExtract` -> `events.swap_all()`，确保离线测试与黄金回放逐 tick 比特级一致。

> **系统上下文（`SystemContext<'a>`）**：每个系统运行期统一接收 `world: &mut World`、`resources: &mut Resources`、`events: &mut EventRegistry`、`dirty: &mut DirtySet` 与 `time: TimeContext`（含 `fixed_dt`、`frame_dt`、`unscaled_dt`、`alpha`、`tick`、`is_first_fixed_tick_in_frame`、`fixed_steps_this_frame`）。

---

## 2. 标准插件装配与系统执行清单

调用 `StandardEnginePlugins::build`（或门面辅助函数 `assemble_standard_app` / `assemble_headless_app`，位于 `crates/unbound-engine/src/assembly.rs`）时，引擎按固定顺序装配各子系统并插入 `DeterministicRng::new(rng_seed)`（默认种子 `DEFAULT_ENGINE_RNG_SEED = 0x5EED_CAFE_1234_5678`）。

下表列出所有内建系统的真实注册阶段、`order` 与职责：

| 注册顺序 | 来源插件 | `Stage` | `order` | 系统名 / 类型 | 关键职责 |
| --- | --- | --- | --- | --- | --- |
| 1 | `AssetsPlugin` | — | — | 资源管理插件（按需） | 资产句柄表、热重载防抖队列 `ReloadDebounceQueue` |
| 2 | `InputPlugin` | `FixedUpdate` | `-1000` (`INPUT_SYSTEM_ORDER`) | `input_consume_pending_queue` | 在所有玩法与物理系统之前消费输入队列、更新动作与组合键状态 |
| 3 | `PhysicsPlugin` | `FixedUpdate` | `0` | `physics_fixed_step` | 4 步管道：`sync_from_ecs` -> 按 `Entity` 升序步进 KCC -> `PhysicsWorld::step` -> 回写 `Transform` 并发射 `CollisionEvent` / `SensorEvent` |
| 4 | `AnimationPlugin` | `FixedUpdate` | `0` | `animation_fixed_step` | 推进骨骼动画状态机、触发动画事件并步进 `TweenPlayer` |
| 5 | `NavPlugin` | `FixedUpdate` | `0` | `nav_runtime_step` | 推进 `NavRuntime` 寻路、避障与 `StaggeredScheduler` 分帧导航 |
| 6 | `AnimationPlugin` | `Update` | `0` | `animation_update_interpolate` | 按 `TimeContext.alpha` 计算骨骼蒙皮插值矩阵 |
| 7 | `AudioPlugin` | `Update` | `0` | `AudioConsumeSystem` | 消费 `AudioCommandEvent` 并驱动 `AudioService`（无头模式使用 `AudioPlugin::headless()` / `NullAudioBackend`） |
| 8 | `UiPlugin` | `Update` | `100` (`UI_UPDATE_SYSTEM_ORDER`) | `ui_step_animations_and_hud` | 推进 UI 缓动动画与 HUD 绑定更新 |
| 9 | `RenderExtractPlugin` | `RenderExtract` | `0` | `render_extract_dirty_sync` | 按 `DirtySet` 增量同步渲染实体与相机到 `RetainedRenderWorld` |
| 10 | `UiPlugin` | `RenderExtract` | `200` (`UI_RENDER_EXTRACT_SYSTEM_ORDER`) | `ui_extract_world_anchors` | 在渲染提取末尾将世界坐标锚点投影至屏幕空间 UI |

> **关键约束**：业务自定义玩法系统若依赖本帧最新输入，应注册在 `Stage::FixedUpdate` 且 `order > -1000`（通常默认 `order = 0`，置于 `InputPlugin` 之后）；若需在物理步进前写入期望速度/意图，请使用 `-999..=-1` 的负 `order`；若需消费本帧物理碰撞结果，请使用 `order >= 1`。

---

## 3. PIE 状态机与进出 / Panic 回滚契约

编辑态（Editing）与运行态（Playing）隔离由 `unbound_engine_inspector::PieSession`（L2）驱动，其核心目标是**编辑态零污染、运行态崩溃不拖垮编辑器、退出后 100% 比特级可校验复原**。

### 3.1 `PieState` 状态转换

```text
                enter()
   Editing ───────────────► Playing
      ▲                        │
      │                        │ step_play_guarded() 捕获 panic
      │ exit()                 ▼
      └─────────────────── Aborted { reason }
```

- `PieState::Editing`：编辑态，允许修改场景与 Undo 栈。
- `PieState::Playing`：运行态，所有仿真只在克隆隔离的 `play_app: EngineApp` 中推进；`editing_app` 保持只读冻结。
- `PieState::Aborted { reason: String }`：当 `step_play_guarded` 捕获到玩法系统 panic 时自动切入此状态，防止进程崩溃；调用方随后仍须执行 `exit()` 完成彻底清理与状态回滚。

### 3.2 `enter()` 冻结与快照契约

`PieSession::enter(&mut self, editing_app, inspector, spawner, participants, current_undo_len) -> Result<EngineApp, InspectorError>` 依次执行：

1. 校验当前状态必须为 `PieState::Editing`，否则返回错误。
2. 将 `editing_app` 当前场景序列化为 `.scene.ron` 自动快照（`pie_auto_snapshot`），并计算 `pre_enter_world_hash: [u8; 32]`。
3. 遍历传入的 `participants: &mut [&mut dyn PieParticipant]`，对每个参与者调用 `capture_pie_snapshot()`，并按顺序记录 `(participant_name(), state_hash())` 作为退出校验基线。
4. 记录 `pre_enter_undo_len = current_undo_len` 与 `pre_enter_clock = editing_app.clock().clone()`。
5. 创建隔离的 `play_app: EngineApp`，将 `.scene.ron` 自动快照与时钟状态恢复到 `play_app` 中，切换状态至 `PieState::Playing` 并返回 `play_app`。

### 3.3 `step_play_guarded()` Panic 捕获隔离契约

`PieSession::step_play_guarded(&mut self, play_app, step_fn) -> Result<PieStepOutcome, InspectorError>` 使用 `std::panic::catch_unwind(AssertUnwindSafe(...))` 包裹每一帧或每一 tick 的运行期步进：

- 正常完成时返回 `PieStepOutcome::Stepped`。
- 若业务脚本或子系统在运行态触发 `panic!`（支持 `&str` 与 `String` payload 提取），状态机捕获 panic，切换至 `PieState::Aborted { reason }` 并返回 `PieStepOutcome::Aborted { reason }`。
- 编辑器宿主收到 `Aborted` 后无需重启，直接调用 `exit()` 即可丢弃受损的 `play_app` 并无损回到编辑态。

### 3.4 `exit()` 回滚、零泄漏校验与强恢复契约

`PieSession::exit(&mut self, editing_app, play_app, inspector, spawner, participants, current_undo_len) -> Result<PieExitReport, InspectorError>` 在 `Playing` 或 `Aborted` 状态下均可执行，步骤严格固定：

1. **显式销毁运行态**：`drop(play_app)`，释放运行期 ECS 与临时资源。
2. **恢复时钟**：`*editing_app.clock_mut() = snapshot.pre_enter_clock`。
3. **两段式参与者复原**：对每个 `participant` 依次调用 `reset_pie_state()`（清空运行期瞬态队列、缓冲、脏标记、事件、热重载防抖项），再调用 `restore_pie_snapshot()`（还原进 PIE 前的编辑态状态）。
4. **编辑态世界哈希校验与兜底强恢复**：计算 `post_exit_world_hash` 并与 `pre_enter_world_hash` 比对；若因外部误改导致不一致，自动从 `pie_auto_snapshot`（`.scene.ron`）强制重载 `editing_app`，并在报告中标记 `reloaded_from_auto_snapshot = true`。
5. **参与者列表与哈希逐项审计**：比对退出时的 `participants` 切片与进入时的基线，任何异常均记录至 `leaked_participants: Vec<String>`：
   - 缺失参与者：`"{name}:missing_on_exit"`；
   - 多余参与者：`"{name}:unexpected_on_exit"`；
   - 顺序漂移：`"{expected}:order_mismatch({actual})"`；
   - 哈希不一致：记录 `actual` 参与者名，标识存在隐式状态泄漏。
6. **Undo 栈污染检查**：校验 `undo_stack_unpolluted = (current_undo_len == snapshot.pre_enter_undo_len)`。
7. 切回 `PieState::Editing` 并返回 `PieExitReport`。调用 `report.is_zero_leak()` 仅在世界哈希匹配、无任何 `leaked_participants` 且 `undo_stack_unpolluted == true` 时返回 `true`。

> **注意**：若手动管理 `EngineApp` 的瞬态事件与脏标，可在 `reset_pie_state()` 中调用 `EngineApp::reset_pie_transient_state()`（内部调用 `events.reset_all_pie()` 与 `dirty.clear_all()`）。

---

## 4. `PieParticipant` 契约与全子系统清单

L0 契约 `unbound_engine_core::PieParticipant` 定义五个方法：

```rust
pub trait PieParticipant {
    fn participant_name(&self) -> &'static str;
    fn capture_pie_snapshot(&mut self);
    fn reset_pie_state(&mut self);
    fn restore_pie_snapshot(&mut self);
    fn state_hash(&self) -> [u8; 32];
}
```

### 4.1 L3 统一 9 类隐式状态容器（`EnginePieParticipants`）

`unbound_engine::pie::EnginePieParticipants` 将引擎全部 9 类隐式状态聚合为统一容器，可通过 `EnginePieParticipants::new_headless(rng_seed)` 快速构建，并通过 `participants_mut() -> [&mut dyn PieParticipant; 9]` 直接喂给 `PieSession::enter` / `exit`：

| 序号 | 字段名 | 适配器类型 | `participant_name()` | 托管的隐式状态与快照/复原语义 |
| --- | --- | --- | --- | --- |
| 1 | `core_runtime` | `CoreRuntimePieParticipant` | `"core_runtime"` | `DeterministicRng`、`FixedTimestepClock`、`SpatialHashGrid`、`SpatialHashGrid3D`、`DirtySet` |
| 2 | `physics` | `PhysicsPieParticipant` | `"physics"` | `PhysicsWorld`（经 `to_snapshot_bytes()` / `restore_from_snapshot_bytes()` 全量快照复原） |
| 3 | `nav` | `NavPieParticipant` | `"nav"` | `NavRuntime`、可选 `FlowFieldGrid`、`StaggeredScheduler` |
| 4 | `animation` | `AnimationPieParticipant` | `"animation"` | `Vec<AnimatedSkeleton>`、`Vec<TweenPlayer>` |
| 5 | `audio` | `AudioPieParticipant` | `"audio"` | `AudioService`（`capture_pie_snapshot` / `reset_pie_runtime` 停音清队列 / `restore_pie_snapshot`） |
| 6 | `assets_reload` | `AssetsReloadPieParticipant` | `"assets_reload_queue"` | `ReloadDebounceQueue`（退出时清空待处理热重载队列并复原） |
| 7 | `input` | `InputRuntime` | `"input"` | 动作映射、上下文栈、输入队列源与 `ChordComboRecognizer`（直接实现 `PieParticipant`） |
| 8 | `ui` | `UiPieParticipant` | `"ui"` | `UiRuntime`（基于 `UiRuntimePieSnapshot` 复原动效与节点瞬态） |
| 9 | `render_camera` | `RenderCameraPieParticipant` | `"render_camera"` | `RetainedRenderWorld`、`SkinMatrixPalette`、`ExtractedCameras`、`DebugWireframeQueue`、`VisibilityPolicy`、`RenderDiagnosticsResource`、`FollowCameraRig`、`SpringArmState`、`TargetLockCameraRig` |

`EnginePieParticipants` 同时提供：
- `layered_world_hash(&self, app)` / `layered_world_hash_with_ecs(&self, ecs_hash)`：直接从 9 类托管状态与 ECS 计算 6 层 `LayeredWorldHash`。
- `all_transient_states_clean(&self) -> bool`：断言所有运行期瞬态队列（脏集合、调试线框、事件/重载队列等）在退出后归零。

### 4.2 L0 / L1 原生直接实现 `PieParticipant` 的类型清单

除 L3 聚合适配器外，以下底层组件已在各自 crate 内直接实现 `PieParticipant`，可在独立子系统测试或自定义装配中单独接入 `PieSession`：

| 层级 | Crate | 类型 | 源码位置 |
| --- | --- | --- | --- |
| L0 | `unbound-engine-core` | `EventRegistry` | `crates/unbound-engine-core/src/events.rs` |
| L0 | `unbound-engine-core` | `DirtySet` | `crates/unbound-engine-core/src/dirty.rs` |
| L1 | `unbound-engine-input` | `InputRuntime` | `crates/unbound-engine-input/src/lib.rs` |
| L1 | `unbound-engine-input` | `ChordComboRecognizer` | `crates/unbound-engine-input/src/combo.rs` |
| L1 | `unbound-engine-nav` | `NavRuntime` | `crates/unbound-engine-nav/src/navmesh.rs` |
| L1 | `unbound-engine-nav` | `FlowFieldGrid` | `crates/unbound-engine-nav/src/flow_field.rs` |
| L1 | `unbound-engine-nav` | `StaggeredScheduler` | `crates/unbound-engine-nav/src/scheduler.rs` |

---

## 延伸阅读

- [确定性与分层哈希规范](./determinism-and-hash-layers.md)
- [自定义 `PieParticipant` 接入实战](../cookbook/custom-pie-participant.md)
- [架构总览与分层基线](../architecture-spec.md)
