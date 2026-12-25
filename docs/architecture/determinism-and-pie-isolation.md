# 确定性仿真与 PIE 隔离架构深度解析

> 本文档面向 `unbound-engine` 引擎开发者与核心子系统维护者，系统阐述引擎 **100% 纯 CPU 无头确定性架构**、**`state_hash()` 与 `LayeredWorldHash` 哈希链**、**`UBRPLY01` 回放与双跑逐比特一致校验机制**，以及 **`PieSession` / `PieParticipant` 异常回滚零残留契约与常见踩坑清单**。
>
> - 相关规范：[确定性与分层哈希规范（`LayeredWorldHash`）](./determinism-and-hash-layers.md) · [PIE 生命周期与四阶段确定性调度规范](./pie-lifecycle-and-tick-order.md)
> - 实操参考：[自定义 `PieParticipant` 接入实战](../cookbook/custom-pie-participant.md) · [无头回放录制与 `O(log N)` 分叉二分排查](../cookbook/headless-replay-bisect.md)

## 1. 100% 纯 CPU 无头确定性架构

`unbound-engine` 的核心设计前提是：**同一套初始状态、随机种子与输入序列，在任意操作系统、CPU 架构、有无 GPU/声卡/手柄的环境下，按固定步长推进后产出的仿真状态必须逐比特一致**。所有游戏玩法仿真严格运行在纯 CPU 的 `Stage::FixedUpdate` 中，渲染、音频硬件输出与 UI 表现层仅单向只读消费仿真结果，严禁回写。

### 1.1 禁止原语与静态门禁（`scripts/check_determinism_lints.py`）

为防止非确定性原语悄然混入生产源码，仓库通过 [`scripts/check_determinism_lints.py`](../../scripts/check_determinism_lints.py) 对生产 Rust 源码执行静态词法扫描（自动剥离注释、字符串字面量与 `#[cfg(test)]` 测试块，跳过 `tests/`、`examples/`、`benches/` 目录），强制拦截以下 6 类高危原语：

| 规则名 | 拦截原语 | 非确定性根源 | 引擎标准替代方案 |
| :--- | :--- | :--- | :--- |
| `std_hashmap` | `std::collections::HashMap`（含分组 `use`） | 默认 `RandomState` 每次进程启动随机化哈希种子，导致遍历顺序漂移 | `std::collections::BTreeMap` 或按 `Entity` / 稳定 ID 显式排序后遍历 |
| `std_hashset` | `std::collections::HashSet`（含分组 `use`） | 同上，集合迭代与序列化顺序不可复现 | `std::collections::BTreeSet` 或有序 `Vec` + `sort_unstable()` + `dedup()` |
| `instant_now` | `Instant::now()` / `std::time::Instant::now()` | 依赖单调墙钟，帧率波动或 CI 机器负载直接改变逻辑分支 | 读取 `TimeContext`（`fixed_dt`、`tick`、`unscaled_dt`）或外部显式注入微秒样本 |
| `system_time_now` | `SystemTime::now()` / `std::time::SystemTime::now()` | 依赖宿主系统时间与时区/NTP 跳变 | 使用逻辑 `tick` 计数或确定性版本号 |
| `rand_thread_rng` | `rand::thread_rng()` | 依赖操作系统熵源且线程局部状态不可控 | 统一使用 L0 `DeterministicRng`（默认种子 `DEFAULT_ENGINE_RNG_SEED = 0x5EED_CAFE_1234_5678`） |
| `rand_random` | `rand::random::<T>()` | 隐式调用 `thread_rng()` | 从资源中的 `DeterministicRng` 派生确定性随机数 |

**受控豁免机制**：
- **路径级白名单**：仅限宿主 CLI 工具 `crates/unbound-engine-hub/` 与文件系统防抖监听模块 `crates/unbound-engine-assets/src/reload.rs`。
- **签名适配白名单**：例如 `crates/unbound-engine-nav/src/navmesh.rs` 中因上游 `landmass::Archipelago::find_path` 强制要求 `&HashMap` 参数而传入空表且永不遍历。
- **行内显式豁免**：若第三方库 API 确需构造空容器或宿主采样，可在代码行尾附加 `// determinism-allow: <客观原因>` 注释；审计脚本会在 JSON 报告中单独登记每一条豁免，供 Code Review 复核。

此外，物理层在 `crates/unbound-engine-physics/src/determinism.rs` 施加了**编译期特性互斥守卫**：当 `rapier3d` 同时开启 `enhanced-determinism` 与 `simd8` 时直接触发 `compile_error!`，并暴露运行期自检函数 `is_enhanced_determinism_enabled()` 与 `verify_feature_combination(&[&str]) -> Result<(), DeterminismGuardError>`。

### 1.2 固定时间步、时间缩放与防死亡螺旋子步进

确定性时间推进由 L0 [`crates/unbound-engine-core/src/time.rs`](../../crates/unbound-engine-core/src/time.rs) 的 `FixedTimestepClock` 与内部状态机 `FixedStepAccumulator` 统一管控：

- **核心常量**：
  - `DEFAULT_FIXED_DT: f32 = 1.0 / 60.0`（60 Hz 固定逻辑步长，约 16.67 ms）；
  - `DEFAULT_MAX_FRAME_DT: f32 = 0.1`（单帧未缩放时间钳制上限 100 ms）；
  - `DEFAULT_MAX_SUBSTEPS: u32 = 8`（默认单帧最多执行 8 次固定子步，阻断卡顿雪崩）；
  - `MAX_ALLOWED_SUBSTEPS: u32 = 1024`（配置级硬天花板）；
  - `MAX_TIME_SCALE: f32 = 64.0`（最大快进倍率上限）。
- **确定性时间缩放（`TimeScale`）**：
  - 支持暂停（`TimeScale::PAUSED = 0.0`）、慢动作（`0.0 < s < 1.0`）、正常速率（`TimeScale::NORMAL = 1.0`）与快进（`1.0 < s <= 64.0`）。
  - 构造入口 `TimeScale::new(scale)` 与 `TimeScale::with_max(scale, max_scale)` 会将任意 `NaN`、`±Inf`、负值或 `-0.0` 确定性清洗为 `+0.0`，杜绝浮点异常污染累加器。
- **子步进与溢出策略（`SubstepConfig` / `SubstepReport`）**：
  - 调用 `clock.advance_substeps(delta_seconds) -> SubstepReport` 时，先将 `delta_seconds` 钳制至 `[0.0, max_frame_dt]`，再乘以 `time_scale` 写入累加器，并在 `accumulator + 1e-6 >= fixed_dt` 条件下循环扣减直至达到 `max_substeps`。
  - 当触发 `max_substeps` 截断时，`SubstepReport.clamped_by_max_substeps` 置为 `true` 并记录 `discarded_seconds`：若 `discard_excess_accumulator == true`（默认），直接清零残余累加器彻底切断死亡螺旋；若为 `false`，仅保留对 `fixed_dt` 取模后的亚步长残余供渲染插值平滑过渡。
- **实时步进 vs 无头确定性步进**：
  - 桌面宿主使用 `EngineApp::step_frame(delta_seconds) -> FrameReport`，按 `Stage::Init`（幂等一次）→ `0..steps` 次 `Stage::FixedUpdate` → `Stage::Update(alpha)` → `Stage::RenderExtract` → `events.swap_all()` 推进。
  - 无头回归、自动化测试与回放校验统一使用 `EngineApp::step_fixed_ticks(ticks)`，内部绕过浮点帧间隔波动，每次严格执行 `clock.advance_one_fixed_step()` + 1 次 `FixedUpdate` + 1 次 `Update(alpha = 0.0)` + 1 次 `RenderExtract` + `events.swap_all()`。

## 2. `state_hash()` 与 `LayeredWorldHash` 哈希链

### 2.1 跨平台浮点规范化与哈希原语

在 `crates/unbound-engine-core/src/hash.rs` 中，所有参与状态摘要的浮点数值都必须经过位级规范化后以小端序喂入哈希器：

- **`canonical_f32_bits(value: f32) -> u32`**：`-0.0` 统一映射为 `0x0000_0000`（`+0.0`），所有 `NaN`（无论符号位或载荷）统一映射为静默 NaN `0x7FC0_0000`。
- **`canonical_f64_bits(value: f64) -> u64`**：`-0.0` 映射为 `0x0000_0000_0000_0000`，所有 `NaN` 映射为 `0x7FF8_0000_0000_0000`。
- **`Blake3Hasher`**：零第三方依赖的纯 Rust 256-bit BLAKE3 实现，提供 `write_bool`、`write_u32`、`write_u64`、`write_i32`、`write_i64`、`write_f32`、`write_f64`、`write_str`、`write_vec2`、`write_vec3`、`write_quat`、`write_transform`、`finalize() -> [u8; 32]` 与 `finalize_hex() -> String`。
- **`DeterministicHasher`**：64-bit FNV-1a 轻量哈希器，用于兼容 v1 回放检查点及非安全类局部摘要（如渲染批处理与音频内部状态快速比对）。

### 2.2 三级哈希链：子系统 `state_hash()` → 六子层 → 根 `world_hash`

`unbound-engine` 的确定性校验并不是孤立的单点哈希，而是一条自底向上的三层哈希链：

```text
[L0/L1 子系统 state_hash()]
  ├─ ECS 排序实体与组件       ──► compute_ecs_layer_hash()        ──► HashLayer::Ecs       (32 B)
  ├─ PhysicsWorld::state_hash ──► compute_physics_layer_hash()    ──► HashLayer::Physics   (32 B)
  ├─ NavRuntime/FlowField/Sch ──► compute_nav_layer_hash()        ──► HashLayer::Nav       (32 B)
  ├─ InputRuntime::state_hash ──► compute_input_layer_hash()      ──► HashLayer::Input     (32 B)
  ├─ hash_rng_clock(rng, clk) ──► compute_rng_clock_layer_hash()  ──► HashLayer::RngClock  (32 B)
  └─ Skeletons + TweenPlayers ──► compute_animation_layer_hash()  ──► HashLayer::Animation (32 B)
                                                                            │
                                                                            ▼  BLAKE3 严格按 HashLayer::ALL 拼接
                                                                LayeredWorldHash::world_hash (32 B)
```

- **单层精准定界**：当双跑或回放比对发现 `world_hash` 失配时，调用 `LayeredWorldHash::diagnose_against(&actual) -> WorldHashDiagnostic` 可立即获取：
  - `has_tampered_world_hash()`：检测文件或内存中的根哈希是否与 6 个子层重算值不符；
  - `first_divergent_layer(&other) -> Option<HashLayer>` 与 `divergent_mask(&other) -> u8`：直接指明首个产生分叉的子系统层，避免盲目排查无关模块；
  - `format_report() -> String`：输出可直接写入 CI 日志的逐层十六进制差异表。
- **与 PIE 参与者联动**：L3 容器 `EnginePieParticipants`（`crates/unbound-engine/src/pie.rs`）同时提供 `layered_world_hash(&self, app)` 与 `layered_world_hash_with_ecs(&self, ecs_hash)`，使得同一套托管子系统既能参与 PIE 零泄漏审计，也能直接产出标准 6 层世界哈希。

## 3. `UBRPLY01` 回放协议与双跑逐比特一致校验机制

### 3.1 `UBRPLY01` 增量二进制回放格式

回放协议实现于 `crates/unbound-engine-input/src/replay.rs`（以及编解码辅助 `replay_codec.rs`），采用无损紧凑二进制布局：

- **文件头与版本**：固定 8 字节魔数 `REPLAY_MAGIC = b"UBRPLY01"`，支持 `REPLAY_FORMAT_VERSION_V1 = 1`（旧版 64-bit 检查点）与默认 `REPLAY_FORMAT_VERSION_V2 = 2`（携带完整 6 层 `LayeredWorldHash`）。
- **增量输入帧（`ReplayDeltaFrame`）**：仅在输入状态相对于上一 tick 发生变更时落盘，大幅压缩长时回归回放的磁盘体积。
- **周期性检查点（`ReplayCheckpoint`）**：每隔固定 tick 区间记录一次校验锚点；v2 检查点同时支持通过 `fold_blake3_to_u64` 派生 64-bit 兼容摘要。

### 3.2 双跑逐比特一致校验与 `O(log N)` 分叉定界闭环

引擎通过“**同进程双跑校验 + 黄金回放比对 + 自动二分定位**”三道防线守护确定性回归：

1. **双跑逐比特校验（Dual-Run Determinism）**：
   - 在 `crates/unbound-engine/examples/swarm_slice.rs` 与 `diorama_slice.rs` 中，同一输入脚本与随机种子会独立构建两套完全隔离的无头 `EngineApp` 实例并推进相同 tick 数（`--ticks >= 300`），逐检查点断言两次运行的 `LayeredWorldHash` 全部 6 层及根哈希逐比特相等。
2. **黄金回放回归（Golden Replay Verification）**：
   - 仓库在 `crates/unbound-engine/fixtures/` 维护 `swarm_golden.replay` 与 `diorama_golden.replay`。
   - 运行切片 `--verify-golden` 会重演黄金输入并逐检查点比对 `LayeredWorldHash`；静态脚本 `scripts/check_golden_replays.py --strict --json` 校验魔数、v2 版本、字节完整性与 SHA-256 摘要；`unbound-engine-hub replay-inspect` / `replay-diff` 提供 CLI 级元数据检视与两份回放差异比对（分叉时返回约定退出码 `8`）。
3. **`O(log N)` 二分定界（`ReplayBisector`）**：
   - 一旦 `ReplayDivergenceTracker::observe_layered(tick, &actual)` 在某个检查点发现分叉，系统先锁定 `[last_matched_tick, first_diverged_tick]` 区间（`DivergenceBracket`），再由 `unbound_engine_inspector::ReplayBisector::bisect_against_checkpoints` / `bisect_tick_range` 对分叉区间执行二分重演，在 $\lceil \log_2 N \rceil$ 步内精确锁定**首个发生分叉的 tick**，并通过 `DivergenceReport` 汇总该 tick 附近的输入窗口与最多 `MAX_TOP_ENTITY_DIFFS = 5` 个头部实体字段差异。

## 4. `PieSession` / `PieParticipant` 生命周期与异常回滚零残留契约

Play-In-Editor（PIE）的核心工程挑战是：**在不重启编辑器进程的前提下，允许用户反复“进入试玩 → 运行期突变（甚至触发 `panic!`）→ 退出回滚”，且退出后编辑态与所有子系统隐式状态 100% 比特级复原、零瞬态残留**。

### 4.1 `PieSession` 状态机与异常隔离（`crates/unbound-engine-inspector/src/pie.rs`）

`PieSession` 管理三态状态机 `PieState`：

```text
                enter()：序列化 .scene.ron 快照 + 捕获所有 PieParticipant 基线哈希 + 克隆 play_app
  PieState::Editing ───────────────────────────────────────────────────────────────────────────► PieState::Playing
         ▲                                                                                              │
         │ exit()：drop(play_app) → 恢复时钟 → 两段式参与者复原 → 哈希审计/强恢复 → 查 Undo 栈          │ step_play_guarded()
         │                                                                                              │ 捕获玩法 panic!
         └─────────────────────────────────────── PieState::Aborted { reason } ◄────────────────────────┘
```

关键契约细节：
- **进入冻结（`PieSession::enter`）**：
  1. 校验当前必须处于 `PieState::Editing`；
  2. 将 `editing_app` 序列化为内存 `.scene.ron` 自动快照（`auto_snapshot_ron()` 可查）并记录 `pre_enter_world_hash: [u8; 32]`；
  3. 依次对每个 `participant: &mut dyn PieParticipant` 调用 `capture_pie_snapshot()`，并按切片下标顺序记录 `(participant_name(), state_hash())`；
  4. 保存 `pre_enter_undo_len` 与 `pre_enter_clock`；
  5. 创建隔离的 `play_app: EngineApp`，恢复场景快照与时钟后切入 `PieState::Playing`。
- **异常隔离（`PieSession::step_play_guarded`）**：
  - 使用 `std::panic::catch_unwind(AssertUnwindSafe(...))` 包裹每次试玩步进。
  - 若业务系统或子系统在试玩期间发生 `panic!`，状态机自动提取 payload 文本并切入 `PieState::Aborted { reason }`，返回 `PieStepOutcome::Aborted { reason }`，编辑器主循环不会崩溃。
- **退出回滚与零泄漏审计（`PieSession::exit`）**：
  - `Playing` 与 `Aborted` 状态下均允许调用 `exit()`，执行严格固定顺序：
    1. 显式 `drop(play_app)` 释放运行期 ECS 与临时资源；
    2. 恢复 `*editing_app.clock_mut() = snapshot.pre_enter_clock`；
    3. **两段式参与者复原**：先调用 `reset_pie_state()` 彻底清空试玩期产生的瞬态队列、缓冲、事件与脏标，再调用 `restore_pie_snapshot()` 还原进 PIE 前的编辑态只读快照；
    4. 重算 `editing_app` 的 `post_exit_world_hash`：若与 `pre_enter_world_hash` 失配，则从 `.scene.ron` 自动快照强制重载 `editing_app` 并置 `reloaded_from_auto_snapshot = true`；
    5. 逐项比对退出时的参与者列表与进入基线，发现缺失（`:missing_on_exit`）、多余（`:unexpected_on_exit`）、顺序漂移（`:order_mismatch(...)`）或 `state_hash()` 不一致时全部写入 `leaked_participants: Vec<String>`；
    6. 断言 `current_undo_len == pre_enter_undo_len`（`undo_stack_unpolluted`）；
    7. 切回 `PieState::Editing` 并返回 `PieExitReport`。只有 `report.is_zero_leak()` 返回 `true`，才视为严格零泄漏通过。

### 4.2 全子系统异常回滚零残留契约矩阵

L3 聚合容器 `EnginePieParticipants`（`crates/unbound-engine/src/pie.rs`）统一托管引擎 9 类运行期隐式状态（`participants_mut() -> [&mut dyn PieParticipant; 9]`），而 `Persist` 通过版本化原子落盘与编辑态不写盘策略实现回滚隔离。各子系统的具体契约如下：

| 子系统 | PIE 载体 / 实现位置 | `reset_pie_state()` 清零的瞬态残留 | `restore_pie_snapshot()` 复原的编辑态 | `state_hash()` 审计覆盖范围 |
| :--- | :--- | :--- | :--- | :--- |
| **Core** | `CoreRuntimePieParticipant`（`"core_runtime"`）；另 `FixedTimestepClock`、`FixedStepAccumulator`、`EventRegistry`、`DirtySet` 原生实现 `PieParticipant` | 清空 `SpatialHashGrid` / `SpatialHashGrid3D`、`DirtySet`（及 `EngineApp::reset_pie_transient_state()` 清双缓冲 `EventRegistry`） | 还原 `DeterministicRng` 种子状态、`FixedTimestepClock` 累加器/步数/时间缩放与空间网格 | 覆盖 RNG 状态、时钟状态、2D/3D 空间网格桶与脏标记数量 |
| **Physics** | `PhysicsPieParticipant`（`"physics"`）；`PhysicsWorld` 自身原生实现 `PieParticipant` | 丢弃运行期 `StepEvents`、刚体速度/冲量累积与碰撞通道残留 | 通过 `PhysicsWorld::restore_from_snapshot_bytes()`（含 KCC 时配合 `restore_snapshot_with_kcc_bytes()`）全量反序列化还原 | `PhysicsWorld::state_hash()`（刚体/碰撞体句柄、位姿、速度与步数） |
| **Animation** | `AnimationPieParticipant`（`"animation"`） | 清空试玩期触发的动画事件与临时过渡权重 | 全量还原 `Vec<AnimatedSkeleton>` 骨骼状态机进度与 `Vec<TweenPlayer>` 缓动进度 | 逐骨骼层进度/权重、插值状态与全部 `TweenPlayer` 状态 |
| **Audio** | `AudioPieParticipant`（`"audio"`） | 调用 `AudioService::reset_pie_runtime()`：停止全部运行期声部、清空冷却表、去重事件键、遮挡表与播放记录 | 调用 `restore_pie_snapshot(&AudioPieSnapshot)` 还原混音器音量、静音、监听者、混响区与总线快照状态 | `AudioService::state_hash()`（混音、监听者、活动声部、冷却/遮挡表与总线快照） |
| **Nav** | `NavPieParticipant`（`"nav"`）；`NavRuntime`、`FlowFieldGrid`、`StaggeredScheduler` 各自原生实现 `PieParticipant` | 清空寻路代理瞬态速度、流场脏区标记与分帧轮转游标漂移 | 逐一恢复 `NavRuntime`、可选 `FlowFieldGrid` 代价/目标/流向图与 `StaggeredScheduler` 游标 | 联合哈希 `NavRuntime`、`FlowFieldGrid::deterministic_hash()` 与调度器状态 |
| **Input** | `InputRuntime`（`"input"`）直接实现 `PieParticipant`；`ChordComboRecognizer` 原生实现 `PieParticipant` | 清空 `PendingInputQueue` 未消费帧队列、活动按键/动作缓冲与未完成的组合键识别窗口 | 还原动作映射表、输入上下文栈与初始输入源配置 | 动作映射、上下文栈、队列长度与组合键识别器完整状态 |
| **UI** | `UiPieParticipant`（`"ui"`）；内部驱动 `HudFastPath` 与 `FloatingHudPool` | 清空运行期弹出的 `Popup`/`Modal` 节点、飘字池（`FloatingHudPool::reset_for_pie()`）、输入吞噬状态与高频 HUD 脏标 | 基于 `UiRuntimePieSnapshot` / `HudFastPathSnapshot` 还原界面栈、焦点与 HUD 初始绑定 | `UiRuntime` 栈结构、焦点、HUD 条目与飘字池哈希 |
| **Render & Assets** | `RenderCameraPieParticipant`（`"render_camera"`）、`AssetsReloadPieParticipant`（`"assets_reload_queue"`） | 清空 `RetainedRenderWorld`、`SkinMatrixPalette`、`DebugWireframeQueue`、`RenderDiagnosticsResource`、`ReloadDebounceQueue`（若接入流式加载器需调用 `AssetStreamingScheduler::reset_for_pie()`） | 还原编辑态渲染实例、可见性策略、三种相机机位状态（`FollowCameraRig` / `SpringArmState` / `TargetLockCameraRig`）与热重载队列 | 覆盖保留渲染世界版本、骨骼调色板、相机参数、诊断快照与待重载队列 |
| **Persist** | 独立持久化子系统（`unbound-engine-persist`，不注册为 `PieParticipant`） | PIE 试玩期禁止写入正式玩家存档目录，临时存档应隔离到沙箱内存或临时目录并在退出时丢弃 | 编辑态磁盘存档由 `atomic_write_with_backup`（写临时文件 + fsync/rename + `.bak` 滚动备份）与 `load_with_backup_fallback` 保障异常断电/崩溃零半写损坏 | 磁盘信封通过 `ENVELOPE_MAGIC` + `BLAKE3`/`CRC32`（`verify_envelope_integrity`）校验 |

### 4.3 常见踩坑与排查清单

1. **只实现 `restore_pie_snapshot()` 却遗漏 `reset_pie_state()`**：
   - *症状*：退出 PIE 后 `state_hash()` 偶尔漂移，或 `all_transient_states_clean()` 返回 `false`。
   - *根因*：试玩期间压入的瞬态队列（如 `DebugWireframeQueue`、`EventRegistry`、`PendingInputQueue`、音频冷却表 `cooldown_entry_count()`）未被显式清零，快照恢复时只覆盖了配置字段。
   - *规范*：`reset_pie_state()` 必须先于 `restore_pie_snapshot()` 执行，且将一切瞬态容器彻底 `.clear()`。
2. **退出时传入的 `participants` 切片顺序与进入时不一致**：
   - *症状*：`PieExitReport.leaked_participants` 出现 `"{expected}:order_mismatch({actual})"` 或 `:missing_on_exit`。
   - *规范*：统一复用 `EnginePieParticipants::participants_mut()`，避免手工拼装两个不同的 `&mut [&mut dyn PieParticipant]` 切片。
3. **试玩期绕过 `step_play_guarded()` 直接调用 `play_app.step_frame()`**：
   - *症状*：玩法代码触发 `unwrap()` 或越界 panic 时直接导致整个编辑器进程崩溃，未执行 `exit()` 清理。
   - *规范*：所有运行态推进必须经由 `PieSession::step_play_guarded` 包裹，收到 `PieStepOutcome::Aborted` 后立即触发 `PieSession::exit`。
4. **试玩期误操作编辑态 `SceneUndoManager`**：
   - *症状*：所有子系统哈希都一致，但 `PieExitReport.is_zero_leak()` 仍为 `false`（`undo_stack_unpolluted == false`）。
   - *规范*：在 `PieState::Playing` 下禁用编辑态 Undo/Redo 写入入口，确保运行期实体变更仅作用于 `play_app`。
5. **自定义 `PieParticipant::state_hash()` 直接写入原始 `f32::to_bits()`**：
   - *症状*：同一套状态在 `-0.0` 与 `+0.0` 之间产生哈希差异，导致假阳性泄漏告警。
   - *规范*：一律通过 `Blake3Hasher::write_f32` / `write_f64`（内部自动调用 `canonical_f32_bits` / `canonical_f64_bits`）序列化浮点状态。
6. **只恢复了 `PhysicsWorld` 却忘了同步恢复 ECS 中的 `KccState`**：
   - *症状*：角色控制器退出 PIE 后土狼时间（coyote time）、跳跃缓冲或动态平台携带记录残留。
   - *规范*：含 KCC 的场景应通过 `PhysicsWorld::to_snapshot_with_kcc_bytes` / `restore_snapshot_with_kcc_bytes` 或随 `.scene.ron` 完整快照同步复原。
7. **接入真机宿主视口时未同步重置 `Viewport3DHostController`**：
   - *症状*：纯 CPU `RetainedRenderWorld` 已清空，但桌面端 3D 视口仍残留试玩期生成对象的鬼影网格。
   - *规范*：宿主集成层退出 PIE 时应调用 `RetainedRenderWorld::reset_for_pie_with_host(&controller)` 同步清理远端渲染实例。
8. **在 `Stage::Update` 或 `Stage::RenderExtract` 中顺手修改玩法组件**：
   - *症状*：桌面端高帧率运行正常，但无头 `step_fixed_ticks` 与黄金回放产生分叉。
   - *规范*：严格遵守“表现层只读”红线，一切影响玩法结果的写操作全部收敛到 `Stage::FixedUpdate` 并明确 `order`（输入 `-1000` < 玩法意图 `-999..=-1` < 物理/动画/导航 `0` < 碰撞后处理 `>= 1`）。

## 延伸阅读

- [性能剖析、预算配置与优化指南](../guides/performance-profiling-and-budgets.md)
- [确定性与分层哈希规范（`LayeredWorldHash`）](./determinism-and-hash-layers.md)
- [PIE 生命周期与四阶段确定性调度规范](./pie-lifecycle-and-tick-order.md)
- [确定性与黄金回放指南](../guides/determinism-and-golden-replays.md)
