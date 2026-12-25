# 确定性与分层哈希规范（`LayeredWorldHash`）

> 本文档规范 `unbound-engine` 的 **6 层确定性世界哈希（`LayeredWorldHash`）**、**纯 CPU 无头仿真铁律**与 **黄金回放（Golden Replay v2）校验流程**，对应源码位于 `crates/unbound-engine-core/src/hash.rs`、`crates/unbound-engine-physics/src/determinism.rs`、`crates/unbound-engine-input/src/replay.rs`、`crates/unbound-engine-inspector/src/{bisect.rs,diff.rs}` 与 `crates/unbound-engine/src/assembly.rs`。
> 若需端到端录制、流式比对与 `O(log N)` 二分定界操作，请参阅实战手册 [无头回放录制与 `O(log N)` 分叉二分排查](../cookbook/headless-replay-bisect.md)。

---

## 1. `LayeredWorldHash` 六层哈希规范

传统单值世界哈希在发生非确定性分叉时无法指出根因所在子系统。`unbound-engine` 在 L0（`unbound_engine_core::hash`）定义 `HashLayer` 与 `LayeredWorldHash`，将完整仿真状态拆分为 **6 个正交子层**，每层输出 32 字节（256-bit）标准 BLAKE3 摘要，再按固定顺序聚合为根哈希 `world_hash`。

### 1.1 `HashLayer::ALL` 规范顺序与位掩码

| 顺序 | `HashLayer` 变体 | 规范名称（`as_str()`） | 位掩码（`bit()`） | 覆盖的核心状态 | L3 聚合助手（`unbound_engine::assembly`） |
| --- | --- | --- | --- | --- | --- |
| 0 | `HashLayer::Ecs` | `"ecs"` | `1 << 0` | 排序后的实体与组件数据（`Transform`、业务组件等） | `compute_ecs_layer_hash` |
| 1 | `HashLayer::Physics` | `"physics"` | `1 << 1` | 刚体/碰撞体位姿、线速度/角速度与物理内部状态 | `compute_physics_layer_hash` |
| 2 | `HashLayer::Nav` | `"nav"` | `1 << 2` | `NavRuntime` 代理路径、流场网格与分帧调度器状态 | `compute_nav_layer_hash` |
| 3 | `HashLayer::Input` | `"input"` | `1 << 3` | 动作映射、输入上下文栈、当前输入源与 `ChordComboRecognizer` | `compute_input_layer_hash` |
| 4 | `HashLayer::RngClock` | `"rng_clock"` | `1 << 4` | `DeterministicRng` 内部种子状态与 `FixedTimestepClock` tick/累加器 | `compute_rng_clock_layer_hash` |
| 5 | `HashLayer::Animation` | `"animation"` | `1 << 5` | 骨骼动画状态机进度、权重与 `TweenPlayer` 进度 | `compute_animation_layer_hash` |

### 1.2 根哈希合成公式与篡改校验

`LayeredWorldHash::compute_world_hash` 对 6 个子层摘要按 `HashLayer::ALL` 严格拼接后执行一次 BLAKE3：

```text
world_hash = BLAKE3(
    ecs_hash       (32 B) ||
    physics_hash   (32 B) ||
    nav_hash       (32 B) ||
    input_hash     (32 B) ||
    rng_clock_hash (32 B) ||
    animation_hash (32 B)
)
```

关键不变式与诊断 API：
- `LayeredWorldHash::from_layers(...)` / `from_layer_map(...)`：构造时自动计算 `world_hash`。
- `verify_world_hash(&self) -> bool`：重算根哈希并与存储的 `world_hash` 比对，识别人为篡改或序列化损坏。
- `set_layer(layer, hash)` / `with_layer(layer, hash)`：更新单层摘要并同步刷新 `world_hash`。
- `diff_layers(&self, other) -> Vec<HashLayer>` 与 `first_divergent_layer(&self, other) -> Option<HashLayer>`：按规范顺序返回所有分叉子层或首个分叉子层。
- `diagnose_against(&self, expected) -> WorldHashDiagnostic`：生成结构化诊断，提供 `is_consistent()`、`has_tampered_world_hash()`、`divergent_mask`、`divergent_layer_names()` 与 `format_report()`。
- L3 门面提供 `compute_layered_world_hash`、`compute_layered_world_hash_with_ecs`，以及在启用 `debug-overlay` 或 `editor` 特性时的 `collect_inspector_subsystem_hashes` 与 `compute_inspector_layered_world_hash`。

### 1.3 零依赖 BLAKE3 与浮点规范化规则

为消除跨架构（x86_64 / aarch64）及不同编译优化级别下的浮点位差异，所有写入 `Blake3Hasher`（或 64-bit FNV-1a `DeterministicHasher`）的浮点数必须经过规范化：

- **`canonical_f32_bits(v: f32) -> u32`**：将 `-0.0` 归一为 `+0.0`（`0x0000_0000`），将所有 `NaN` 载荷统一为静默 NaN `0x7FC0_0000`，其余值按 `to_bits()` 以小端序写入。
- **`canonical_f64_bits(v: f64) -> u64`**：将 `-0.0` 归一为 `+0.0`，将所有 `NaN` 归一为 `0x7FF8_0000_0000_0000`。
- `Blake3Hasher` 直接提供 `write_f32`、`write_f64`、`write_str`、`write_vec2`、`write_vec3`、`write_quat`、`write_transform`、`finalize() -> [u8; 32]` 与 `finalize_hex() -> String`，以及独立工具函数 `blake3_hash(&[u8])`、`hash_rng_clock(&DeterministicRng, &FixedTimestepClock)`、`hash_to_hex`、`hex_to_hash`。

---

## 2. 纯 CPU 无头仿真铁律

`unbound-engine` 的仿真确定性建立在以下五条硬性工程铁律之上，所有 L0–L3 代码与游戏业务系统必须遵守：

1. **禁止依赖墙钟与系统熵源**
   - 仿真逻辑只能读取 `TimeContext`（`fixed_dt`、`tick`）与 `DeterministicRng`，严禁在 `Stage::FixedUpdate` 中调用 `Instant::now()`、`SystemTime::now()`、`rand::thread_rng()` 或未设种子的随机源。
   - 每次无头仿真通过 `EngineApp::step_fixed_ticks(ticks)` 步进，并显式注入固定种子（如 `DEFAULT_ENGINE_RNG_SEED = 0x5EED_CAFE_1234_5678`）。
2. **禁止无序容器遍历参与状态更新或哈希**
   - `HashMap` / `HashSet` 的默认 `RandomState` 会导致每次运行遍历顺序不同。所有参与仿真步进、KCC 结算、组件快照与哈希计算的集合必须使用 `BTreeMap` / `BTreeSet` 或按 `Entity` / 稳定键显式排序后遍历。
3. **跨平台物理确定性守卫（`rapier3d` 特性互斥）**
   - `unbound-engine-physics` 在 `crates/unbound-engine-physics/src/determinism.rs` 施加了**编译期硬性互斥守卫**：当同时启用 `enhanced-determinism` 与 `simd8`（或 `rapier_simd8_enabled`）时直接触发 `compile_error!` 阻断构建，防止宽 SIMD 通道引入跨平台浮点舍入漂移。
   - 运行期提供 `is_enhanced_determinism_enabled()` 与 `verify_feature_combination(&[&str]) -> Result<(), DeterminismGuardError>` 用于 CI 与启动自检。
   - 物理与运动学角度计算统一走确定性数学封装：`det_sin`、`det_cos`、`det_sqrt`、`det_acos`、`det_atan2`、`det_quat_from_axis_angle`、`det_extract_twist_angle`。
4. **无头外设哑后端强制替换**
   - 在无 GPU、无音频设备、无手柄驱动的 CI 或服务器环境下，仿真层必须零外部设备依赖：
     - 音频层使用 `AudioPlugin::headless()` / `NullAudioBackend`（`AudioServiceConfig::headless()`）；
     - 输入层使用无硬件依赖的队列注入或哑手柄后端，避免轮询物理设备状态；
     - 渲染层与视口解耦：通过 `assemble_headless_app` 或关闭 `include_render` / `include_ui` 即可在纯 CPU 环境完整运行全部仿真系统。
5. **表现层严禁回写仿真层**
   - `Stage::Update`（插值、音频消费、UI 动效）与 `Stage::RenderExtract`（视口提取）只读消费仿真状态；任何改变玩法结果的逻辑必须位于 `Stage::FixedUpdate`，保证无论渲染帧率是 30 FPS、144 FPS 还是 0 FPS（无头），同一 tick 产出的 `LayeredWorldHash` 比特级一致。

---

## 3. 黄金回放（Golden Replay v2）协议与校验流程

### 3.1 二进制格式规范（`UBRPLY01`）

`unbound_engine_input::replay` 定义了紧凑的增量二进制回放协议：

- **魔数与版本**：`REPLAY_MAGIC = b"UBRPLY01"`；支持 `REPLAY_FORMAT_VERSION_V1 = 1`（仅旧版 64-bit 检查点）与默认 `REPLAY_FORMAT_VERSION_V2 = 2`（携带完整 6 层 `LayeredWorldHash`）。
- **核心结构**：
  - `ReplayHeader`：记录格式版本、固定步长、随机种子、总 tick 数、初始状态哈希（`new_layered` / `with_initial_layered_hash`）。
  - `ReplayDeltaFrame`：仅记录与上一 tick 发生变化的增量输入事件，降低长回放体积。
  - `ReplayCheckpoint`：周期性记录校验锚点，支持 `ReplayCheckpoint::legacy`、`ReplayCheckpoint::layered` 与 `ReplayCheckpoint::with_both`（兼容 v1/v2，64-bit 摘要通过 `fold_blake3_to_u64` 折叠得出）。
  - `ReplayFile`：经 `to_bytes()` / `from_bytes()` 进行无损编解码。

### 3.2 黄金基准文件与标准校验闭环

仓库在 `crates/unbound-engine/fixtures/` 维护两个核心黄金基准（详见 [确定性与黄金回放指南](../guides/determinism-and-golden-replays.md)）：
- `diorama_golden.replay` 与 `diorama_perf_baseline.ron`
- `swarm_golden.replay` 与 `swarm_perf_baseline.ron`

标准 CI 校验与分叉定界闭环如下：

```text
1. 加载黄金回放       ReplayFile::from_bytes(...)
         │
         ▼
2. 无头逐 tick 重演   ReplayPlayer::new(&replay) + EngineApp::step_fixed_ticks(1)
         │            每到检查点调用 ReplayDivergenceTracker::observe_layered(tick, &actual)
         ▼
3. 判定是否一致 ──► 全部检查点匹配 ──► 校验通过 (PASS)
         │
         │ 某检查点失配
         ▼
4. 锁定分叉区间       DivergenceBracket { last_matched_tick, first_diverged_tick, ... }
         │            （或通过 locate_divergence_bracket 快速定位）
         ▼
5. O(log N) 二分定界  ReplayBisector::bisect_against_checkpoints / bisect_tick_range
         │            （底层调用 bisect_divergent_tick）锁定首个分叉 tick
         ▼
6. 生成诊断报告       DivergenceReport::from_hashes(...)
                      .with_input_window(...)
                      .with_top_entity_diffs(...)  // 最多 MAX_TOP_ENTITY_DIFFS = 5
                      导出 JSON / RON 供 CI 归档与人工排查
```

---

## 延伸阅读

- [PIE 生命周期与四阶段确定性调度规范](./pie-lifecycle-and-tick-order.md)
- [无头回放录制与 `O(log N)` 分叉二分排查](../cookbook/headless-replay-bisect.md)
- [确定性与黄金回放指南](../guides/determinism-and-golden-replays.md)
