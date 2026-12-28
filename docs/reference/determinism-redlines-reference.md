# 引擎架构与确定性红线权威参考手册

> 本文档为 `unbound-engine` 的权威架构红线与确定性契约参考手册，100% 核对自 `AGENTS.md`、根目录 `Cargo.toml`、`crates/unbound-engine-core/src/{hash.rs,det_hash.rs,pie.rs,rng.rs,time.rs,time_machine/}`、`crates/unbound-engine-physics/src/determinism.rs`、`crates/unbound-engine/src/{assembly.rs,pie.rs}`、`scripts/check_*.py` 及 `.github/workflows/{gate.yml,ci.yml}`。
>
> - 配套架构文档：[架构总纲 Spec](../architecture-spec.md) · [确定性与分层哈希规范](../architecture/determinism-and-hash-layers.md) · [确定性仿真与 PIE 隔离架构深度解析](../architecture/determinism-and-pie-isolation.md) · [PIE 生命周期与四阶段确定性调度规范](../architecture/pie-lifecycle-and-tick-order.md)
> - 配套参考手册：[Crate 拓扑与 Feature 红线](./crate-map-and-features.md) · [错误码与诊断指南](./error-codes-and-diagnostics.md) · [`unbound-engine-hub` CLI 参考手册](./hub-cli-reference.md)

---

## 1. 北极星架构红线清单

`unbound-engine` 遵循“收益驱动自造 + AI-First 工程导向 + Pit of Success 防呆优先”的工程宪法，以下架构与编码红线均为 CI 硬门禁，任何 PR 严禁破坏：

| 编号 | 红线类别 | 硬性约束 | 校验入口 |
| :--- | :--- | :--- | :--- |
| **R-01** | **4 层单向无环拓扑** | 工作区严格分层为 **L0 → L1 → L2 → L3**（共 15 个引擎 Crate：2 个 L0 + 10 个 L1 + 1 个 L2 + 2 个 L3，另含 `workspace-hack`）。仅允许高层依赖低层；L0 内部仅允许 `unbound-engine-core -> unbound-engine-macros`，严禁反向边。 | `scripts/check_layer_boundaries.py`、`scripts/check_crate_boundaries.py` |
| **R-02** | **零 L1 横向互依** | 10 个 L1 子系统（`assets`、`render`、`physics`、`animation`、`audio`、`input`、`ui`、`nav`、`net`、`persist`）之间严禁直接相互依赖（含 `dependencies`、`dev-dependencies`、`build-dependencies`）；跨子系统桥接与装配统一归属 L3 `unbound-engine`。 | `scripts/check_layer_boundaries.py` |
| **R-03** | **发布期零调试与硬件泄漏** | `unbound-engine` 默认特性 `default = []`（`--no-default-features`）正常依赖树中严禁出现 `unbound-engine-inspector`、`gilrs`、`wgpu`、`naga`，确保纯 CPU 无头构建与发布产物零编辑器/调试残留。 | `.github/workflows/ci.yml`（`m3-acceptance-gate`） |
| **R-04** | **核心依赖与物理特性锁** | 工作区所有引擎/渲染 crate 统一锁定单一 `glam 0.33.x`；`rapier3d` 强制启用 `enhanced-determinism` + `serde-serialize`，编译期与 CI 严禁启用 `simd8`。 | `.github/workflows/ci.yml`、`crates/unbound-engine-physics/src/determinism.rs` |
| **R-05** | **引擎零玩法符号残留** | 引擎库 crate 名称与生产代码中严禁硬编码具体游戏品类玩法符号（`demo`/`survivor`/`diorama`/`gameplay`/`vampire` 等），玩法逻辑严格留在示例或下游游戏工程。 | `scripts/check_crate_boundaries.py`、`unbound-engine-hub doctor` |
| **R-06** | **6 层逐比特确定性** | 相同初始状态、随机种子与输入序列在任意 OS、CPU 架构与帧率（含无头 0 FPS）下推进相同 Tick 后，6 层 `LayeredWorldHash` 与根 `world_hash` 必须逐比特一致。 | `swarm_slice` / `diorama_slice` `--verify-golden`、`scripts/check_golden_replays.py` |
| **R-07** | **PIE 与时光机零泄漏回滚** | 退出 PIE 或执行 Time Machine 关键帧恢复时，必须先清零所有瞬态队列再还原快照，退出后世界哈希、全部参与者哈希与编辑器 Undo 栈均保持零污染。 | `scripts/check_pie_participant_coverage.py`、`PieExitReport::is_zero_leak()` |
| **R-08** | **显式契约与零注释纪律** | 拒绝隐式默认值与静默 fallback；库代码避免 `unwrap`/`expect`；生产源码禁止编写解释性注释（仅允许 `// SAFETY:`、`// ui-copy-ok:`、`// determinism-allow:`、`// PENGJ_TEMPLATE_*`、`// SPDX-License-Identifier:`）；文档/提交/工作流文案统一使用中文。 | `.github/workflows/gate.yml`（`check-comments`、`check-commits`、`check-lang`） |

---

## 2. 六层 `HashLayer` 与 `LayeredWorldHash` 契约

源码位置：`crates/unbound-engine-core/src/hash.rs`、`crates/unbound-engine-core/src/det_hash.rs`、`crates/unbound-engine/src/assembly.rs`。

### 2.1 `HashLayer::ALL` 固定顺序、规范名称与位掩码

引擎将世界状态正交拆分为 6 个确定性子层，每层产出 32 字节（256-bit）BLAKE3 摘要。任何聚合、序列化或诊断遍历必须严格遵循 `HashLayer::ALL` 声明顺序：

| 索引 | `HashLayer` 变体 | `as_str()` 规范名 | `bit_mask()` 位掩码 | 覆盖的确定性状态 | L3 聚合助手（`unbound_engine::assembly`） |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 0 | `HashLayer::Ecs` | `"ecs"` | `1 << 0`（`0x01`） | 按 `Entity` 稳定排序后的实体与玩法/变换组件数据 | `compute_ecs_layer_hash` |
| 1 | `HashLayer::Physics` | `"physics"` | `1 << 1`（`0x02`） | `PhysicsWorld` 刚体/碰撞体位姿、线速度/角速度与内部步进状态 | `compute_physics_layer_hash` |
| 2 | `HashLayer::Nav` | `"nav"` | `1 << 2`（`0x04`） | `NavRuntime` 代理路径、可选 `FlowFieldGrid` 与 `StaggeredScheduler` 游标 | `compute_nav_layer_hash` |
| 3 | `HashLayer::Input` | `"input"` | `1 << 3`（`0x08`） | `InputRuntime` 动作映射、输入上下文栈、队列状态与 `ChordComboRecognizer` | `compute_input_layer_hash` |
| 4 | `HashLayer::RngClock` | `"rng_clock"` | `1 << 4`（`0x10`） | `DeterministicRng` 内部状态与 `FixedTimestepClock` 步数/步长/累加器/时间缩放 | `compute_rng_clock_layer_hash` |
| 5 | `HashLayer::Animation` | `"animation"` | `1 << 5`（`0x20`） | `AnimatedSkeleton` 骨骼状态机进度/权重与 `TweenPlayer` 缓动进度 | `compute_animation_layer_hash` |

> **名称解析契约**：`HashLayer::from_str_name(name: &str) -> Option<HashLayer>` 仅接受上述 6 个小写 snake_case 字符串，未知名称返回 `None`。

### 2.2 根哈希合成、防篡改校验与诊断 API

`LayeredWorldHash` 包含 6 个子层 `[u8; 32]` 字段与根字段 `world_hash: [u8; 32]`。根哈希由 `compute_world_hash(&self)` 按 `HashLayer::ALL` 严格顺序直接拼接 192 字节后执行一次 BLAKE3：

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

核心构造与校验不变量：
- **禁止绕过重算直接修改子层字段**：构造应使用 `LayeredWorldHash::from_layers(...)` 或 `from_layer_map(&BTreeMap<HashLayer, [u8; 32]>)`（缺省子层以 `[0; 32]` 补齐）；单层更新必须通过 `set_layer(layer, hash)` 或 `with_layer(layer, hash)` 同步刷新 `world_hash`。
- **篡改检测**：反序列化或跨进程接收 `LayeredWorldHash` 后，必须调用 `verify_world_hash(&self) -> bool` 校验 `self.world_hash == self.compute_world_hash()`。
- **逐层差异与诊断报告**：
  - `diff_layers(&self, other) -> Vec<LayerHashDiff>`：按 `HashLayer::ALL` 顺序返回全部失配子层（每项含 `layer`、`expected`、`actual` 及 `summary_line()`）。
  - `first_divergent_layer(&self, other) -> Option<HashLayer>` 与 `divergent_mask(&self, other) -> u8`：快速锁定首个分叉层与失配位掩码。
  - `diagnose_against(&self, actual) -> WorldHashDiagnostic`：同时验证 `expected_valid`、`actual_valid`、`world_hash_matches`，暴露 `is_consistent()`、`has_tampered_world_hash()`、`divergent_layer_names()` 与 `format_report()`。

### 2.3 哈希原语与 `DeterministicHash` Trait

| 原语 | 源码位置 | 摘要位宽 / 算法 | 适用场景与契约 |
| :--- | :--- | :--- | :--- |
| `Blake3Hasher` | `core/src/hash.rs` | 256-bit 纯 Rust 零依赖 BLAKE3 | **主推荐**：全部 6 层 `LayeredWorldHash`、`PieParticipant::state_hash()`、`TimeMachineParticipant`、存档与资产校验。提供 `write_bool` / `write_u32` / `write_u64` / `write_i32` / `write_i64` / `write_f32` / `write_f64` / `write_str` / `write_vec2` / `write_vec3` / `write_quat` / `write_transform`、`finalize() -> [u8; 32]` 与 `finalize_hex()`。 |
| `DeterministicHasher` | `core/src/hash.rs` | 64-bit FNV-1a | 仅用于兼容 v1 回放检查点及轻量非密码学局部指纹（如渲染批次键）；不得替代 32 字节 `state_hash()`。 |
| `DeterministicHash` | `core/src/det_hash.rs` | Trait（基于 `Blake3Hasher`） | 为基础标量、`f32`/`f64`、`str`/`String`、`Option<T>`、`[T]`/`Vec<T>`、`BTreeMap`/`BTreeSet`、元组、`glam` 类型（`Vec2`–`Vec4`/`Quat`/`Mat3`/`Mat4`）、`Transform`/`GlobalTransform`/`PreviousTransform`、`Entity` 及 `GameplayTag`/`StatSet` 提供统一确定性编码。 |

**防前缀碰撞不变量**（`det_hash.rs` 与 `hash.rs`）：
- `str` / `String` / `[T]` / `Vec<T>` / `BTreeMap` / `BTreeSet` 写入元素前均先写入小端 `u64` 长度前缀，确保 `("ab", "c")` 与 `("a", "bc")`、`([1, 2], [3])` 与 `([1], [2, 3])` 摘要严格不同。
- `Option<T>` 显式写入判别字节 `0`（`None`）或 `1`（`Some`），确保 `None::<u32>` 与 `Some(0_u32)` 摘要严格不同。
- `usize` / `isize` 强制扩展为 64-bit 小端序写入，消除 32-bit 与 64-bit 目标平台的位宽差异。
- `hash_rng_clock(rng, clock)` 固定按 `rng.state()`、`clock.step_count()`、`fixed_dt`、`max_frame_dt`、`time_scale`、`accumulator`、`sim_elapsed`、`unscaled_elapsed` 顺序写入。

---

## 3. 浮点规范化与确定性数学契约

### 3.1 浮点位级规范化单一真相源

跨架构（x86_64 / aarch64）或不同优化级别下，`-0.0` 与 `+0.0` 以及不同静默/信号 `NaN` 载荷会导致原始字节不一致。`crates/unbound-engine-core/src/hash.rs` 是全仓唯一的规范化真相源：

| 函数 | 规范化规则 | 输出类型 |
| :--- | :--- | :--- |
| `canonical_f32_bits(value: f32)` | `NaN`（任意符号位与载荷）→ `0x7FC0_0000`；`±0.0` → `0x0000_0000`（`+0.0`）；其余值 → `value.to_bits()` | `u32`（小端序写入） |
| `canonical_f64_bits(value: f64)` | `NaN`（任意符号位与载荷）→ `0x7FF8_0000_0000_0000`；`±0.0` → `0x0000_0000_0000_0000`（`+0.0`）；其余值 → `value.to_bits()` | `u64`（小端序写入） |

硬性约束（由 `scripts/check_determinism_lints.py` 静态拦截）：
1. 禁止在其他 crate 中重复定义 `fn canonical_f32_bits` 或 `fn canonical_f64_bits`（统一导入 `unbound_engine_core::hash::canonical_f32_bits` / `canonical_f64_bits` 或直接调用 `Blake3Hasher::write_f32` / `write_f64`）。
2. 禁止在生产代码中对未清洗的浮点变量直接调用 `.to_bits()`（仅排除 `Entity::to_bits().get()`、编译期常量及已规范化辅助函数）。

### 3.2 固定时间步、时间缩放清洗与物理确定性数学

- **`FixedTimestepClock` 常量契约**（`crates/unbound-engine-core/src/time.rs`）：
  - `DEFAULT_FIXED_DT: f32 = 1.0 / 60.0`
  - `DEFAULT_MAX_FRAME_DT: f32 = 0.1`
  - `DEFAULT_MAX_SUBSTEPS: u32 = 8`（配置硬上限 `MAX_ALLOWED_SUBSTEPS: u32 = 1024`）
  - `MAX_TIME_SCALE: f32 = 64.0`
- **非有限浮点入口清洗**：`TimeScale::new(scale)` 与 `TimeScale::with_max(scale, max_scale)` 将任意 `NaN`、`±Inf`、负值或 `-0.0` 确定性清洗为 `+0.0`，禁止非法时间缩放污染累加器。
- **物理确定性数学与特性互斥守卫**（`crates/unbound-engine-physics/src/determinism.rs`）：
  - 物理与运动学超越函数统一使用确定性封装：`det_sin`、`det_cos`、`det_sqrt`、`det_acos`、`det_atan2`、`det_quat_from_axis_angle`、`det_extract_twist_angle`。
  - 编译期通过 `compile_error!` 硬阻断 `enhanced-determinism` 与 `simd8` 共存；运行期提供 `is_enhanced_determinism_enabled()` 与 `verify_feature_combination(&[&str]) -> Result<(), DeterminismGuardError>` 供启动自检与 CI 校验。

---

## 4. 容器、随机源、时钟与序列化确定性规范

`scripts/check_determinism_lints.py` 对生产 Rust 源码执行词法级扫描（自动剥离注释、字符串字面量与 `#[cfg(test)]` 块，跳过 `tests/`、`examples/`、`benches/` 目录），覆盖以下规则：

| 规则类别 | 拦截原语 / 模式 | 非确定性根因 | 标准合规替代 |
| :--- | :--- | :--- | :--- |
| **无序容器** | `std::collections::HashMap` / `HashSet`（含分组 `use`） | 默认 `RandomState` 每次启动随机化 SipHash 种子，迭代与序列化顺序不可复现 | `BTreeMap` / `BTreeSet`，或 `Vec` 按稳定键（如 `Entity`）显式排序后遍历 |
| **非确定性哈希器** | `DefaultHasher`、`RandomState` | 标准库未承诺跨版本/跨平台输出稳定，且 `RandomState` 带随机种子 | `Blake3Hasher`（256-bit）或 `DeterministicHasher`（64-bit FNV-1a） |
| **墙钟依赖** | `Instant::now()`、`SystemTime::now()` | 受宿主机帧率抖动、负载、时区与 NTP 跳变影响 | 读取 `TimeContext`（`fixed_dt`、`tick`、`unscaled_dt`）或由外部显式注入逻辑时间戳 |
| **非种子熵源** | `rand::thread_rng()`、`rand::random()` | 依赖 OS 熵源与不可控线程局部状态 | 注入 `DeterministicRng`（默认 `0x5EED_CAFE_BABE_1234`，L3 标准装配 `DEFAULT_ENGINE_RNG_SEED = 0x5EED_CAFE_1234_5678`；种子 `0` 自动安全映射为 `0x9E37_79B9_7F4A_7C15`）；多子系统分流用 `fork_stream(domain_tag)` |
| **`TypeId` 有序迭代** | `state_hash()` 或 `PieParticipant` 中迭代 `BTreeMap<TypeId, _>` / `BTreeSet<TypeId>` | `TypeId` 哈希值与排序不保证跨编译单元/跨编译器版本一致 | 使用显式稳定字符串键、枚举判别值或按确定性元数据名称排序后再写入哈希器 |
| **浮点位重定义 / 裸位转换** | 重定义 `fn canonical_f32_bits` / `f64_bits`；裸调用 `.to_bits()` | 重复实现易遗漏 `-0.0` 或 `NaN` 载荷统一，导致跨平台漂移 | 统一调用 `unbound_engine_core::hash::canonical_f32_bits` / `canonical_f64_bits` 或 `Blake3Hasher::write_f32` / `write_f64` |
| **RON 换行漂移** | `PrettyConfig::new()` / `PrettyConfig::default()` 遗漏 `.new_line("\n")` | 默认换行符随宿主 OS 变化（Windows `\r\n` vs Linux `\n`），破坏跨平台字节一致 | 链式显式指定 `.new_line("\n")`（或复用 `unbound-engine-persist` 规范化 RON 编码器） |

**受控豁免规则**：
- **路径级白名单**：仅限宿主 CLI `crates/unbound-engine-hub/` 与文件防抖监听 `crates/unbound-engine-assets/src/reload.rs`。
- **行内显式豁免**：若对接第三方库 API 确需构造空 `HashMap` 或宿主采样，必须在行尾写明 `// determinism-allow: <客观原因>`，并接受 Code Review 与 JSON 报告审计；严禁在无客观理由时静默豁免。

---

## 5. 四阶段调度与 PIE 隔离零泄漏契约

源码位置：`crates/unbound-engine-core/src/{app.rs,pie.rs}`、`crates/unbound-engine-inspector/src/pie.rs`、`crates/unbound-engine/src/{assembly.rs,pie.rs}`。

### 5.1 四阶段调度边界与 `order` 约定

`EngineApp` 严格按以下顺序驱动主循环，并在阶段末调用 `events.swap_all()` 翻转双缓冲事件队列：

1. `Stage::Init`：幂等仅执行一次，禁止写入跨帧瞬态依赖。
2. `Stage::FixedUpdate`：每帧 `0..N` 次（无头步进 `step_fixed_ticks` 严格每 tick 1 次），**唯一允许修改决定性玩法状态的阶段**。同阶段按 `(order, sequence)` 升序执行：
   - 输入消费：`order = -1000`（`InputPlugin`）
   - 玩法意图写入：`-999..=-1`
   - 核心子系统步进：`order = 0`（`PhysicsPlugin` → `AnimationPlugin` → `NavPlugin`）
   - 碰撞与步进后处理：`order >= 1`
3. `Stage::Update`：每帧固定 1 次，仅用于视觉插值（`alpha`）、音频消费（`AudioConsumeSystem`）与 UI 缓动（`order = 100`）。**严禁回写任何玩法仿真状态**。
4. `Stage::RenderExtract`：每帧固定 1 次，按 `DirtySet` 增量提取渲染与世界锚点（UI 锚点 `order = 200`）。**严禁回写任何仿真状态**。

### 5.2 `PieSession` 状态机与 `PieParticipant` 不变量

`PieSession` 维护三态状态机 `PieState::Editing` → `PieState::Playing` →（发生玩法 panic 时经 `step_play_guarded` 捕获 `catch_unwind` 转入）`PieState::Aborted { reason }` → `exit()` 回到 `PieState::Editing`。

所有持有运行期隐式状态的子系统必须实现 L0 `PieParticipant` 契约（5 个必需方法）：

```rust
pub trait PieParticipant {
    fn participant_name(&self) -> &'static str;
    fn capture_pie_snapshot(&mut self);
    fn reset_pie_state(&mut self);
    fn restore_pie_snapshot(&mut self);
    fn state_hash(&self) -> [u8; 32];
}
```

**PIE 零泄漏核心不变量**：
1. **双 `World` 隔离**：`enter()` 将 `editing_app` 序列化为 `.scene.ron` 自动快照并克隆独立 `play_app`，运行期突变绝不触碰 `editing_app` 与编辑态 `SceneUndoManager`。
2. **两段式复原顺序铁律**：`exit()` 销毁 `play_app` 并恢复时钟后，必须**先调用 `reset_pie_state()` 彻底清空瞬态队列/缓冲/事件/脏标，再调用 `restore_pie_snapshot()` 还原编辑态快照**。
3. **参与者清单与顺序一致**：退出时传入的 `&mut [&mut dyn PieParticipant]` 必须与进入时名称和顺序完全一致（L3 统一复用 `EnginePieParticipants::participants_mut()` 托管全部 9 类隐式状态：`core_runtime`、`physics`、`nav`、`animation`、`audio`、`assets_reload_queue`、`input`、`ui`、`render_camera`），否则 `PieExitReport.leaked_participants` 将记录 `:missing_on_exit`、`:unexpected_on_exit` 或 `:order_mismatch(...)`。
4. **严格零泄漏判定**：仅当 `PieExitReport::is_zero_leak()` 返回 `true`（`post_exit_world_hash == pre_enter_world_hash`、`leaked_participants.is_empty()` 且 `undo_stack_unpolluted == true`）才视为退出校验通过。
5. **测试覆盖门禁**：`scripts/check_pie_participant_coverage.py` 强制校验每个生产 `impl PieParticipant` 均完整实现 5 个方法，且存在覆盖回滚闭环的测试文件。

---

## 6. Time Machine 参与者与时间线不变量

源码位置：`crates/unbound-engine-core/src/time_machine/{mod.rs,snapshot.rs,timeline.rs,diff.rs}`。

### 6.1 `TimeMachineParticipant` 扩展契约

`TimeMachineParticipant` 继承自 `PieParticipant`，将 PIE 隔离能力扩展为可序列化、可跨 Tick 跳转与分支接管的确定性关键帧协议：

```rust
pub trait TimeMachineParticipant: PieParticipant {
    fn hash_layer(&self) -> HashLayer;
    fn encode_snapshot_blob(&self) -> Vec<u8>;
    fn decode_snapshot_blob(&mut self, bytes: &[u8]) -> Result<(), TimeMachineError>;
}
```

### 6.2 关键帧捕获与恢复不变量

| 阶段 | 入口函数 | 必须满足的不变量 | 违规返回的 `TimeMachineError` |
| :--- | :--- | :--- | :--- |
| **关键帧捕获** | `capture_keyframe_from_participants(tick, participants)` | 1. 每个 `HashLayer` 在同一次捕获中最多注册 1 个参与者；<br>2. 同步采样 `encode_snapshot_blob()` 与 `state_hash()` 封装为 `LayerSnapshotBlob`；<br>3. 按 `BTreeMap<HashLayer, [u8; 32]>` 自动合成 `LayeredWorldHash`。 | `DuplicateParticipantLayer { layer, participant_name }` |
| **完整性校验** | `KeyframeSnapshot::verify_integrity(verify_blob_payload_hashes)` | 1. `world_hash.verify_world_hash()` 必须为 `true`；<br>2. 映射键 `key_layer` 必须与 `blob.layer` 严格一致；<br>3. 开启载荷校验时 `blob.verify_payload_hash()` 必须通过。 | `TamperedWorldHash`、`LayerKeyMismatch`、`PayloadHashMismatch` |
| **关键帧恢复** | `restore_keyframe_to_participants(snapshot, participants)` | 1. 先执行 `snapshot.verify_integrity(false)?`；<br>2. 确认每个参与者的 `hash_layer()` 均有对应 `LayerSnapshotBlob`；<br>3. **先调用 `participant.reset_pie_state()` 清零瞬态，再调用 `decode_snapshot_blob(&blob.payload)?`**；<br>4. 恢复后重算全部子层 `state_hash()` 与 `LayeredWorldHash`，必须与 `snapshot.world_hash` 逐比特一致。 | `MissingLayerBlob`、`ParticipantDecodeFailed`、`RestoreHashMismatch { tick, diagnostic }` |

### 6.3 `SnapshotTimeline`、`seek_to_tick` 与 `branch_takeover` 不变量

- **配置校验（`TimelineConfig::validate`）**：`keyframe_interval >= 1`、`max_keyframes >= 1`、`max_memory_bytes >= 1`，否则返回 `TimeMachineError::InvalidConfig`。
- **Tick 严格单调递增**：`record_tick_hash` 与 `record_keyframe` 拒绝回退或重复写入非单调 Tick（返回 `NonMonotonicTick { latest_tick, attempted_tick }`）。
- **预算与淘汰护栏**：单帧关键帧体积超过 `max_memory_bytes` 时拒绝入库并返回 `SnapshotExceedsBudget`；超配额时按 `EvictionPolicy::RingOldest` 或 `EvictionPolicy::SparseMinGap { min_protected_recent }` 确定性淘汰旧关键帧，并在 `pin_earliest_keyframe == true` 时钉住最早关键帧以保证全时间线可回溯。
- **任意 Tick 跳转与分支接管**：
  - `seek_to_tick<D: TimeMachineDriver>(target_tick, driver)` 必须命中 `nearest_keyframe_at_or_before(target_tick)`（否则 `NoPrecedingKeyframe`），且目标不得超出已记录范围（`TargetTickOutOfRange`）；恢复关键帧后沿 `input_tape` 逐 Tick 重演至 `target_tick`，最终哈希与已记录基线失配时立即返回 `ReplayDivergence { tick, diagnostic }`。
  - `branch_takeover` 先执行 `seek_to_tick` 校验基线一致，再以新的 `branch_id` 派生独立 `SnapshotTimeline`（记录 `parent_branch_id` 与 `forked_from_tick`），确保分支试玩绝不污染主时间线。
- **失步 Diff 诊断**：`diff_snapshot_timelines` / `diff_timelines` 输出 `DesyncDiff`（支持 `DesyncSearchStrategy`、`DesyncStatus`、首个分叉 Tick 与首个分叉 `HashLayer`、`format_human_report()` 及供 Agent 消费的 `format_ai_structured_report()`）。

---

## 7. 违规反例 vs 合规正例对照表

| 场景 | 违规反例（禁止） | 合规正例（必须） | 对应红线 / 门禁 |
| :--- | :--- | :--- | :--- |
| **容器遍历** | `let mut map = std::collections::HashMap::new(); for (k, v) in &map { ... }` | `let mut map = std::collections::BTreeMap::new(); for (k, v) in &map { ... }` | `check_determinism_lints.py`（`std_hashmap` / `std_hashset`） |
| **标准库哈希器** | `let mut h = std::collections::hash_map::DefaultHasher::new();` | `let mut h = unbound_engine_core::hash::Blake3Hasher::new();` | `check_determinism_lints.py`（`std_default_hasher` / `std_random_state`） |
| **浮点哈希写入** | `hasher.write_u32(pos.x.to_bits());`（`-0.0` 与多载荷 `NaN` 分叉） | `hasher.write_f32(pos.x);` 或 `hasher.write_u32(canonical_f32_bits(pos.x));` | `check_determinism_lints.py`（`raw_float_to_bits` / `duplicate_canonical_f32_bits`） |
| **仿真计时** | `let elapsed = Instant::now().duration_since(start);` | 读取 `ctx.time.fixed_dt` / `ctx.time.tick`（`TimeContext`） | `check_determinism_lints.py`（`instant_now` / `system_time_now`） |
| **随机数生成** | `let roll: f32 = rand::thread_rng().gen();` | 从 `Resources` 获取 `DeterministicRng`，子系统隔离用 `rng.fork_stream(TAG)` | `check_determinism_lints.py`（`rand_thread_rng` / `rand_random`） |
| **`TypeId` 哈希遍历** | 在 `state_hash()` 中直接 `for bus in self.buses.values()`（`BTreeMap<TypeId, _>`） | 按显式稳定类型名或枚举键排序后依次写入 `Blake3Hasher` | `check_determinism_lints.py`（`typeid_hash_iteration`） |
| **RON 格式化输出** | `ron::ser::PrettyConfig::new()`（Windows 生成 `\r\n`） | `ron::ser::PrettyConfig::new().new_line("\n")` | `check_determinism_lints.py`（`ron_pretty_missing_newline`） |
| **阶段写入边界** | 在 `Stage::Update` 或 `Stage::RenderExtract` 中扣减血量或更新冷却 | 玩法写入收敛到 `Stage::FixedUpdate` 并显式声明 `order`；`Update`/`RenderExtract` 严格只读 | 四阶段确定性调度契约、双跑/黄金回放门禁 |
| **PIE 退出复原** | 仅调用 `restore_pie_snapshot()`，遗漏 `reset_pie_state()` 导致事件/冷却残留 | 先 `reset_pie_state()` 清空全部瞬态容器，再 `restore_pie_snapshot()`，退出后断言 `report.is_zero_leak()` | `PieParticipant` 两段式复原契约、`check_pie_participant_coverage.py` |
| **Time Machine 恢复** | 直接 `decode_snapshot_blob` 而不先清瞬态，或不校验恢复后 `LayeredWorldHash` | 统一走 `restore_keyframe_to_participants`（校验完整性 → `reset_pie_state` → `decode_snapshot_blob` → 比对重算哈希） | `TimeMachineParticipant` 契约、`RestoreHashMismatch` |
| **物理特性配置** | 同时启用 `rapier3d` 的 `enhanced-determinism` 与 `simd8` | 仅启用 `enhanced-determinism` + `serde-serialize`，并严守 `glam 0.33.x` 单一版本 | `crates/unbound-engine-physics/src/determinism.rs`、`m3-acceptance-gate` |
| **跨 L1 依赖** | 在 `crates/unbound-engine-physics/Cargo.toml` 中直接依赖 `unbound-engine-nav` | L1 仅依赖 L0 `unbound-engine-core`；跨 L1 协作放在 L3 `unbound-engine/src/bridge.rs` | `check_layer_boundaries.py`、`check_crate_boundaries.py` |

---

## 8. CI 回归门禁核对清单

提交涉及架构、确定性、PIE、Time Machine、序列化或文档的 PR 前，按以下清单逐项核对（所有命令均可在纯 CPU 无头环境下执行）：

### 8.1 架构边界与静态红线门禁

- [ ] **4 层拓扑与零调试残留**：`python3 scripts/check_layer_boundaries.py --self-test && python3 scripts/check_layer_boundaries.py`
- [ ] **Crate 边界、工作区共享依赖与零玩法符号**：`python3 scripts/check_crate_boundaries.py`
- [ ] **确定性静态 Lint 扫描**：`python3 scripts/check_determinism_lints.py`
- [ ] **PIE 参与者方法完整性与测试覆盖**：`python3 scripts/check_pie_participant_coverage.py`
- [ ] **文档相对链接与标题锚点零死链**：`python3 scripts/check_docs_links.py`
- [ ] **锁文件与公开 API 卫生**：`python3 scripts/check_lockfile_hygiene.py`、`python3 scripts/check_public_api_hygiene.py`

### 8.2 依赖裁剪、特性锁与工作流门禁

- [ ] **发布期零调试/硬件依赖裁剪**：`cargo tree -p unbound-engine --no-default-features --edges normal` 确认零 `unbound-engine-inspector` / `gilrs` / `wgpu` / `naga`。
- [ ] **物理确定性特性锁**：`cargo tree -p unbound-engine --no-default-features --edges normal -f "{p} [{f}]" | grep 'rapier3d v'` 确认仅启用 `enhanced-determinism` + `serde-serialize` 且零 `simd8`。
- [ ] **提交门禁（`.github/workflows/gate.yml`）**：Conventional Commits 中文标题、`check-comments` 零解释性注释、`check-adr` 编号唯一、`check-lang` 文案语言合规、`cargo fmt --all -- --check` 与集成测试分片合并布局通过。

### 8.3 双跑确定性、黄金回放与集成回归门禁

- [ ] **黄金回放文件静态完整性**：`python3 scripts/check_golden_replays.py --strict --json`
- [ ] **品类 A（大群割草）黄金回放 + 性能预算 + 关键帧门禁**：
  `cargo run --release -p unbound-engine --example swarm_slice -- --headless --verify-golden --perf-check --keyframe-check`
- [ ] **品类 B（3D 箱庭与 PIE）黄金回放 + 性能预算 + 关键帧门禁**：
  `cargo run --release -p unbound-engine --features editor --example diorama_slice -- --headless --verify-golden --perf-check --keyframe-check`
- [ ] **黄金范例准入与全量示例编译检查**：`python3 scripts/check_examples_gate.py --json`、`cargo check --workspace --examples`、`cargo check -p unbound-engine --features editor --examples`
- [ ] **核心与工具链无头测试**：`cargo nextest run -p unbound-engine-core`、`cargo nextest run --release -p unbound-engine-hub --test integration`

---

## 延伸阅读

- [确定性与分层哈希规范（`LayeredWorldHash`）](../architecture/determinism-and-hash-layers.md)
- [确定性仿真与 PIE 隔离架构深度解析](../architecture/determinism-and-pie-isolation.md)
- [PIE 生命周期与四阶段确定性调度规范](../architecture/pie-lifecycle-and-tick-order.md)
- [确定性与黄金回放指南](../guides/determinism-and-golden-replays.md)
- [时光机与回放调试指南](../guides/time-machine-and-replay-debugging.md)
- [CI 与确定性故障排查指南](../guides/troubleshooting-ci-and-determinism.md)
