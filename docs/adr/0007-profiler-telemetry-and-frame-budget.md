# ADR-0007：零开销性能剖析、帧预算遥测与 AI Agent 火焰图协议架构

- **状态**：提议中（Proposed）
- **日期**：2026-12-27
- **承接**：[ADR-0001](./0001-next-gen-architecture-baseline.md)、[ADR-0002](./0002-render-strategy-decoupling-and-demo-boundaries.md)、[ADR-0003](./0003-mod-scripting-sandbox.md)
- **关联总账**：[unbound-engine#228](https://github.com/unbound-ui/unbound-engine/issues/228)（Milestone #12 · E5 可扩展生态与远期演进）

---

## 1. 背景与现有底座盘点

`unbound-engine` 现已在 L0/L2/L3 三个层级沉淀了帧计时、性能预算与实时控制面的基础原语，但在**细粒度 CPU 帧阶段火焰图剖析**、**外部分析器协议兼容**以及 **AI Agent 自动化性能排障闭环**上仍存在明显缺口。

### 1.1 现有实现盘点

1. **L0 仿真核心（`crates/unbound-engine-core`）**：
   - **主循环与固定步长调度**（`src/app.rs`、`src/time.rs`）：`EngineApp` 严格按 `Stage::Init -> Stage::FixedUpdate -> Stage::Update -> Stage::RenderExtract` 顺序调度已注册 `System`（按 `(order, sequence)` 稳定排序），每个 `System` 均具备静态名称 `System::name() -> &'static str`；`FixedTimestepClock` 默认参数为 `DEFAULT_FIXED_DT = 1.0 / 60.0`、`DEFAULT_MAX_FRAME_DT = 0.1`、`DEFAULT_MAX_SUBSTEPS = 8`、`MAX_ALLOWED_SUBSTEPS = 1024`。`step_frame()` 返回标量 `FrameReport { fixed_steps, alpha, tick, frame_count }`。
   - **离线性能采样与预算回归判定**（`src/perf.rs`）：已提供纯整型、无墙钟依赖的 `SimPerfRecorder`（手动写入微秒样本，计算 `PerfPercentiles { sample_count, p50_us, p95_us, p99_us, max_us }`）、`PerfBudgetBaseline`（支持手写零依赖 RON 往返解析）、`evaluate_budget()`（默认 `DEFAULT_WARN_REGRESSION_PCT = 25`、`DEFAULT_FAIL_REGRESSION_PCT = 50` 及 `hard_max_p95_us` 硬红线，返回 `BudgetVerdict::{Pass, Warn, Fail}`），以及 `AllocSnapshot` / `AllocBudgetReport` 分配预算结构。
   - **确定性基座与特性门控**（`Cargo.toml`、`src/hash.rs`）：`default = []`，仅包含可选 `parallel = ["dep:rayon"]`；6 子层 `LayeredWorldHash`（`Ecs`、`Physics`、`Nav`、`Input`、`RngClock`、`Animation`）与 `EngineApp::schedule_hash()` 共同构成逐比特确定性契约。
2. **L2 检视器与实时控制面（`crates/unbound-engine-inspector`）**：
   - **帧预算摘要与滑动窗口**（`src/protocol.rs`、`src/overlay.rs`）：`FrameBudgetSummary::from_clock()` 输出 `fixed_dt_ms`、`max_frame_dt_ms`、`max_fixed_steps_per_frame`、`time_scale`、`accumulator_ms`、`interpolation_alpha`、`frame_dt_ms`、`budget_utilization` 与 `clamped`；`FrameTimingStats` 在默认 `DEFAULT_TIMING_WINDOW = 60` 帧窗口内统计 `avg_frame_ms` / `max_frame_ms` / `fps`；`DebugOverlayState` 汇总了 `PERF_METRIC_FIXED_UPDATE`、`PERF_METRIC_DRAW_CALLS`、`PERF_METRIC_TRIANGLES`、`PERF_METRIC_RENDER_PASSES`、`PERF_METRIC_CULLING`、`PERF_METRIC_VRAM` 等 3D 指标。
   - **AI Agent 控制面协议**（`src/live_ctl/{protocol.rs,dispatcher.rs,codec.rs,transport.rs}`）：基于 JSON-RPC 2.0 over NDJSON（`LIVE_CTL_PROTOCOL_VERSION = 1`、`DEFAULT_MAX_FRAME_BYTES = 4 * 1024 * 1024` 即 4 MiB 单帧上限、支持 `InMemoryCtlTransport` 无头闭环），当前已提供 `CTL_METHOD_PERF_TELEMETRY = "perf.telemetry"`，由 `LiveCtlDispatcher` 返回 `PerfTelemetryReply`（含 `tick`、`frame_count`、`entity_count`、`frame_budget`、`sim_percentiles`、`commands_dispatched`、`commands_failed`、`last_step_fixed_ticks`）。
3. **L3 引擎门面与游戏宿主（`crates/unbound-engine`）**：
   - **标准装配与顺序契约**（`src/assembly.rs`）：`StandardEnginePlugins` 固化了 `FIXED_UPDATE_CORE_ORDER_CONTRACT`（`animation_fixed_step` -> `bridge_dispatch_animation_events` -> `physics_fixed_step`）。
   - **宿主能力与发布隔离**（`Cargo.toml`、`src/game_host.rs`、`src/crash_blackbox.rs`）：`default = []`，`live-ctl` / `debug-overlay` / `editor` 均为显式 opt-in Feature；`GameWindowConfig` 默认以 `HostCapabilities::bare_surface()` 启动，支持 `UNBOUND_DEBUG_OVERLAY` 环境变量与 `ControlPlanePolicy::{Auto, Disabled}` 控制面策略；`CrashBlackboxConfig` 已实现崩溃现场 `crash-bundle/`（`crash-diagnostic.json` + `tail.replay`）采集。
4. **全仓静态门禁（`scripts/`）**：
   - `scripts/check_crate_boundaries.py` 强制 4 层 14 Crate 单向无环与**零 L1 互依**，且严禁在默认特性中泄漏重型/平台依赖；
   - `scripts/check_determinism_lints.py` 静态禁止生产源码出现 `std::collections::HashMap` / `HashSet`、`Instant::now()`、`SystemTime::now()`、`rand::thread_rng()` / `rand::random()`（除经审计的白名单路径与 `// determinism-allow:` 注释）。

### 1.2 核心痛点与架构目标

1. **观测粒度过粗**：当前 `SimPerfRecorder` 仅记录单维微秒序列，`FrameTimingStats` 仅记录整帧毫秒数，缺少 `Frame -> Stage -> System -> Sub-Scope` 层次化 Span 树，无法区分是 `physics_fixed_step`、`animation_fixed_step`、`Nav` 还是 `RenderExtract` 触发了帧超时或子步雪崩（Spiral of Death）。
2. **缺乏标准外部分析器互操作**：缺少业界通用的实时剖析流（Tracy）与离线时间线导出（Chrome Trace Event Format / Perfetto），性能调优高度依赖临时手工打点。
3. **AI Agent 缺少火焰图下钻契约**：`live_ctl` 的 `perf.telemetry` 仅返回标量汇总，AI Agent 无法通过单次无头压测 + 结构化火焰图查询自动定位热点 System 与异常分配尖峰，也无法与 `time_machine.seek` 形成“发现尖刺 -> 回溯 Tick -> 诊断组件/系统”闭环。
4. **发布期零开销与确定性双红线**：剖析插桩若设计不当，极易在 Release 包中残留分支判断/TLS 读取开销，或将墙钟时间/采样状态泄漏进确定性仿真导致 `.replay` 失步。

---

## 2. 零开销编译期开关架构（Feature-Gated Zero-Cost）

### 2.1 4 层无环拓扑与 Feature 矩阵

严格遵守 `check_crate_boundaries.py` 的 4 层单向依赖关系，**不新增任何 L1 互依**，**不触碰 `crates/unbound-engine-render/` 及上游 `unbound-3d` 渲染内部**（渲染侧指标继续通过只读 `RenderDiagnosticsSnapshot` 桥接）。各 Crate 特性开关设计如下：

| 层级 | Crate | `default` | 新增 Opt-in Feature | 依赖与职责边界 |
| :--- | :--- | :--- | :--- | :--- |
| **L0** | `unbound-engine-core` | `[]` | `telemetry`、`telemetry-tracy` | `telemetry` 为纯 Rust 零外部依赖实现（Span 宏、`TelemetryClock`、`FrameSpanRingBuffer`、`EngineApp` 阶段/系统插桩）；`telemetry-tracy = ["telemetry", "dep:tracy-client"]` 仅在显式开启时引入可选 `tracy-client` |
| **L1** | 各 L1 子系统（`physics`/`nav`/`animation`/`audio`/`assets`/`persist`/`input`/`ui`） | `[]` | 无需新增 Feature（直接复用 `unbound-engine-core` 宏） | 通过 `unbound_engine_core::profile_scope!` 静态打点；当 `unbound-engine-core/telemetry` 未激活时全部在宏展开阶段消除为空操作 |
| **L2** | `unbound-engine-inspector` | `[]` | `profiler` | `profiler = ["unbound-engine-core/telemetry"]`；提供火焰图聚合器、Chrome Trace JSON 导出器，并在 `live_ctl` 中注册 `perf.flamegraph`、`perf.budget_report`、`perf.trace_export`、`perf.profiler_control` |
| **L3** | `unbound-engine` | `[]` | `profiler`、`profiler-tracy` | `profiler = ["unbound-engine-core/telemetry"]`；`profiler-tracy = ["profiler", "unbound-engine-core/telemetry-tracy"]`；可选与 `live-ctl` / `debug-overlay` 组合，接入 `GameHostApp` 帧边界标记与 `CrashBlackbox` 尾部 Trace 附带 |
| **L3** | `unbound-engine-hub` | `[]` | 无新增默认依赖 | 后续在 CLI 中复用 `unbound-engine-inspector/profiler` 提供离线 `.trace.json` 与 `PerfBudgetBaseline` 对比命令 |

### 2.2 编译期零开销（Zero-Cost）消除保证

为确保发布构建（`cargo build --release --no-default-features` 或默认 `default = []`）下剖析代码在机器码层面**完全消失**，确立以下硬性实现规范：

1. **零尺寸哨兵（ZST）与空宏展开**：
   - 在 `not(feature = "telemetry")` 分支下，所有打点宏均直接展开为无副作用空表达式，或零尺寸类型 `NoopSpanGuard`（编译期静态断言 `const _: () = assert!(std::mem::size_of::<NoopSpanGuard>() == 0);`）：

```rust
// crates/unbound-engine-core/src/telemetry/macros.rs（设计契约）
#[cfg(feature = "telemetry")]
#[macro_export]
macro_rules! profile_scope {
    ($cat:expr, $name:expr $(, tick = $tick:expr)?) => {
        let _unbound_profile_guard = $crate::telemetry::enter_span($cat, $name $(, Some($tick))?);
    };
}

#[cfg(not(feature = "telemetry"))]
#[macro_export]
macro_rules! profile_scope {
    ($cat:expr, $name:expr $(, tick = $tick:expr)?) => {
        // 零求值：参数表达式在关闭 telemetry 时不执行任何运行期计算或格式化
    };
}
```

2. **杜绝惰性求值泄漏**：禁止任何打点宏接收已分配的 `String` 或执行 `format!()` 后再判断开关。所有热点 Span 名称必须为 `&'static str` 字面量或编译期常量（直接复用既有 `System::name() -> &'static str` 与 `Stage::as_str() -> &'static str`）。
3. **热循环 `EngineApp::run_stage` 门控**：
   - `EngineApp::run_stage()` 在 `not(feature = "telemetry")` 时不持有任何缓冲字段、不读取 TLS、不调用 `Instant::now()`，与当前 `main` 的指令流完全一致。
   - 开启 `feature = "telemetry"` 时，由 `EngineApp::step_frame()` / `step_fixed_ticks()` 自动在 `Stage` 与每个 `RegisteredSystem::run()` 外围注入 `profile_stage!` / `profile_system!`，业务 `System` 无需任何样板代码即可获得完整系统级火焰图。
4. **C/C++ 依赖隔离红线**：
   - `tracy-client`（含 `tracy-client-sys` C++ 编译器依赖）严格锁定于 `telemetry-tracy` 可选 Feature 之下，绝不进入 `default` 或 `profiler` 特性树；
   - `scripts/check_crate_boundaries.py` 扩展校验：默认依赖图（`cargo metadata --no-deps` / `cargo tree --no-default-features`）严禁出现 `tracy-client`、`tracy-client-sys` 或任何非纯 Rust 剖析依赖。

---

## 3. CPU 帧阶段采样与 Tracy / Chrome Trace Export 兼容协议

### 3.1 帧阶段 Span 层级模型

单帧采样树严格对齐 `EngineApp` 主循环与宿主呈现边界，确保从无头仿真到桌面实机共享同一套可比对的层级语义：

```text
Frame #<frame_count> (category: Frame, args: { frame_dt_us, fixed_steps, clamped })
├── Stage::FixedUpdate [substep=0, tick=T+1] (category: Stage)
│   ├── animation_fixed_step                 (category: Animation)
│   ├── bridge_dispatch_animation_events     (category: Bridge)
│   ├── physics_fixed_step                   (category: Physics)
│   │   ├── rapier_step                      (category: Physics, L1 子域可选打点)
│   │   └── kcc_move_and_slide               (category: Physics)
│   ├── nav_fixed_step                       (category: Nav)
│   └── audio_fixed_step                     (category: Audio)
├── Stage::FixedUpdate [substep=1, tick=T+2] (仅当 fixed_steps > 1 时出现，直观暴露子步尖刺)
│   └── ...
├── Stage::Update                            (category: Stage)
│   └── <registered Update systems>          (category: System)
├── Stage::RenderExtract                     (category: Stage)
│   └── <registered RenderExtract systems>   (category: RenderExtract)
├── Events::swap_all                         (category: Core)
└── Host::Present / RenderSubmit             (category: Host, 仅桌面宿主 L3 可选注入)
```

### 3.2 定长预分配环形缓冲与紧凑记录布局

为避免遥测自身引入 GC 式抖动或堆分配噪声（污染 `AllocSnapshot` 观测），`FrameSpanRingBuffer` 采用**初始化期一次性预分配、运行期零堆分配**的定长环形结构：

- **默认内存预算**：默认保留最近 `DEFAULT_TRACE_RING_FRAMES = 256` 帧（60 FPS 下约 4.26 秒窗口），每帧上限 `DEFAULT_MAX_SPANS_PER_FRAME = 4_096`，总槽位数受可配置上限 `max_total_spans`（默认 `65_536`）约束。按每条记录 48 字节计算，常驻内存固定约 **3.0 MiB**，绝不动态扩容。
- **紧凑 `SpanRecord` 布局**：

```rust
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SpanCategory {
    Frame = 0,
    Stage = 1,
    System = 2,
    Physics = 3,
    Animation = 4,
    Nav = 5,
    Audio = 6,
    RenderExtract = 7,
    Assets = 8,
    Host = 9,
    Custom = 10,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpanRecord {
    pub span_id: u32,
    pub parent_id: u32,        // 0 表示帧根 Span
    pub name_id: u32,          // 静态字符串表索引（零堆分配）
    pub alloc_count_delta: u32,// 未启用分配追踪时为 0
    pub alloc_bytes_delta: u32,// 未启用分配追踪时为 0
    pub depth: u16,            // 调用栈深度（上限 MAX_SPAN_DEPTH = 64）
    pub category: u8,          // SpanCategory
    pub stage_id: u8,          // 0=None, 1=Init, 2=FixedUpdate, 3=Update, 4=RenderExtract
    pub frame_index: u64,      // 对应 EngineApp::frame_count()
    pub tick: u64,             // 对应 TimeContext::tick
    pub start_ns: u64,         // 相对 TelemetryClock 纪元的单调纳秒
    pub duration_ns: u64,      // 持续纳秒（含子 Span）
}
```

- **溢出与线程安全策略**：
  - 帧缓冲区满时按 FIFO 覆盖最旧帧（`DropOldestFrame`）；单帧 Span 数超过阈值或深度超过 `MAX_SPAN_DEPTH = 64` 时静默截断新 Span 并递增 `dropped_spans: u64` 与 `max_depth_truncated: u64` 诊断计数器，绝不 panic 或阻塞仿真。
  - 针对 `parallel = ["dep:rayon"]` 工作线程：采用线程局部暂存槽 + 帧尾（`Stage` 结束屏障点）归并至主缓冲，按 `(thread_id, start_ns, span_id)` 稳定排序，避免跨线程原子争用。
- **可插拔时钟源（`TelemetryClock`）**：
  - `MonotonicClock`：生产/实机剖析模式使用的单调时钟（封装唯一受审的 `Instant::now()`）。
  - `DeterministicMockClock`：无头集成测试与 CI 确定性单测使用的步进模拟时钟，可验证火焰图树构建、预算告警、Chrome Trace 序列化与 `live_ctl` 分页在任意机器上逐字节可复现。

### 3.3 Tracy 实时协议兼容（`telemetry-tracy`）

当启用 `unbound-engine/profiler-tracy`（传导至 `unbound-engine-core/telemetry-tracy`）时，L0 遥测层在写入本地环形缓冲的同时（或直通模式）同步发射 Tracy 客户端事件：

| Unbound 引擎事件 | Tracy 客户端原语 | 说明 |
| :--- | :--- | :--- |
| 帧尾结束（`step_frame` 返回） | `tracy_client::frame_mark()` | 划分 Tracy 时间轴主帧边界 |
| `Stage` / `System` / `profile_scope!` | `Client::running().span_alloc(...)` | 传入静态 `SpanLocation`（函数/文件/行号/名称）与分类色值 |
| 帧预算标量曲线 | `tracy_client::plot!` | 发射 `frame_dt_ms`、`budget_utilization`、`fixed_steps`、`entity_count`、`alloc_bytes_frame` |
| 渲染诊断只读桥接（L3） | `tracy_client::plot!` | 将 `RenderDiagnosticsSnapshot` 中的 `draw_calls`、`triangles`、`vram_bytes` 映射为 Plot 曲线（不修改 `unbound-engine-render`） |

安全与编译边界：Tracy 客户端默认开启 `only-localhost`（仅回环监听），且禁止在 `default = []` 发布构建中链接任何 Tracy 符号。

### 3.4 Chrome Trace Event Format（Perfetto / `chrome://tracing`）离线导出

在 `unbound-engine-inspector`（`feature = "profiler"`）中提供零外部重型依赖的纯 Rust `ChromeTraceExporter`，输出标准 **Trace Event Format（JSON Object Format）**，可直接拖入 `ui.perfetto.dev` 或 `chrome://tracing` 打开：

```json
{
  "displayTimeUnit": "ms",
  "metadata": {
    "engine": "unbound-engine",
    "schema_version": 1,
    "fixed_dt_ms": 16.666666,
    "frame_range": [1200, 1260],
    "dropped_spans": 0
  },
  "traceEvents": [
    {
      "name": "thread_name",
      "ph": "M",
      "pid": 1,
      "tid": 1,
      "args": { "name": "EngineMain" }
    },
    {
      "name": "physics_fixed_step",
      "cat": "Physics",
      "ph": "X",
      "ts": 120450.25,
      "dur": 1820.50,
      "pid": 1,
      "tid": 1,
      "args": {
        "frame_index": 1205,
        "tick": 1205,
        "stage": "FixedUpdate",
        "alloc_count": 0,
        "alloc_bytes": 0
      }
    },
    {
      "name": "frame_budget",
      "cat": "Budget",
      "ph": "C",
      "ts": 122800.0,
      "pid": 1,
      "args": {
        "utilization": 0.41,
        "fixed_steps": 1,
        "entity_count": 1024
      }
    }
  ]
}
```

- **事件映射规范**：
  - Span 统一映射为 Complete Event（`ph: "X"`），`ts` 与 `dur` 精确保留微秒浮点（`ns as f64 / 1000.0`），避免 `B`/`E` 成对事件在截断时出现孤儿节点；
  - 帧级预算与计数器映射为 Counter Event（`ph: "C"`）；
  - 线程名称通过 Metadata Event（`ph: "M"`）声明，主仿真线程固定为 `tid = 1`（`EngineMain`），Rayon 工作线程按确定性索引顺延 `tid = 2..`。
- **与 `CrashBlackbox` 联动（Phase 3）**：启用 `profiler` 特性时，`CrashBlackbox` 在捕获 panic 生成 `crash-bundle/` 时可选择性将环形缓冲中最近 30 帧同步转储为 `crash-bundle/tail.trace.json`（只读快照，不持有仿真写锁，超时或锁竞争即跳过，确保崩溃落盘零二次 panic）。

---

## 4. Deterministic Simulation 与 Telemetry 解耦红线

遥测架构必须绝对服从 `unbound-engine#228` 的**6 子层 `LayeredWorldHash` 逐比特确定性**宪法，任何性能采样行为都不得成为仿真状态的隐式输入。

### 4.1 五条不可逾越的架构红线

1. **单向观测铁律（One-Way Observation）**：
   - 遥测系统对仿真世界永远是**只读旁路（Read-Only Side-Channel）**。
   - **严禁**任何 `FixedUpdate` / `Update` 逻辑读取 `FrameSpanRingBuffer`、`SimPerfRecorder`、墙钟耗时或帧率指标来改变仿真分支（例如：严禁根据上一帧物理耗时自动跳过 AI 更新、裁剪粒子实体、或调整 `TimeScale` / `DeterministicRng` 调用次数）。
   - `evaluate_budget()` 产出的 `BudgetVerdict::{Warn, Fail}` 仅限用于诊断面板告警、CI 门禁退出码或 `live_ctl` 报告，绝不自动反控仿真步长。
2. **6 子层哈希与时光机零污染**：
   - `FrameSpanRingBuffer` 与 `TelemetrySink` 不作为实体组件进入 `World`，不纳入 `LayeredWorldHash`（`ecs_hash` / `physics_hash` / `nav_hash` / `input_hash` / `rng_clock_hash` / `animation_hash`），也不进入 `TimeMachineParticipant` 关键帧快照。
   - `PieParticipant::reset` 或 `time_machine.seek` 回溯时，仅清空或标记遥测 epoch 分隔符，绝不影响仿真状态恢复后的哈希校验。
3. **跨编译配置逐比特等价门禁（Bit-Identical Proof）**：
   - CI 必须运行双/三配置一致性回归测试：对同一确定性场景与黄金 `.replay` 跑完固定 Tick 数，断言以下三种配置产出的 `LayeredWorldHash` 与 `EngineApp::schedule_hash()` **逐比特完全一致**：
     - 配置 A：`--no-default-features`（`default = []`，无遥测代码）
     - 配置 B：`--features telemetry`（开启环形缓冲采样）
     - 配置 C：`--features telemetry` + 并发通过 `live_ctl` 每 10 Tick 拉取 `perf.flamegraph`
4. **静态 Lint 墙钟隔离（`check_determinism_lints.py`）**：
   - 严禁在任意 L1 子系统或业务 `System` 中调用 `Instant::now()` / `SystemTime::now()`。
   - 全仓遥测所需的唯一墙钟调用必须收口于 `crates/unbound-engine-core/src/telemetry/clock.rs` 的 `#[cfg(feature = "telemetry")]` 模块内，并在 `scripts/check_determinism_lints.py` 的 `DEFAULT_SCOPED_ALLOWLIST` 中登记唯一受审条目（明确标注仅用于 `MonotonicClock` 旁路采样）。
   - 遥测聚合统计、热点排序、JSON 序列化键序一律使用 `BTreeMap` / `BTreeSet`，严禁引入 `std::collections::HashMap` / `HashSet`。
5. **非侵入式渲染边界**：
   - 渲染侧 GPU Pass 耗时与 DrawCall 统计继续经由既有 `RenderDiagnosticsSnapshot`（`crates/unbound-engine-inspector/src/overlay.rs`）单向只读汇聚，本架构严禁修改 `crates/unbound-engine-render/` 或上游 `unbound-3d`。

---

## 5. AI Agent 通过 `live_ctl` 读取帧剖析火焰图数据的标准契约

为让 AI Agent 在无头压测（`InMemoryCtlTransport`）与实时实机（Local IPC / NDJSON）下都能以极低 Token 成本精准定位性能瓶颈，在既有 `LIVE_CTL_PROTOCOL_VERSION = 1` 框架下以**纯增量、向后兼容**方式扩展 `perf.*` 方法族。

### 5.1 协议兼容与能力探测

- 保留既有 `CTL_METHOD_PERF_TELEMETRY = "perf.telemetry"` 及其 `PerfTelemetryReply` 全部既有字段不变，仅允许追加带 `#[serde(default, skip_serializing_if = "Option::is_none")]` 的可选摘要字段（如 `profiler_enabled: Option<bool>`、`dropped_spans: Option<u64>`）。
- 当启用 `unbound-engine-inspector/profiler` 时，`capabilities`（`CapabilitiesReply.methods`）动态追加以下四个标准方法：
  - `perf.flamegraph`（只读，允许在 `allow_world_mutations: false` 模式下调用）
  - `perf.budget_report`（只读，允许在 `allow_world_mutations: false` 模式下调用）
  - `perf.trace_export`（只读导出，写文件模式受配置目录白名单约束）
  - `perf.profiler_control`（仅调整旁路采样过滤器与清空缓冲，受只读模式/策略控制）
- 当未编译 `profiler` 特性时，调用上述方法统一返回标准 JSON-RPC `CtlErrorCode::MethodNotFound (-32601)`，并在 `capabilities.methods` 中不可见。
- **单帧 4 MiB 安全护栏**：严格遵守 `NdjsonCodec` 的 `DEFAULT_MAX_FRAME_BYTES = 4 * 1024 * 1024` 上限。所有返回火焰图或 Trace 的方法必须支持服务端剪枝参数（`max_frames`、`max_depth`、`min_duration_us`、`top_k`），在序列化超过安全阈值（默认 3 MiB 软上限）前自动截断或要求切换至分页/文件导出，避免触发 `CtlErrorCode::FrameTooLarge (-32008)`。

### 5.2 `perf.flamegraph` 标准契约

专为 AI Agent 设计的**结构化双视图**（同时提供折叠栈 `folded_stacks` 便于极低 Token 消费，以及 `hotspots` 按 System 聚合表与可选层级 `frames` 树）：

**Request**：

```json
{
  "jsonrpc": "2.0",
  "protocol_version": 1,
  "id": "fg-001",
  "method": "perf.flamegraph",
  "params": {
    "last_n_frames": 16,
    "frame_range": null,
    "stage_filter": ["FixedUpdate", "Update", "RenderExtract"],
    "min_duration_us": 50,
    "max_depth": 8,
    "top_k_hotspots": 10,
    "include_folded_stacks": true,
    "include_frame_trees": false
  }
}
```

**Response（`result`）**：

```json
{
  "protocol_schema_version": 1,
  "tick": 1260,
  "frame_count": 1260,
  "captured_frames": 16,
  "frame_index_range": [1245, 1260],
  "dropped_spans": 0,
  "truncated": false,
  "frame_budget": {
    "fixed_dt_ms": 16.666666,
    "max_frame_dt_ms": 100.0,
    "max_fixed_steps_per_frame": 6,
    "time_scale": 1.0,
    "accumulator_ms": 2.1,
    "interpolation_alpha": 0.126,
    "frame_dt_ms": 7.42,
    "budget_utilization": 0.445,
    "clamped": false
  },
  "stage_totals_us": {
    "FixedUpdate": { "p50_us": 3920, "p95_us": 5180, "p99_us": 6400, "max_us": 6400, "sample_count": 16 },
    "Update": { "p50_us": 410, "p95_us": 590, "p99_us": 610, "max_us": 610, "sample_count": 16 },
    "RenderExtract": { "p50_us": 820, "p95_us": 1150, "p99_us": 1290, "max_us": 1290, "sample_count": 16 }
  },
  "hotspots": [
    {
      "name": "physics_fixed_step",
      "stage": "FixedUpdate",
      "category": "Physics",
      "call_count": 16,
      "total_us": 42880,
      "self_us": 14200,
      "p50_us": 2410,
      "p95_us": 3190,
      "max_us": 3840,
      "share_of_frame_pct": 36.12,
      "alloc_count_total": 0,
      "alloc_bytes_total": 0
    }
  ],
  "folded_stacks": [
    { "stack": "Frame;FixedUpdate;physics_fixed_step;rapier_step", "total_us": 28680, "samples": 16 },
    { "stack": "Frame;FixedUpdate;animation_fixed_step", "total_us": 11200, "samples": 16 }
  ],
  "spike_frames": [
    { "frame_index": 1253, "tick": 1253, "duration_us": 9840, "fixed_steps": 2, "top_span": "physics_fixed_step" }
  ]
}
```

关键字段约束：
- `folded_stacks` 采用标准 FlameGraph 分号折叠格式（`Parent;Child;Leaf`）并按 `total_us` 降序、栈名升序确定性排列，AI Agent 无需解析深层嵌套 JSON 即可在极少 Token 内识别完整调用热路径。
- `spike_frames` 自动标出窗口内超出 `fixed_dt_ms` 或 `p95` 的异常帧索引与对应 `tick`，可直接传入 `time_machine.seek` 回溯复现。
- `include_frame_trees: true` 时返回 `frames: Vec<FlameFrameTree>`（用于需要逐帧父子 Span 精确起止时间线的场景），默认 `false` 以控制负载体积。

### 5.3 `perf.budget_report` 与 `perf.trace_export` 契约

1. **`perf.budget_report`**：
   - **Params**：`{ "last_n_frames": 60, "baselines": [ /* 可选覆盖 PerfBudgetBaseline 列表 */ ] }`。
   - **Result**：复用 `unbound_engine_core::perf::{PerfPercentiles, BudgetVerdict, AllocBudgetReport}` 语义，按 `metric_name`（如 `"frame.total"`、`"stage.FixedUpdate"`、`"system.physics_fixed_step"`）返回每项实测分位数、基线阈值、回归百分比及整体 `overall_verdict: "pass" | "warn" | "fail"`。
2. **`perf.trace_export`**：
   - **Params**：`{ "format": "chrome_trace_json", "last_n_frames": 60, "mode": "inline" | "file", "output_path": null }`。
   - **Result**：
     - `mode: "inline"`：当编码体积 `<= 3 MiB` 时直接返回 `trace_json` 字符串与 `event_count`、`sha256`；超限时返回 `CtlErrorCode::FrameTooLarge (-32008)` 并在 `error.data` 中提示建议缩小 `last_n_frames` 或改用 `mode: "file"`。
     - `mode: "file"`：仅允许写入宿主授权的诊断导出目录（禁止路径穿越 `..`），返回落盘路径、`bytes`、`event_count` 与 `sha256`。

### 5.4 AI Agent 自主性能排障标准工作流

借助上述契约，AI Agent 可在无头或实机连接下完成全自动闭环：

1. **能力探测**：调用 `capabilities`，确认 `perf.flamegraph` 与 `perf.budget_report` 已启用；
2. **确定性驱动压测**：调用 `world.step_ticks`（如 300 Ticks）执行标准场景压测；
3. **预算初筛**：调用 `perf.budget_report` 检查是否有 `Stage` 或 `System` 触发 `Warn` / `Fail`；
4. **火焰图下钻**：调用 `perf.flamegraph`（`include_folded_stacks: true`）定位 Top-K 热点栈与 `spike_frames[].tick`；
5. **时光机联合取证**：将尖刺帧的 `tick` 传入 `time_machine.seek` + `world.query_entities`，直接关联当时场景实体数量、物理接触对与异常组件状态，输出可执行的代码优化方案并在修复后重跑回归校验。

---

## 6. 分阶段落地路线图与验收门禁

为保障增量交付、零并行冲突与每个阶段 CI 全绿，按四个正交阶段推进：

### Phase 1：L0 零开销底座与确定性插桩（`unbound-engine-core`）

- **交付内容**：
  - 在 `crates/unbound-engine-core/Cargo.toml` 新增 `telemetry = []` 与 `telemetry-tracy = ["telemetry", "dep:tracy-client"]`（`default = []` 不变）；
  - 新增 `src/telemetry/{mod.rs,clock.rs,ring_buffer.rs,macros.rs}`，落地 `SpanRecord`、`SpanCategory`、`FrameSpanRingBuffer`、`TelemetryClock`（`MonotonicClock` + `DeterministicMockClock`）与 `profile_scope!` / `profile_frame_mark!` 宏；
  - 在 `EngineApp::step_frame()` / `step_fixed_ticks()` / `run_stage()` 接入 `#[cfg(feature = "telemetry")]` 自动阶段与系统插桩；
  - 在 `scripts/check_determinism_lints.py` 登记 `crates/unbound-engine-core/src/telemetry/clock.rs` 唯一墙钟白名单条目。
- **验收门禁**：
  - `cargo test -p unbound-engine-core --no-default-features` 与 `--features telemetry` 全绿；
  - 确定性等价集成测试：同一场景开/关 `telemetry` 跑 600 Ticks，`LayeredWorldHash` 与 `schedule_hash()` 逐比特一致；
  - 编译期断言 `NoopSpanGuard` 零尺寸，且热路径 `FrameSpanRingBuffer` 写入阶段 `AllocSnapshot` 增量严格为 `0`。

### Phase 2：L2 火焰图聚合、Chrome Trace 导出与 `live_ctl` 契约（`unbound-engine-inspector`）

- **交付内容**：
  - 在 `crates/unbound-engine-inspector/Cargo.toml` 新增 `profiler = ["unbound-engine-core/telemetry"]`；
  - 新增火焰图折叠栈/热点聚合器与 `ChromeTraceExporter`；
  - 在 `live_ctl/{protocol.rs,dispatcher.rs}` 扩展 `perf.flamegraph`、`perf.budget_report`、`perf.trace_export`、`perf.profiler_control` 并对接 `capabilities` 探测；
  - 保持既有 `perf.telemetry` 向后兼容。
- **验收门禁**：
  - `InMemoryCtlTransport` 端到端集成测试（使用 `DeterministicMockClock`）：验证 `perf.flamegraph` 折叠栈排序确定性、`perf.budget_report` 的 `Pass/Warn/Fail` 判定、`perf.trace_export` 合法 JSON 与 4 MiB 帧上限保护（`FrameTooLarge`）；
  - 只读模式（`allow_world_mutations: false`）下 `perf.flamegraph` / `perf.budget_report` 正常可用。

### Phase 3：L3 宿主集成、Tracy 实时流与崩溃黑匣子联动（`unbound-engine`）

- **交付内容**：
  - 在 `crates/unbound-engine/Cargo.toml` 新增 `profiler` 与 `profiler-tracy` Feature；
  - `GameHostApp` 在帧边界发射 `profile_frame_mark!` 并将 `RenderDiagnosticsSnapshot` 只读指标桥接至遥测计数器；
  - `DebugOverlayState` 可选消费最近一帧 `stage_totals_us` 渲染轻量级分阶段帧预算条；
  - `CrashBlackbox` 在 `profiler` 开启时于 `crash-bundle/` 可选附带最近 30 帧 `tail.trace.json`。
- **验收门禁**：
  - `cargo check -p unbound-engine --no-default-features` 确认零 `inspector` / `tracy-client` 依赖泄漏；
  - `scripts/check_crate_boundaries.py` 与 `scripts/check_determinism_lints.py` 全绿；
  - 崩溃黑匣子测试验证 `tail.trace.json` 原子写出且锁竞争时不触发二次 panic。

### Phase 4：CI 性能回归门禁与 AI 压测闭环（`scripts/` & `unbound-engine-hub`）

- **交付内容**：
  - 将分阶段 `PerfBudgetBaseline`（`.ron`）接入 `scripts/bench_diff.py` 与无头压测套件（`slice_stress_contract`）；
  - 在 `unbound-engine-hub` 新增离线剖析辅助命令（读取 `.trace.json` 或驱动无头工程产出分阶段预算报告），便于人与 AI Agent 在 CI 失败时一键复现热点。
- **验收门禁**：
  - 无头压测稳定产出分阶段 p50/p95/p99 报告并与 RON 基线比对；
  - 完整跑通 AI Agent 自动化排障脚本示例（`world.step_ticks` -> `perf.budget_report` -> `perf.flamegraph` -> `time_machine.seek`）。

---

## 7. 权衡与备选方案分析

| 备选方案 | 放弃原因 |
| :--- | :--- |
| **直接依赖 `tracing` + `tracing-subscriber` 作为 L0 默认底座** | `tracing` 运行期动态过滤与 `Subscriber` 分发在 `default = []` 发布构建中仍有非零分支与宏展开体积开销，且其通用异步 Span 模型较重，不如纯 Rust 定长 `FrameSpanRingBuffer` + 编译期空宏贴合固定步长游戏引擎热循环。 |
| **默认启用 `tracy-client`** | `tracy-client-sys` 引入 C++ 编译工具链，违背 `unbound-engine` 纯 Rust 极速增量编译、无头 Linux CI 零额外工具链与发布期零调试符号残留红线。 |
| **将遥测历史直接存入 ECS `World` 组件** | 会污染实体计数、`World` 遍历顺序、`LayeredWorldHash` 与 `TimeMachine` 快照体积，违反单向观测铁律。 |
| **仅提供 Chrome Trace 全量 JSON 给 AI Agent** | 60 帧原始 Trace JSON 动辄数万行，极易触发 `live_ctl` 4 MiB 单帧上限并浪费大量上下文 Token；提供 `folded_stacks` + `hotspots` + `spike_frames` 结构化双视图可将数据量压缩 2 个数量级。 |
