# 引擎性能预算与回归判定规范（`PerfBudgetBaseline` & `core_microbench`）

> 本文档定义 `unbound-engine` 的 **60 FPS 帧预算分解**、**L0 核心确定性微基准套件（`core_microbench`）基线** 与 **三态性能回归判定标准**，对应源码位于 `crates/unbound-engine-core/src/perf.rs` 与 `crates/unbound-engine-core/benches/core_microbench.rs`，并与端到端黄金切片基线 `crates/unbound-engine/fixtures/{diorama,swarm}_perf_baseline.ron` 保持口径一致。

## 1. 60 FPS 帧预算分解（16,667 µs）

`unbound-engine` 默认固定仿真步长为 `DEFAULT_FIXED_DT = 1.0 / 60.0` 秒（单帧硬上限 `16,667 µs`）。为确保单核/中端桌面环境与无头千倍速压测均留有足够余量，CPU 仿真与帧管线按以下硬预算切分：

| 预算分片 | 目标 `p95` 基线（µs） | 硬上限 `hard_max_p95`（µs） | 占 60 FPS 帧预算比例（基线 / 硬上限） | 归属层级与模块 |
| --- | ---: | ---: | :---: | --- |
| L0 核心仿真与调度（ECS + `FixedUpdate` + 事件总线） | 2,000 | 5,000 | 12.0% / 30.0% | `unbound-engine-core` |
| 物理与角色控制器（Rapier3D 确定性步进 + KCC） | 3,500 | 6,000 | 21.0% / 36.0% | `unbound-engine-physics` |
| 导航与群体寻路（NavMesh / 流场分帧） | 1,000 | 2,000 | 6.0% / 12.0% | `unbound-engine-nav` |
| 骨骼动画、音频调度与输入采样 | 800 | 1,500 | 4.8% / 9.0% | `animation` / `audio` / `input` |
| 状态哈希与时光机检查点（按检查点频率摊销） | 500 | 1,500 | 3.0% / 9.0% | `core::hash` / `time_machine` |
| `RenderExtract` 视口提取与系统抖动余量 | 2,200 | 667 | 13.2% / 4.0% | `unbound-engine-render` / OS |
| **合计（60 FPS 单帧 CPU 总预算）** | **10,000** | **16,667** | **60.0% / 100.0%** | 全栈无头 + 渲染提取 |

### 与既有端到端黄金切片基线的对齐关系

- **品类 B（3D 箱庭与 PIE，`diorama_slice_fixed_tick`）**：`baseline_p95_us = 2,000 µs`，`hard_max_p95_us = 16,600 µs`。
- **品类 A（1,024 实体大群割草，`swarm_1024_fixed_update_p95`）**：`baseline_p95_us = 8,000 µs`，`hard_max_p95_us = 16,000 µs`。
- L0 核心微基准套件用于将端到端回归进一步拆解到原子原语（ECS 批量创建、缓存查询、固定步进、分层哈希、事件吞吐），在 PR 阶段毫秒级定位退化源。

## 2. L0 核心确定性微基准矩阵（`core_microbench`）

基准入口位于 `crates/unbound-engine-core/benches/core_microbench.rs`，采用**零外部新依赖**实现（直接使用标准库 `Instant`、`std::hint::black_box` 与 `unbound_engine_core::perf`），并强制在每轮采样后比对 256-bit BLAKE3 摘要，确保性能测量本身 100% 确定性。

| 基准项（`metric_name`） | 全量工作负载（`--bench`） | 冒烟工作负载（`--test`） | 覆盖核心 API | `baseline_p95_us` | `hard_max_p95_us` |
| --- | --- | --- | --- | ---: | ---: |
| `ecs_spawn_batch_2048` | 批量创建 2,048 实体（3 组件） | 256 实体 | `World::spawn_batch`、`alive_count` | 1,500 µs | 4,000 µs |
| `ecs_query_cached_iter_2048` | 2,048 实体查询 + 缓存命中 + 确定性遍历 | 256 实体 | `World::query`、`query_entities_cached`、`for_each_cached_mut`、`QueryCacheStats` | 400 µs | 1,500 µs |
| `fixed_update_step_1024x16` | 1,024 实体 × 16 固定步进（含 `FixedUpdate` + `Update`） | 128 实体 × 4 ticks | `EngineApp::with_clock`、`add_system`、`step_fixed_ticks`、`query_mut` | 3,000 µs | 8,000 µs |
| `state_hash_layered_2048` | 2,048 实体有序状态哈希 + 6 层根哈希聚合与校验 | 256 实体 | `World::entities_sorted`、`Blake3Hasher`、`hash_rng_clock`、`LayeredWorldHash` | 1,500 µs | 4,000 µs |
| `event_bus_throughput_16384` | 4 帧 × 4,096 事件（共 16,384 事件，含双缓冲交换与游标读取） | 2 帧 × 256 事件 | `EventRegistry`、`EventBus`、`EventOverflowPolicy::DropOldest`、`EventReaderCursor` | 1,200 µs | 3,500 µs |

## 3. 统计口径与回归判定标准

所有基准项统一复用 `unbound_engine_core::perf` 中的统计与裁判原语，禁止各模块自定义口径：

### 3.1 分位数采样（`SimPerfRecorder`）

- 每次基准运行先执行预热（全量模式 `5` 次，冒烟模式 `1` 次）以消除冷缓存与初次分配抖动，随后采集 `40` 个独立样本（冒烟模式 `3` 个样本）。
- `SimPerfRecorder::percentiles()` 使用最近秩法（Nearest-Rank）计算 `p50_us`、`p95_us`、`p99_us` 与 `max_us`。
- 回归判定统一以 **`p95_us`** 为主判据，兼顾尾延迟敏感度与 CI 共享宿主机单次调度毛刺容忍度。

### 3.2 三态裁判规则（`evaluate_budget` -> `BudgetVerdict`）

默认回退阈值常量定义于 `crates/unbound-engine-core/src/perf.rs`：

- `DEFAULT_WARN_REGRESSION_PCT = 25`（`+25%` 告警线）
- `DEFAULT_FAIL_REGRESSION_PCT = 50`（`+50%` 阻断线）

裁判按以下严格优先级执行：

| 判定状态（`BudgetVerdict`） | 触发条件 | 处理动作 |
| --- | --- | --- |
| **`Fail`** | `measured.p95_us > hard_max_p95_us`，或相对 `baseline_p95_us` 退化幅度 `> fail_regression_pct`（默认 `> +50%`），或基准采样期间 256-bit 确定性摘要发生分叉 | `--strict` 模式下非零退出并阻断合入；必须先优化热路径或经评审更新基线 |
| **`Warn`** | 未超过 `hard_max_p95_us`，但相对 `baseline_p95_us` 退化幅度落在 `(warn_regression_pct, fail_regression_pct]`（默认 `(+25%, +50%]`） | 输出告警明细供 PR 审阅者核查，评估是否需在本 PR 或后续 Issue 收敛 |
| **`Pass`** | `measured.p95_us <= hard_max_p95_us` 且退化幅度 `<= warn_regression_pct`（默认 `<= +25%`） | 通过门禁 |

### 3.3 稳态堆分配预算（`AllocBudgetReport`）

- 针对 `Stage::FixedUpdate` 稳态查询、空间哈希分离与事件双缓冲复用路径，结合 `AllocSnapshot::delta_since` 与 `AllocBudgetReport::is_within_budget()` 约束每帧堆分配次数。
- 原则上，实体数量稳定且无结构变更（`structural_epoch` 不变）的常规 `FixedUpdate` 步进应趋近零额外堆分配（`max_allowed_allocs == 0`）。

## 4. 本地与 CI 运行命令

```bash
# 1. 快速冒烟模式（验证编译、功能不变量与 256-bit 确定性摘要，适合 Debug 与常规 PR 测试）
cargo test -p unbound-engine-core --bench core_microbench

# 2. 全量 Release 性能基准（输出人类可读分位数与三态裁判表）
cargo bench -p unbound-engine-core --bench core_microbench

# 3. 严格回归门禁模式（任意项触发 BudgetVerdict::Fail 时返回非零退出码）
cargo bench -p unbound-engine-core --bench core_microbench -- --strict

# 4. 机器可读 JSON 报告（便于 CI 归档与趋势对比）
cargo bench -p unbound-engine-core --bench core_microbench -- --json
```

## 5. 基线维护与调优流程

1. **禁止在 Debug 构型下刷新基线**：所有 `baseline_p95_us` 与 `hard_max_p95_us` 均以 `--release` 优化构型为准；Debug 构型仅执行 `--test` 快速冒烟与确定性摘要校验。
2. **仅在有实测数据时收紧或放宽基线**：调整任何基准项的 `baseline_p95_us` 或 `hard_max_p95_us` 时，必须在 PR 说明中附上 Release 实测的 `p50` / `p95` / `p99` 对比数据与架构原因。
3. **关联基准与端到端切片联动**：当 `swarm_1024_fixed_update_p95` 或 `diorama_slice_fixed_tick` 出现回归时，优先运行 `core_microbench` 定位退化是否发生在 L0 核心原语（ECS / 调度 / 哈希 / 事件总线），再向下游 L1 子系统逐层排查。
