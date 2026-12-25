# 性能剖析、预算配置与优化指南

> 本文档基于 `unbound-engine` 最新源码，系统整理 **纯 CPU 确定性性能预算契约**、**调度器与各核心子系统（渲染提取/剔除、物理宽相/CCD、导航流场、音频语音、流式资源、高频 HUD）的性能定位方法**、**无头压测与回归比对命令**，以及 **帧时间与内存分配排查清单**。
>
> - 架构前置：[确定性仿真与 PIE 隔离架构深度解析](../architecture/determinism-and-pie-isolation.md) · [PIE 生命周期与四阶段确定性调度规范](../architecture/pie-lifecycle-and-tick-order.md)
> - CLI 参考：[`unbound-engine-hub` CLI 参考手册](../reference/hub-cli-reference.md)

## 1. 性能预算模型与仓库基线

### 1.1 纯 CPU 性能分位与零分配预算原语（`unbound-engine-core::perf`）

为了在不破坏仿真确定性的前提下完成性能门禁，[`crates/unbound-engine-core/src/perf.rs`](../../crates/unbound-engine-core/src/perf.rs) 提供了零墙钟依赖的采样与预算评估工具（调用方在仿真外围计时并通过 `record_sample_us` 显式注入微秒样本）：

- **分位采样器（`SimPerfRecorder`）**：通过 `record_sample_us(elapsed_us: u64)` 收集每 tick 耗时，调用 `percentiles() -> PerfPercentiles` 使用精确整数最近秩（nearest-rank）算法产出 `p50_us`、`p95_us`、`p99_us`、`max_us` 与 `sample_count`。
- **预算基线与裁决（`PerfBudgetBaseline` / `evaluate_budget`）**：
  - 默认回归阈值：`DEFAULT_WARN_REGRESSION_PCT = 25`（+25% 触发 `BudgetVerdict::Warn`）、`DEFAULT_FAIL_REGRESSION_PCT = 50`（+50% 触发 `BudgetVerdict::Fail`）。
  - 裁决优先级（`evaluate_budget(measured, baseline) -> BudgetVerdict`）：
    1. 若 `measured.p95_us > baseline.hard_max_p95_us` → 直接 `Fail`（硬帧时间红线）；
    2. 若相对 `baseline_p95_us` 增幅严格大于 `fail_regression_pct` → `Fail`；
    3. 若增幅严格大于 `warn_regression_pct` → `Warn { regression_pct }`；
    4. 其余情况 → `Pass`。
  - 支持规范 RON 文本双向序列化（`to_ron_string()` / `from_ron_str()`）。
- **热路径分配预算（`AllocSnapshot` / `AllocBudgetReport`）**：
  - 在热路径前后抓取 `AllocSnapshot::new(alloc_count, alloc_bytes)`，调用 `AllocBudgetReport::from_snapshots(label, before, after, max_allowed_allocs)` 与 `is_within_budget()` 验证零堆分配（`max_allowed_allocs = 0`）或受控分配预算。

### 1.2 仓库黄金性能基线（`crates/unbound-engine/fixtures/`）

仓库当前维护两份垂直切片的 P95 性能基线 RON 文件，对应 60 Hz（16.67 ms/帧）仿真预算：

| 基线文件 | 指标名（`metric_name`） | 参考基线 `baseline_p95_us` | 硬上限 `hard_max_p95_us` | 告警/失败回归阈值 | 典型压测负载 |
| :--- | :--- | :---: | :---: | :---: | :--- |
| `crates/unbound-engine/fixtures/diorama_perf_baseline.ron` | `diorama_slice_fixed_tick` | `2000` us (2.0 ms) | `16600` us (16.6 ms) | `+25%` / `+50%` | 3D 箱庭动作/解谜切片（KCC、防穿墙相机、骨骼挂点、NavMesh、场景/存档） |
| `crates/unbound-engine/fixtures/swarm_perf_baseline.ron` | `swarm_1024_fixed_update_p95` | `8000` us (8.0 ms) | `16000` us (16.0 ms) | `+25%` / `+50%` | 1024 单位大群割草切片（全整数 FlowField、空间哈希分离力、音频限幅、HUD 投影） |

## 2. 调度器与子系统性能预算定位

### 2.1 主循环调度、防死亡螺旋与受控局部并行

- **四阶段串行与子步截断**：
  - `FixedTimestepClock` 通过 `SubstepConfig` 限制单帧最大子步数（默认 `DEFAULT_MAX_SUBSTEPS = 8`，默认 `discard_excess_accumulator = true`）。
  - 定位卡顿雪崩时，优先观测 `clock.clamped_frame_count()` 与 `clock.discarded_time_total()`（以及单帧 `SubstepReport.clamped_by_max_substeps`）：若该计数持续增长，说明单 tick 逻辑耗时已超过 `fixed_dt`（16.67 ms），必须优先削减 `Stage::FixedUpdate` 热点而非调大 `max_substeps`。
- **确定性局部并行（`crates/unbound-engine-core/src/parallel.rs`）**：
  - 仅在开启 `parallel` Feature 且输入切片长度达到 `DEFAULT_PARALLEL_THRESHOLD = 256` 时，通过 `par_map_deterministic` 与 `par_for_each_mut` 启用 `rayon` 并行；小于 256 元素自动退回单线程以规避线程池调度开销，且两种模式按原始下标保序收集，结果逐比特一致。
- **分帧错峰调度（`crates/unbound-engine-nav/src/scheduler.rs`）**：
  - 对高数量 AI/导航实体使用 `StaggeredScheduler::with_budget(stride, max_budget_per_tick)` 将更新均摊到 `stride` 个 tick 中，并硬性限制单 tick 最大处理实体数；使用 `select_next_due_into` 复用输出 `Vec<u64>` 消除每 tick 分配，用 `bucket_distribution` 检查分桶是否倾斜。

### 2.2 渲染提取、CPU 剔除、合批与阴影预算（含 `unbound-3d` 边界说明）

> **架构边界说明**：底层原生 Vulkan 1.3 渲染管线（如统一承担纯 CPU 构图校验与 GPU 执行的 `RenderGraph` 编排，以及 GPU 端集群/分块灯光剔除 Pass）位于上游渲染仓 `unbound-3d`；本仓 `unbound-engine-render` 聚焦于 **纯 CPU 可测的保留式增量提取、视锥/阴影剔除、LOD 滞回、合批排序与渲染诊断统计**。

在 `crates/unbound-engine-render/src/` 中重点监控与调优以下五类开销：

1. **保留式增量同步（`RetainedRenderWorld::extract_dirty`）**：
   - 依赖 `DirtySet` 仅同步本帧发生变更的实体，严禁每帧全量重建渲染实例列表。
   - 通过 `RetainedRenderWorld::last_stats() -> &RenderExtractStats` 与 `RenderDiagnosticsResource`（`snapshot()` / `host()` / `extract()`）观测每帧提取量与实例版本号（`instances_revision()`）。
2. **CPU 6 平面视锥剔除（`ViewFrustumPlanes` / `FrustumPlanes`）**：
   - 在 `crates/unbound-engine-render/src/culling.rs` 中，由 `ViewFrustumPlanes::from_view_proj(view_proj)` 提取左右下上近远 6 平面，优先用 `intersects_sphere` / `intersects_aabb` 在提交合批前过滤视锥外实例。
3. **LOD 滞回防抖动（`LodHysteresisSelector`）**：
   - 位于 `crates/unbound-engine-render/src/lod.rs`，支持最高 `MAX_HYSTERESIS_RATIO = 0.45` 的滞回比例。配置过小会导致相机在阈值附近微动时频繁切换网格（LOD 抖动），配置合理滞回带可显著稳定批处理命中率。
4. **合批与 64-bit 排序键（`RenderBatchPipeline`）**：
   - 位于 `crates/unbound-engine-render/src/batching.rs`，最多支持 `MAX_LOD_LEVELS = 4`，按 `RenderPassBucket`、管线 ID、材质 ID、量化深度（`quantize_depth_u16`）编码为 `DrawSortKey(u64)`，将兼容实例合并为 `InstancedDrawBatch`。
   - 调优时直接读取 `RenderBatchPipeline::last_stats() -> &BatchPipelineStats`，关注输入实例数、剔除后可见数与合并后 Draw Batch 数量之比。
5. **级联阴影贴图预算（`CsmCascadeSet` / `CsmConfig`）**：
   - 位于 `crates/unbound-engine-render/src/shadow_cascades.rs`，上限 `MAX_SHADOW_CASCADES = 4`。
   - 根据场景视距合理控制 `with_cascade_count`（常见 2–4 级）、`with_resolution` 与 `with_max_shadow_distance`，启用 `with_stabilize_texels(true)` 消除相机平移时的阴影边缘闪烁，并利用 `ShadowCascade` 提取的光空间视锥平面剔除阴影投射体。

### 2.3 物理宽相、CCD 与大群空间查询预算

- **刚体求解与 CCD 预算（`crates/unbound-engine-physics/src/types.rs`）**：
  - `PhysicsConfig` 默认：`fixed_dt = 1.0 / 60.0`、`max_ccd_substeps = 1`、`num_solver_iterations = 4`。
  - **按需启用 CCD**：仅对高速弹丸、易穿墙关键刚体调用 `RigidBody::with_ccd(true)`；全量开启 CCD 会成倍放大扫掠检测开销。
  - **允许静止体休眠**：保持 `RigidBody::with_can_sleep(true)`，降低活跃岛屿与约束求解迭代成本。
  - **宽相碰撞分组过滤**：尽早为碰撞体配置 `Collider::with_collision_groups(CollisionGroups::new(memberships, filters))`，在宽相阶段直接剪除无关实体对（如装饰物、纯传感器、同阵营弹幕）。
- **大群碰撞分流（严禁千级杂兵进 `rapier3d`）**：
  - 对于数百至数千单位的同屏杂兵/弹幕，改用 `crates/unbound-engine-core/src/spatial.rs` 的 `SpatialHashGrid` / `SpatialHashGrid3D` 配合 `solve_circle_separations_with_scratch`（复用 scratch 缓冲实现热路径零分配），以及 `crates/unbound-engine-nav/src/flow_field.rs` 的 `FlowFieldGrid`（默认重建节流 `DEFAULT_REBUILD_INTERVAL_TICKS = 8`，局部动态障碍改用 `rebuild_dirty_region_if_needed`，群体速度计算复用 `CrowdFlowScratch` + `compute_crowd_velocities_into`）。
  - 定期在场景切图或大群清空后调用 `SpatialHashGrid::prune_empty_buckets()` 回收空哈希桶内存。
- **空间查询过滤**：
  - 射线/球体扫掠与重叠检测（`raycast`、`sphere_cast_query`、`overlap_sphere`、`sweep_capsule`）务必传入收窄后的 `QueryFilterConfig`（如 `exclude_sensors()`、`exclude_dynamic()`、`with_layer_mask(...)` 或相机专用 `QueryFilterConfig::camera_obstacles(...)`）。

### 2.4 音频语音预算、冷却去重与主总线限幅

[`crates/unbound-engine-audio/src/bus.rs`](../../crates/unbound-engine-audio/src/bus.rs) 将音频划分为 4 条确定性语义总线（`AudioBus::ALL`），通过严格复音上限、冷却去重与主总线硬限幅防止大群战斗音爆与 CPU 混音过载：

| 总线（`AudioBus`） | 优先级 | 默认最大并发 `max_polyphony` | 默认冷却 `cooldown_ms` | 同 Cue 并发上限 `max_same_cue` | 抢占淡出 `fade_out_ms` | 音高抖动 `pitch_jitter_ratio` |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `Ui` | `3`（最高） | `4` | `0` ms | `4` | `10` ms | `0.00` |
| `PlayerCritical` | `2` | `8` | `30` ms | `4` | `15` ms | `0.02` |
| `WorldSfx` | `1` | `16` | `45` ms | `4` | `15` ms | `0.06` |
| `BgmAmbience` | `0` | `4` | `0` ms | `2` | `20` ms | `0.00` |

- **默认经验范围**：高频音效冷却建议保持在 `DEFAULT_MIN_COOLDOWN_MS = 30` 至 `DEFAULT_MAX_COOLDOWN_MS = 60` ms；抢占淡出保持在 `DEFAULT_MIN_FADE_OUT_MS = 10` 至 `DEFAULT_MAX_FADE_OUT_MS = 20` ms；主总线由 `MasterDynamicsProcessor` 实施硬限幅（`HARD_LIMITER_CEILING_DBFS = -1.0`，线性天花板 `HARD_LIMITER_CEILING_LINEAR = 0.891`）。
- **语音预算定位**：读取 `AudioService::telemetry() -> &AudioTelemetry`，关注 `peak_voices_on(bus)`、`stolen_on(bus)`、`active_voices_on(bus)` 与 `AudioPlayOutcome::rejection() -> Option<AudioRejectionReason>`。若 `WorldSfx` 频繁触发抢占且战斗反馈发虚，应优先收敛触发冷却 `cooldown_ms` 或降低 `max_same_cue`，避免盲目调高总复音数。

### 2.5 流式资源内存预算与高频 HUD 池预算

- **流式资产预算（`crates/unbound-engine-assets/src/streaming.rs`）**：
  - `AssetStreamingScheduler` 通过 `StreamingBudgetConfig` 强制管控常驻内存与每步加载带宽：
    - `DEFAULT_MAX_RESIDENT_BYTES = 64 * 1024 * 1024`（64 MiB 常驻上限）；
    - `DEFAULT_MAX_BYTES_PER_STEP = 4 * 1024 * 1024`（单步最多加载 4 MiB，防止帧时间尖刺）；
    - `DEFAULT_MAX_LOADS_PER_STEP = 16`（单步最多完成 16 个请求）。
  - 关键资源通过 `pin(uid)` / `unpin(uid)` 保护不被驱逐，常规资源每次访问调用 `touch(uid, logical_tick)` 更新 LRU 时间戳；每帧监控 `resident_bytes()`、`pinned_bytes()`、`evictable_bytes()`、`pending_len()` 与 `telemetry() -> &StreamingTelemetry`。若 `pinned_bytes()` 逼近 `max_resident_bytes`，驱逐器将无法腾出空间，需检查是否存在未配对的 `pin` 泄漏。
- **高频 HUD 零重排与定长池（`crates/unbound-engine-ui/src/hud.rs`）**：
  - 血条、冷却槽与伤害飘字必须走 `HudFastPath` 与固定容量 `FloatingHudPool`（单条标签内联上限 `FLOATING_HUD_LABEL_CAPACITY = 32` 字节，零 `String` 堆分配）。
  - 利用 `HudDirtyState` 区分 `mark_paint()` 与 `mark_layout()`：每帧位移/数值刷新只触发重绘，避免引发整棵 UI 树重排。

## 3. 无头压测、CLI 工具与回归比对命令

所有性能验证与确定性门禁均可在纯 CPU 无头环境完成（在 CI 环境中按仓库路由执行，勿在受限沙箱本地强行编译）：

### 3.1 双品类垂直切片无头压测与黄金校验

```bash
# 品类 A：1024 单位大群割草切片（含 P95 预算校验 + 黄金回放逐比特比对）
cargo run --release -p unbound-engine --example swarm_slice -- \
  --headless --ticks 360 --perf-check --verify-golden

# 品类 B：3D 箱庭动作/解谜切片（含 P95 预算校验 + 黄金回放比对）
cargo run --release -p unbound-engine --example diorama_slice -- \
  --headless --ticks 360 --perf-check --verify-golden
```

### 3.2 核心压力集成测试

```bash
# Core 确定性与高负载压力测试（含 w4_core_stress / w5_core_stress）
cargo nextest run -p unbound-engine-core --test integration

# Physics 空间查询与 KCC 压力测试（含 spatial_kcc_stress）
cargo nextest run -p unbound-engine-physics --test integration
```

### 3.3 `unbound-engine-hub` 与 `scripts/` 自动化审计工具

```bash
# 查看内置垂直切片与验收命令索引
cargo run -p unbound-engine-hub -- examples

# 工作区/项目只读体检与资产目录发行态预检
cargo run -p unbound-engine-hub -- doctor --workspace
cargo run -p unbound-engine-hub -- validate <asset_dir> --mode ship-cook

# 基准 JSON 报告 P50/P95/P99 回归比对（默认 warn +25%、fail +50%，并检查 hard_max_p95_us）
python3 scripts/bench_diff.py <baseline.json> <candidate.json> --warn-pct 25 --fail-pct 50 --json

# 静态确定性红线扫描、黄金回放完整性审计与文档链接审计
python3 scripts/check_determinism_lints.py --json
python3 scripts/check_golden_replays.py --strict --json
python3 scripts/check_docs_links.py --json
```

> `scripts/bench_diff.py` 兼容三种 JSON 顶层格式：`{"benchmarks": {...}}`、`{"benchmarks": [...]}`、`{"metrics": [...]}` 或扁平字典 `{"bench_name": {"p50_us": ..., "p95_us": ..., "p99_us": ...}}`，可在 CI 中直接作为回归门禁。

## 4. 帧时间与内存分配优化排查清单

| 现象 | 首选诊断接口 / 命令 | 常见根因 | 推荐优化动作 |
| :--- | :--- | :--- | :--- |
| 单帧偶发尖刺，`clamped_frame_count()` 递增 | `FixedTimestepClock::clamped_frame_count()`、`SubstepReport` | 单 tick 尖峰触发多子步追赶，或流式资产单步加载过大 | 检查是否开启 `discard_excess_accumulator = true`；收紧 `StreamingBudgetConfig` 的 `max_bytes_per_step` / `max_loads_per_step` |
| 大群场景 `FixedUpdate` P95 突破 8 ms | `SimPerfRecorder::percentiles()`、`swarm_slice --perf-check` | 将大量杂兵注册为 `rapier3d` 动态刚体，或每 tick 全图重建 `FlowFieldGrid` | 杂兵碰撞迁至 `SpatialHashGrid` + `solve_circle_separations_with_scratch`；流场改用 `rebuild_dirty_region_if_needed` + `StaggeredScheduler` |
| 物理步进耗时随实体数平方增长 | `PhysicsWorld::body_count()` / `collider_count()` | 缺少 `CollisionGroups` 过滤、全量开启 `with_ccd(true)` 或禁用休眠 | 配置碰撞掩码、仅高速弹丸开 CCD、恢复 `with_can_sleep(true)`、收窄 `QueryFilterConfig` |
| 渲染提取或合批耗时偏高 | `RetainedRenderWorld::last_stats()`、`RenderBatchPipeline::last_stats()` | 每帧全量脏标、未启用视锥剔除或材质/管线碎片化导致合批率低 | 精确标记 `DirtySet`、先跑 `ViewFrustumPlanes` 剔除、调整 `LodHysteresisSelector` 滞回比、合并材质参数 |
| 阴影开销过高或边缘闪烁 | `CsmCascadeSet::config()` / `split_depths()` | 级联数或阴影分辨率过高、未开启纹素稳定 | 适当下调 `CsmConfig` 级联数与最大阴影距离，并确保 `with_stabilize_texels(true)` |
| 战斗高峰期音频破音或大量丢音 | `AudioService::telemetry()`（`peak_voices_on` / `stolen_on`） | 高频打击音效未设冷却或同 Cue 并发过高 | 将 `WorldSfx` 的 `cooldown_ms` 调至 `30..=60` ms，控制 `max_same_cue`，确认 `MasterDynamicsProcessor` 限幅生效 |
| 内存常驻持续上涨不回落 | `AssetStreamingScheduler::resident_bytes()` / `pinned_bytes()`、`SpatialHashGrid::bucket_count()` | 资产 `pin()` 后忘记 `unpin()`，或空间哈希网格空桶未收缩 | 审计 `pin`/`unpin` 配对、调用 `evict_to_budget()` 与 `prune_empty_buckets()` |
| 热路径每帧出现隐式堆分配 | `AllocBudgetReport::from_snapshots(..., 0)` | 每 tick 新建 `Vec` / `String`（尤其是飘字、寻路候选列表、分离力缓冲） | 复用 `CrowdFlowScratch`、`select_next_due_into`、`query_radius_into` 与定长 `FloatingHudPool` |

## 延伸阅读

- [确定性仿真与 PIE 隔离架构深度解析](../architecture/determinism-and-pie-isolation.md)
- [物理引擎与运动学角色控制器指南](./physics-and-kcc.md)
- [导航网格与大群流场指南](./nav-and-flow-fields.md)
- [音频总线与骨骼动画指南](./audio-and-animation.md)
- [资产管线与 Ship Cook 打包指南](./assets-and-ship-cook.md)
