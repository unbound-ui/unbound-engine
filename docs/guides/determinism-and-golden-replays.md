# 确定性仿真、分层哈希与黄金回放指南

`unbound-engine` 的核心工程基石是 **纯 CPU 无头、跨平台逐比特确定性仿真**。无论在 Linux、macOS 还是 Windows 上，只要给定相同的初始状态、随机种子与输入序列，所有固定步长 Tick 的世界状态都必须产生完全一致的 6 子层 `LayeredWorldHash`。

本指南涵盖四项核心实践：**固定步长确定性铁律**、**`LayeredWorldHash` 分层哈希排查**、**`PieParticipant` 进出 PIE 零残留契约**，以及 **双切片黄金回放验收工作流**。

---

## 1. 固定步长确定性铁律

### 1.1 四阶段主循环与时间推进

`EngineApp` 严格按 `Stage::Init` → `Stage::FixedUpdate` → `Stage::Update` → `Stage::RenderExtract` 顺序调度：

- **所有玩法仿真逻辑仅允许在 `Stage::FixedUpdate` 中推进**，步长恒为 `FixedTimestepClock::fixed_dt()`（默认 `1.0 / 60.0` 秒）。
- 桌面端通过 `FixedTimestepClock::advance(delta_seconds)` 将单帧间隔钳制至 `max_frame_dt`（默认 `0.1` 秒，防止螺旋追赶）并拆分为整数个固定步，输出归一化插值因子 `alpha ∈ [0.0, 1.0]` 供 `Stage::RenderExtract` 使用。
- 无头测试与回放通过 `FixedTimestepClock::advance_one_fixed_step()` 或 `app.step_fixed_ticks(n)` 精确推进指定步数，与真实墙钟彻底解耦。

### 1.2 确定性编码红线对照表

| 风险源 | 严禁写法 | 强制替代方案 |
| :--- | :--- | :--- |
| 无序集合遍历 | `std::collections::HashMap` / `HashSet`（`RandomState` 随机种子） | 统一使用 `std::collections::BTreeMap` / `BTreeSet` 或排序后的 `Vec` |
| 墙钟与系统计时器 | 在仿真逻辑中调用 `std::time::Instant::now()` / `SystemTime::now()` | 仿真时间读取 `TimeContext`（`tick`、`fixed_dt`、`sim_elapsed`）；防抖/重试使用逻辑毫秒时钟 `u64`；性能采样在仿真循环外测量并通过 `SimPerfRecorder::record_sample_us(us)` 显式注入 |
| 非确定性随机数 | `rand::thread_rng()` 或全局静态 RNG | 统一消费 `unbound_engine_core::DeterministicRng`（无全局状态 XorShift64*） |
| 浮点 `-0.0` / `NaN` 比特漂移 | 直接对 `f32::to_bits()` / `f64::to_bits()` 哈希 | 使用 `Blake3Hasher::write_f32` / `write_f64`（内部通过 `canonical_f32_bits` / `canonical_f64_bits` 将 `-0.0` 归约为 `+0.0`，所有 `NaN` 归约为固定静默 NaN） |
| 物理 SIMD 非确定性 | 对 `rapier3d` 开启 `simd8` | 锁定 `rapier3d 0.36` 启用 `enhanced-determinism` + `serde-serialize`，严禁开启 `simd8` |
| 帧率相关输入丢失 | 在 `Update` 中直接覆盖按键边沿 | 通过 `PendingInputQueue` 只追加不覆盖，并在 `TimeContext::is_first_fixed_tick_in_frame == true` 时统一消费 |

---

## 2. `LayeredWorldHash` 分层哈希排查

传统单一世界哈希一旦发生失步，难以判断是 ECS、物理、导航还是动画最先漂移。`unbound-engine-core` 将世界摘要拆分为 **6 个正交子层**（每层均为 32 字节标准 `BLAKE3`），并按 `HashLayer::ALL` 固定顺序聚合出顶层 `world_hash = BLAKE3(ecs || physics || nav || input || rng_clock || animation)`。

### 2.1 6 子层与差异掩码速查表

| `HashLayer` 枚举 | 稳定英文名 | `bit_mask()` | 字段名 | 覆盖的核心子系统状态 |
| :--- | :--- | :---: | :--- | :--- |
| `HashLayer::Ecs` | `"ecs"` | `1 << 0` (`0x01`) | `ecs_hash` | 实体按 ID 升序遍历的 `Transform` / `PreviousTransform` / `GlobalTransform` / `EntityFlags` / `Parent` / `Children` / `KccState` |
| `HashLayer::Physics` | `"physics"` | `1 << 1` (`0x02`) | `physics_hash` | `PhysicsWorld` 刚体、碰撞体与求解器确定性状态 |
| `HashLayer::Nav` | `"nav"` | `1 << 2` (`0x04`) | `nav_hash` | `NavRuntime`、`FlowFieldGrid` 与 `StaggeredScheduler` |
| `HashLayer::Input` | `"input"` | `1 << 3` (`0x08`) | `input_hash` | `InputRuntime` 动作快照、上下文栈与动作缓冲区 |
| `HashLayer::RngClock` | `"rng_clock"` | `1 << 4` (`0x10`) | `rng_clock_hash` | `DeterministicRng::state()` 与 `FixedTimestepClock` 全字段（`hash_rng_clock`） |
| `HashLayer::Animation` | `"animation"` | `1 << 5` (`0x20`) | `animation_hash` | `AnimatedSkeleton` 播放槽位、姿态与 `TweenPlayer` |

### 2.2 使用 `diagnose_against` 进行结构化归因

Wave-4 强化了 `LayeredWorldHash::diagnose_against(&actual)`，直接产出 `WorldHashDiagnostic` 报告，同时检查：
1. 双方 `world_hash` 内部自洽性（`expected_valid` / `actual_valid` / `has_tampered_world_hash()`，防止篡改或修改子层后遗漏重算）；
2. 6-bit 失步掩码（`divergent_mask`）与首个漂移子层（`first_divergent`）；
3. 所有失步子层的短前缀对比摘要（`format_report()`）。

```rust
use unbound_engine::core::{HashLayer, LayeredWorldHash, blake3_hash};

fn diagnose_desync(expected: &LayeredWorldHash, actual: &LayeredWorldHash) {
    let diag = expected.diagnose_against(actual);

    if diag.is_consistent() {
        return;
    }

    if diag.has_tampered_world_hash() {
        eprintln!("警告：检测到 world_hash 与 6 子层摘要不自洽，请检查是否绕过 set_layer/with_layer 修改字段");
    }

    // 精准定位首个失步子层与 6-bit 掩码
    eprintln!(
        "首个失步子层: {:?}, 掩码: 0x{:02x}, 失步列表: {:?}",
        diag.first_divergent,
        diag.divergent_mask,
        diag.divergent_layer_names(),
    );
    // 输出确定性英文诊断报告，便于 CI 日志与工单直接粘贴
    eprintln!("{}", diag.format_report());
}

fn update_single_layer_safely(base: LayeredWorldHash) -> LayeredWorldHash {
    // 推荐通过 with_layer / set_layer 更新单层，自动重算汇总 world_hash
    let updated = base.with_layer(HashLayer::Physics, blake3_hash(b"physics:v2"));
    assert!(updated.verify_world_hash());
    updated
}
```

### 2.3 结合 `ReplayBisector` 实现 `O(log N)` 首帧失步定位

当双跑或跨平台回放出现失步时，标准排查流程为：

1. **检查点粗二分**：调用 `ReplayBisector::bisect_against_checkpoints` 在 `O(log N)` 次探针内锁定首个失步检查点区间 `[prev_clean_tick, divergent_tick]`。
2. **逐 Tick 精二分**：调用 `ReplayBisector::bisect_tick_range` 在该区间内精确定位首帧失步 Tick `T*` 与最先漂移的 `HashLayer`。
3. **切片最小复现窗口**：调用 `ReplayFile::slice_repro_window(T*, DEFAULT_REPRO_PRE_TICKS, DEFAULT_REPRO_POST_TICKS)` 导出最小 `.replay` 文件，并用 `unbound-engine-hub replay-inspect` 查验。

---

## 3. `PieParticipant` 进出 PIE 零残留契约

编辑态试玩（Play-In-Editor）采用**同进程双 `World` 快照模型**。任何在试玩期间产生的瞬态状态（随机数偏移、物理刚体、导航调度、正在播放的音频声部、热重载防抖队列、输入缓冲、UI 界面栈、相机弹簧臂状态）如果在退出 PIE 后残留，都会污染编辑态并破坏确定性。

### 3.1 L0 `PieParticipant` 四步契约

`crates/unbound-engine-core/src/pie.rs` 定义了跨层最小契约 `PieParticipant`，确保 L1 子系统之间零互依，同时能被 L2 `EditorController` / `PieSession` 统一编排：

| 方法 | 调用时机 | 强制不变量 |
| :--- | :--- | :--- |
| `participant_name(&self) -> &'static str` | 诊断报告与日志 | 返回稳定唯一英文标识名 |
| `capture_pie_snapshot(&mut self)` | 进入 PIE 前 | 捕获编辑态全部持久化与可恢复配置快照 |
| `reset_pie_state(&mut self)` | 退出 PIE / panic 回滚 | 彻底清空试玩期瞬态队列、活跃声部、脏集合与临时句柄 |
| `restore_pie_snapshot(&mut self)` | `reset_pie_state` 之后 | 逐项还原进入前捕获的编辑态快照 |
| `state_hash(&self) -> [u8; 32]` | 进入前与退出后各算一次 | 退出后的 `state_hash()` 必须与进入前**逐字节完全相等**，否则判定泄漏并触发回滚 |

### 3.2 全 9 类易泄漏隐式状态容器（`EnginePieParticipants`）

`unbound-engine::EnginePieParticipants` 将引擎全部 9 类易泄漏子系统状态聚合为统一容器：

| 序号 | 字段名 | 参与者类型 | 覆盖的隐式状态 |
| :---: | :--- | :--- | :--- |
| 1 | `core_runtime` | `CoreRuntimePieParticipant` | `DeterministicRng`、`FixedTimestepClock`、`SpatialHashGrid` / `SpatialHashGrid3D`、`DirtySet` |
| 2 | `physics` | `PhysicsPieParticipant` | `PhysicsWorld` 刚体、碰撞体与求解管线 |
| 3 | `nav` | `NavPieParticipant` | `NavRuntime`、`FlowFieldGrid`、`StaggeredScheduler` |
| 4 | `animation` | `AnimationPieParticipant` | `AnimatedSkeleton` 槽位/姿态、`BoneSocket`、Root Motion 与 `TweenPlayer` |
| 5 | `audio` | `AudioPieParticipant` | `AudioService` 活跃声部、冷却去重表、混音总线（退出强制 `stop_all`） |
| 6 | `assets_reload` | `AssetsReloadPieParticipant` | `ReloadDebounceQueue` 防抖与阶梯退避重试队列 |
| 7 | `input` | `InputRuntime` | `PendingInputQueue`、`ActionBuffer`、临时输入上下文栈与 `swallowed` 状态 |
| 8 | `ui` | `UiPieParticipant` | `UiRuntime` 界面栈、焦点陷阱、高频 HUD 池与 3D 挂点投影 |
| 9 | `render_camera` | `RenderCameraPieParticipant` | `RetainedRenderWorld`、`SkinMatrixPalette`、调试线框与相机控制器状态 |

### 3.3 自定义 `PieParticipant` 与 `EditorController` 闭环示例

```rust
use unbound_engine::core::{Blake3Hasher, PieParticipant};

/// 自定义玩法管理器实现 PieParticipant 的最小范式
#[derive(Default)]
struct WaveSpawnerState {
    configured_wave: u32,
    active_enemies: Vec<u64>,
    snapshot_wave: Option<u32>,
}

impl PieParticipant for WaveSpawnerState {
    fn participant_name(&self) -> &'static str {
        "wave_spawner"
    }

    fn capture_pie_snapshot(&mut self) {
        self.snapshot_wave = Some(self.configured_wave);
    }

    fn reset_pie_state(&mut self) {
        self.active_enemies.clear();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(saved) = self.snapshot_wave.take() {
            self.configured_wave = saved;
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_u32(self.configured_wave);
        hasher.write_u64(self.active_enemies.len() as u64);
        for &id in &self.active_enemies {
            hasher.write_u64(id);
        }
        hasher.finalize()
    }
}
```

在启用 `--features editor` 时，通过 `EnginePieParticipants::participants_mut()` 将 9 类参与者一次性传入 `EditorController::enter_pie` / `exit_pie`，即可在试玩步进包裹 `catch_unwind` 的同时自动校验 `summary.report.is_zero_leak()` 与 `pie_parts.all_transient_states_clean()`。

---

## 4. 黄金回放验收工作流

`crates/unbound-engine/fixtures/` 存放双切片的黄金回放与性能基线夹具：

- `crates/unbound-engine/fixtures/swarm_golden.replay` 与 `swarm_perf_baseline.ron`
- `crates/unbound-engine/fixtures/diorama_golden.replay` 与 `diorama_perf_baseline.ron`

### 4.1 四个核心验收标志对照

| 参数 | `diorama_slice` | `swarm_slice` | 作用说明 |
| :--- | :---: | :---: | :--- |
| **录制/更新黄金夹具** | `--write-golden` | `--record-golden [<path>]` | 将当前确定性运行生成的 `.replay`（`diorama_slice` 同步更新性能基线）写入 `fixtures/`，仅在有意变更仿真逻辑并经评审后更新 |
| **校验黄金回放** | `--verify-golden` | `--verify-golden` | 读取 `fixtures/*_golden.replay`，断言整份二进制/检查点与终态 6 子层 `LayeredWorldHash` 逐比特一致 |
| **P95 性能预算门禁** | `--perf-check` | `--perf-check` | 使用 `SimPerfRecorder` 计算 P50/P95/P99/Max，结合 `fixtures/*_perf_baseline.ron` 调用 `evaluate_budget` 判定 `Pass` / `Warn`（默认 `> +25%`）/ `Fail`（默认 `> +50%` 或突破 `hard_max_p95_us`） |
| **离屏软件关键帧比对** | `--keyframe-check` | `--keyframe-check` | 在固定关键帧 Tick 调用 `offscreen_qa` 软光栅输出 `RgbaFrameBuffer`，校验非空渲染且双跑像素零差异 |

### 4.2 典型 CI 与本地回归命令

```bash
# 1. diorama_slice：执行全量黄金回放 + P95 性能预算 + 关键帧像素校验
cargo run -p unbound-engine --features editor --example diorama_slice -- \
    --headless --ticks 360 --verify-golden --perf-check --keyframe-check

# 2. swarm_slice：执行全量黄金回放 + P95 性能预算 + 关键帧像素校验
cargo run -p unbound-engine --example swarm_slice -- \
    --headless --ticks 360 --verify-golden --perf-check --keyframe-check

# 3. 仅在有意演进仿真规则并复核差异后，重新生成黄金夹具
cargo run -p unbound-engine --example diorama_slice -- --headless --ticks 360 --write-golden
cargo run -p unbound-engine --example swarm_slice -- --headless --ticks 360 --record-golden

# 4. 使用 unbound-engine-hub 检查黄金回放元数据与 6 子层哈希
cargo run -p unbound-engine-hub -- replay-inspect crates/unbound-engine/fixtures/diorama_golden.replay
cargo run -p unbound-engine-hub -- replay-inspect crates/unbound-engine/fixtures/swarm_golden.replay
```

### 4.3 性能基线 RON 契约（`PerfBudgetBaseline`）

`crates/unbound-engine-core/src/perf.rs` 提供纯确定性性能基线格式与判定器，不读取任何墙钟时间，所有微秒样本均由调用方显式注入：

```ron
(
    metric_name: "swarm_1024_fixed_update_p95",
    baseline_p95_us: 8000,
    hard_max_p95_us: 16000,
    warn_regression_pct: 25,
    fail_regression_pct: 50,
)
```

判定优先级固定为：
1. `measured.p95_us > baseline.hard_max_p95_us` → `BudgetVerdict::Fail`；
2. 相对 `baseline_p95_us` 退化严格超过 `fail_regression_pct`（默认 `50%`）→ `BudgetVerdict::Fail`；
3. 相对 `baseline_p95_us` 退化严格超过 `warn_regression_pct`（默认 `25%`）→ `BudgetVerdict::Warn { regression_pct }`；
4. 其余情况 → `BudgetVerdict::Pass`。
