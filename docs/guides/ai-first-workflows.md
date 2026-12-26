# AI-First 研发工作流指南（AI-First Workflows）

本文面向使用 `unbound-engine` 的 AI-First 研发团队与自动化 Agent，串联从 **脚手架创建、环境体检、资产烘焙与发布校验**，到 **千倍速无头确定性压测（`hub stress`）**、**确定性回放与时光机失步定位**，再到 **崩溃黑匣子最小复现闭环** 的端到端标准作业流程。所有 CLI 命令、选项、退出码与 Rust API 均基于当前 `main` 主干核验。

> 相关延伸阅读：[核心子系统实战速查手册](./subsystems-cookbook.md) · [`unbound-engine-hub` CLI 参考手册](../reference/hub-cli-reference.md) · [确定性与黄金回放指南](./determinism-and-golden-replays.md) · [无头回放录制与 `O(log N)` 分叉二分排查](../cookbook/headless-replay-bisect.md)

---

## 1. AI-First 工程闭环总览

`unbound-engine` 将所有研发关键节点收口为**纯 CPU 可运行、机器可读（`--json`）、退出码稳定**的确定性契约：

1. **项目初始化与体检**：`hub new` 生成规范化工程脚手架，`hub doctor` / `hub preflight` 输出环境与资产预检 JSON 报告。
2. **资产与导航烘焙**：`hub validate` + `hub cook` 构建确定性 `.ubpk` 资产包，`hub nav-bake` / `hub nav-verify` 增量烘焙与校验 `UBNM` 导航网格。
3. **千倍速无头压测与回归门禁**：`hub stress run | bench | check` 在无头多核环境下以百倍至千倍实时速率跑通海量随机种子，自动校验双跑确定性与性能基线，并在失败时落盘最小复现 `.replay`。
4. **时光机回溯与 `O(log N)` 失步定位**：`PieTimeMachineAdapter` + `SnapshotTimeline` + `hub replay-diff` 快速定位首个分叉 tick 与 6 层哈希中的精确责任子层。
5. **崩溃黑匣子与最小复现**：`CrashBlackboxRecorder` 在崩溃瞬间原子落盘 `crash-diagnostic.json` 与尾部 `tail.replay`，结合 `hub crash-inspect` 与符号表清单完成离线还原。
6. **发布打包与防篡改验签**：`hub package` 产物与符号分离打包，`hub package-verify` 执行 BLAKE3 完整性验签。

---

## 2. `unbound-engine-hub` 核心 CLI 工作流速查

所有 `unbound-engine-hub` 子命令均支持 `--json` 输出（供 AI Agent 或 CI 流水线无歧义解析），且通过唯一非零退出码区分错误类别。

### 2.1 工程创建与环境体检（`new` / `doctor`）

```bash
# 1. 创建新项目（模板支持 minimal | diorama | swarm，支持 --dry-run 预演）
unbound-engine-hub new ./my-game \
  --name my-game \
  --template diorama \
  --engine-path /path/to/unbound-engine \
  --json

# 2. 工作区或项目全量体检（可显式指定 --project 或 --workspace，以及资产目录与校验模式）
unbound-engine-hub doctor ./my-game \
  --project \
  --assets ./my-game/assets \
  --mode dev \
  --json

# 3. 发布前预检快捷入口（等价于项目级严格体检）
unbound-engine-hub preflight ./my-game \
  --assets ./my-game/assets \
  --mode ship-cook \
  --json
```

### 2.2 资产校验、烘焙与差量审计（`validate` / `cook` / `bundle-*`）

```bash
# 开发态 / 发布态资产校验（接入 AssetBundleValidator）
unbound-engine-hub validate ./assets --mode ship-cook --json

# 离线烘焙确定性 .ubpk 资产包
unbound-engine-hub cook ./assets ./dist/assets.ubpk --json

# 校验 .ubpk 完整性与对比两次烘焙产物差异（CI 门禁可加 --fail-on-changes）
unbound-engine-hub bundle-verify ./dist/assets.ubpk --json
unbound-engine-hub bundle-diff ./dist/prev.ubpk ./dist/assets.ubpk --fail-on-changes --json
```

### 2.3 导航网格离线增量烘焙（`nav-bake` / `nav-verify`）

```bash
# 按分块尺寸增量烘焙 UBNM 导航网格并立即验签
unbound-engine-hub nav-bake \
  --out ./dist/nav \
  --input ./scenes/level01.navcfg \
  --tile-size 64 \
  --verify \
  --json

# 独立校验烘焙目录与清单摘要
unbound-engine-hub nav-verify ./dist/nav --json
```

### 2.4 发布打包与验签（`package` / `package-verify`）

```bash
# 生成发布目录（自动分离调试符号目录并生成 package-manifest.json 与 symbol-bundle-manifest.json）
unbound-engine-hub package \
  --out ./release/v0.1.0 \
  --bin ./target/release/my-game \
  --ubpk ./dist/assets.ubpk \
  --app-name my-game \
  --app-version 0.1.0 \
  --build-id 20261227-main-abc123 \
  --target-triple x86_64-unknown-linux-gnu \
  --symbols-out ./release/v0.1.0-symbols \
  --symbol ./target/release/my-game.debug \
  --json

# 校验发布包文件清单、BLAKE3 摘要与符号匹配（篡改或缺失返回退出码 14）
unbound-engine-hub package-verify ./release/v0.1.0 \
  --symbols-dir ./release/v0.1.0-symbols \
  --json
```

### 2.5 退出码契约速查（AI Agent 自动化判定基准）

| 退出码 | 常量名 | 语义与建议动作 |
| :---: | :--- | :--- |
| `0` | `EXIT_OK` | 成功 |
| `2` | `EXIT_INVALID_ARGS` | CLI 参数非法或非 UTF-8，检查参数拼写 |
| `3` | `EXIT_IO` | 文件/目录读写失败 |
| `4` | `EXIT_VALIDATION_FAILED` | 资产校验失败，读取 JSON `issues` 修复源资产 |
| `5` | `EXIT_DOCTOR_FAILED` | 环境或工作区体检未通过，修复缺失依赖或路径 |
| `6` | `EXIT_SCAFFOLD_FAILED` | 脚手架生成失败（如目标冲突或路径超限） |
| `7` | `EXIT_REPLAY_FAILED` | 回放文件格式损坏或无法读取 |
| `8` | `EXIT_REPLAY_DIVERGED` | 两条回放时间线发生哈希分叉，进入失步定位流程 |
| `9` / `10` | `EXIT_BUNDLE_FAILED` / `EXIT_BUNDLE_CHANGED` | `.ubpk` 校验失败 / 对比发现预期外变更 |
| `11` | `EXIT_STRESS_DETERMINISM_FAILED` | `hub stress` 双跑确定性校验失败，立即检查 `--repro-dir` 落盘的最小复现文件 |
| `12` | `EXIT_STRESS_THRESHOLD_FAILED` | `hub stress check` 触发性能或指标基线回归阈值 |
| `13` | `EXIT_STRESS_EXECUTION_FAILED` | 外部压测执行器异常退出或协议解析失败 |
| `14` / `17` | `EXIT_PACKAGE_TAMPERED` / `EXIT_PACKAGE_FAILED` | 发布包摘要被篡改或打包流程失败 |
| `15` / `16` | `EXIT_NAV_BAKE_FAILED` / `EXIT_NAV_VERIFY_FAILED` | 导航网格烘焙失败或 `UBNM` 清单验签失败 |
| `18` / `19` | `EXIT_CRASH_INSPECT_FAILED` / `EXIT_CRASH_INSPECT_MISMATCH` | 崩溃黑匣子解析失败或二进制/符号摘要不匹配 |

---

## 3. 千倍速无头压测工作流（`hub stress`）

无头纯 CPU 仿真剥离了渲染等待与垂直同步限制，可在单机多核上以远超实时的倍速批量验证数值平衡、长时稳定性与双跑确定性。

### 3.1 多核批量确定性压测与自动复现落盘（`stress run`）

```bash
# 使用内置确定性合成场景，并发跑 100 个种子、每个 3600 tick，开启双跑确定性校验并保存失败复现
unbound-engine-hub stress run \
  --scenario core_synthetic_v1 \
  --seed-range 1000..1100 \
  --ticks 3600 \
  --tick-hz 60 \
  --entities 256 \
  --workers 8 \
  --checkpoint-interval 60 \
  --verify-determinism \
  --repro-dir ./artifacts/stress-repro \
  --out ./artifacts/stress-report.json \
  --json
```

关键特性：
- **种子选择器（三选一）**：`--seeds 1,2,3`、`--seed-range 1000..1100` 或 `--seed-count 50 --base-seed 42`。
- **自定义游戏执行器**：通过 `--runner-cmd <cmd>` 接入业务项目自己的无头压测二进制（遵循 `RUNNER_CONTRACT_VERSION` v1 契约，由 `ExternalCommandRunner` 调度与解析 `parse_contract_v1_outcome`）。
- **确定性报告输出**：在 CI 归档或做报告比对时可附加 `--omit-wall-clock` 剔除墙钟耗时字段。
- **失败自动取证**：一旦 `--verify-determinism` 检测到任意种子双跑哈希分叉，CLI 自动返回退出码 `11`，并在 `--repro-dir` 写入该种子的复现 `.replay` 与诊断元数据（`DumpedReplayRecord`）。

### 3.2 性能吞吐基准与回归门禁（`stress bench` / `stress check`）

```bash
# 1. 采集吞吐与帧耗基线（输出 StressBenchReport）
unbound-engine-hub stress bench \
  --seed-count 16 \
  --ticks 1800 \
  --entities 512 \
  --workers 4 \
  --out ./benchmarks/stress-baseline.json \
  --json

# 2. 在 PR/CI 中对比基线阈值（回归超限返回退出码 12）
unbound-engine-hub stress check \
  --baseline ./benchmarks/stress-baseline.json \
  --seed-count 16 \
  --ticks 1800 \
  --entities 512 \
  --workers 4 \
  --verify-determinism \
  --repro-dir ./artifacts/stress-repro \
  --json
```

---

## 4. 确定性时光机与失步定位工作流

当黄金回放或无头压测出现失步（`EXIT_REPLAY_DIVERGED` / `EXIT_STRESS_DETERMINISM_FAILED`）时，AI Agent 按以下四步闭环快速收敛到精确根因，避免盲目加日志猜测：

### 第一步：`replay-inspect` 与 `replay-diff` 定位首个分叉 Tick 与责任子层

```bash
# 1. 检查回放元数据、种子、tick 范围与头信息
unbound-engine-hub replay-inspect ./repro/actual.replay --json

# 2. 使用 O(log N) 二分策略对比期望回放与实际回放（支持 --window-overlap 比较重叠窗口）
unbound-engine-hub replay-diff \
  ./golden/expected.replay \
  ./repro/actual.replay \
  --strategy binary \
  --json
```

`ReplayDiffReport` 与 `DesyncDiff` 会直接给出：
- `first_divergent_tick`：首个哈希分叉的精确 tick
- `first_divergent_layer`：6 层哈希（`ecs` / `physics` / `nav` / `input` / `rng_clock` / `animation`）中**首个失步子层**
- 若 6 个子层均一致但顶层 `world_hash` 不一致，`WorldHashDiagnostic::has_tampered_world_hash()` 会立即标记数据被篡改

### 第二步：在测试或编辑器中接入 `PieTimeMachineAdapter` 回溯关键帧

在 Rust 诊断测试中，使用 `PieTimeMachineAdapter`（封装 `SnapshotTimeline` + 音频快照字节）周期性录制关键帧并回溯到 `first_divergent_tick - 1`：

```rust
let config = TimelineConfig::new(
    60,                       // keyframe_interval: 每 60 tick 捕获一次完整关键帧
    32,                       // max_keyframes
    32 * 1024 * 1024,         // max_memory_bytes: 32 MiB 内存预算
    EvictionPolicy::RingOldest,
    true,                     // verify_on_restore: 恢复后立即校验 6 层哈希
);
let mut time_machine = PieTimeMachineAdapter::new(1, config)?;

// 步进期间记录每帧哈希并在关键帧自动捕获快照
time_machine.record_tick(tick, &mut participants, Some(&audio_pie))?;

// 定位到失步前一帧（自动回退到最近前置关键帧并确定性快进至目标 tick）
let seek = time_machine.seek_to_tick(first_divergent_tick - 1, &mut driver)?;

// 如需从历史帧修改输入做对比实验，直接分叉接管新时间线分支
let takeover = time_machine.branch_takeover(first_divergent_tick - 1, 2, &mut driver)?;
```

### 第三步：单步对比与根因修复

回溯到 `first_divergent_tick - 1` 后，只针对 `first_divergent_layer` 对应的单一子系统单步推进 1 tick，打印或比对前后状态即可直接锁定根因（常见根因包括：无序集合遍历、未清洗的 `NaN`/`-0.0`、PIE 参与者漏重置、或跨子系统 `FixedUpdate` 顺序违反 `FIXED_UPDATE_CORE_ORDER_CONTRACT`）。

### 第四步：静态确定性审计与回归锁定

修复后执行仓库静态审计与双跑校验，确保不再复发：

```bash
python3 scripts/check_determinism_lints.py --root .
python3 scripts/check_golden_replays.py --root .
```

---

## 5. 崩溃黑匣子与最小复现工作流

面对真机偶发崩溃或长时压测 panic，`unbound-engine` 提供端到端的 **崩溃黑匣子（Crash Blackbox）**，自动保留崩溃前最后 $N$ 帧输入与 6 层哈希，无需人工录屏或复现猜测。

### 5.1 运行时接入 `CrashBlackboxRecorder`

在应用启动时配置 `CrashBlackboxConfig` 并挂载到崩溃运行时（`attach_blackbox_to_crash_runtime` 或 `install_default_game_crash_runtime`）：

```rust
let config = CrashBlackboxConfig {
    enabled: true,
    output_dir: default_game_crash_dir("my-game"),
    max_tail_ticks: 600,          // 环形保留崩溃前最后 600 tick（约 10 秒 @ 60Hz）
    max_bytes: 8 * 1024 * 1024,   // 单次崩溃包体积上限 8 MiB
    build_id: "20261227-main-abc123".to_owned(),
    target_triple: "x86_64-unknown-linux-gnu".to_owned(),
};
config.validate()?;

let recorder = CrashBlackboxRecorder::new(config)?;
// 在每帧固定步边界喂入 tick、输入事件与 LayeredWorldHash
recorder.record_tick_boundary(tick, &tick_inputs, &layered_world_hash, &device_tracker)?;

// 使用 run_guarded 包裹高风险帧步进，或在 panic hook 中自动触发原子落盘
let _ = recorder.run_guarded(|| {
    app.step_fixed_ticks(1);
});
```

崩溃触发后，黑匣子会在 `output_dir/crash-bundle/`（`CRASH_BUNDLE_DIR_NAME`）下原子写出两份核心文件：
- `crash-diagnostic.json`（`CRASH_DIAGNOSTIC_FILE_NAME`，Schema v1）：记录 `build_id`、`target_triple`、当前二进制 BLAKE3 摘要（`compute_current_binary_blake3`）、最后已知 `LayeredWorldHashHex`、活跃输入设备摘要（`InputDeviceSummary`）、回溯帧（`BacktraceFrame`）与符号化指引（`SymbolizationInput`）。
- `tail.replay`（`TAIL_REPLAY_FILE_NAME`）：崩溃前环形窗口内的完整确定性输入序列。

### 5.2 离线检视与符号匹配（`hub crash-inspect`）

研发或 AI Agent 拿到用户或 CI 回传的 `crash-bundle` 目录后，直接运行：

```bash
unbound-engine-hub crash-inspect ./crash-bundle \
  --symbols-dir ./release/v0.1.0-symbols \
  --json
```

`CrashInspectReport` 会自动完成：
1. 校验 `crash-diagnostic.json` Schema 与 `tail.replay` 完整性（含 `CrashTailReplayInspection`）。
2. 比对 `build_id`、`target_triple` 与 `binary_blake3` 是否与 `--symbols-dir` 中的 `symbol-bundle-manifest.json` 匹配（不匹配返回退出码 `19`）。
3. 输出 `SymbolizationGuidance`，给出直接可用的堆栈符号化指引。

### 5.3 从 `tail.replay` 构造最小自动化复现测试

1. 使用 `hub replay-inspect ./crash-bundle/tail.replay --json` 读取起始种子、tick 窗口与触发输入。
2. 在无头测试中加载相同初始场景与 `tail.replay`，先确认在本地稳定复现同一 panic 或哈希分叉。
3. 使用 `PieTimeMachineAdapter` / `hub replay-diff --strategy binary` 缩短前置输入，定位最小触发窗口。
4. 将最小复现用例固化到对应 crate 的集成测试分片中，修复底层根因后再跑全量 `hub stress check` 验证零回归。

---

## 6. AI-First 团队日常自检清单

在提交代码或发起 PR 前，建议 AI Agent 按固定顺序执行以下快速闭环：

1. **边界与卫生**：确认未引入 L1 互依、未在仿真路径引入非确定性原语、未在发布默认特性下泄露 `inspector`。
2. **定向单测与集成测试**：`cargo nextest run --no-tests=fail -p <crate> -E 'test(<module>)'`。
3. **文档链接审计**（若涉及文档）：`python3 scripts/check_docs_links.py --root . --strict-anchors`。
4. **确定性与压测验证**（若涉及仿真/物理/导航/动画/音频）：运行 `hub stress check` 与 `scripts/check_golden_replays.py`。
5. **发布前打包闭环**（若涉及发版）：依次执行 `hub preflight --mode ship-cook` → `hub cook` → `hub package` → `hub package-verify`。
