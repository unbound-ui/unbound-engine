# ADR: 自动化云端 QA 回放农场与夜间失步二分机器人规范

- **状态**：已提议（Proposed）
- **日期**：2026-12-26
- **承接**：北极星路线图 #228（Milestone #12 `E5: 可扩展生态与远期演进`），并承袭 [ADR-0001](./0001-next-gen-architecture-baseline.md) 的确定性仿真基线与四层无环架构边界
- **关联 Spec Issue**：#302（`[Spec][E5-3] 自动化云端 QA 回放农场与夜间失步二分机器人`）
- **代码基线**：`main @ c6ba8d97b3455402094e2fdc948a324b8cccaa52`

---

## 1. 背景与问题陈述

中大型游戏工作室在玩法迭代与引擎升级周期内，普遍面临三类高成本 QA 痛点：

1. **长尾崩溃与数值失步难以在白班 PR CI 中暴露**：PR 门禁受限于单次构建时长，只能覆盖少量烟雾种子；真正导致数值漂移、物理穿透或状态机死锁的边界往往隐藏在数百上千个随机种子 × 多玩法场景的组合空间中。
2. **现场复现成本极高**：即便夜间压测发现了某次崩溃或确定性分叉，若只留下日志或堆栈片段，研发仍需手动拉取对应提交、构造相同场景与输入序列、逐帧排查是 ECS、物理、导航还是随机数时钟先发生漂移。
3. **报警噪音与人工值守负担**：缺乏确定性指纹去重的夜间流水线，会在同一根因连续触发时每晚制造大量重复 Issue，迅速消耗团队注意力。

`unbound-engine` 已经具备确定性无头仿真、分层哈希回放、崩溃黑匣子与自动二分的核心积木，但这些积木目前以独立 CLI / 模块形态分散在 L2 与 L3 层，尚未形成面向游戏工作室的**无人值守云端夜间 QA 回放农场（Cloud QA Replay Farm）与自动失步二分机器人（Nightly Desync Bisect Bot）**。本 ADR 旨在核查现有底座真实能力与缺口，确立可分期拆单施工的架构与接口契约。

---

## 2. 现有底座真实能力与契约核查

在设计云端编排层之前，我们对仓库 `main @ c6ba8d9` 的四个核心模块进行了源码级只读核查，确认真实契约与缺口如下：

### 2.1 `hub stress`（无头确定性压测器）

源码位置：[stress/mod.rs](../../crates/unbound-engine-hub/src/stress/mod.rs)、[stress/contract.rs](../../crates/unbound-engine-hub/src/stress/contract.rs)、[stress/runner.rs](../../crates/unbound-engine-hub/src/stress/runner.rs)、[stress/baseline.rs](../../crates/unbound-engine-hub/src/stress/baseline.rs)，参考手册见 [hub-cli-reference.md](../reference/hub-cli-reference.md)。

- **已有真实能力**：
  - 提供 `stress run`、`stress bench`、`stress check --baseline <file>` 三个子命令；
  - 支持 `--scenario <name>`、`--seeds <csv> | --seed-range <a..b|a..=b> | --seed-count <n>`（单批硬上限 `MAX_SEED_COUNT = 4096`）、`--base-seed`、`--ticks`（默认 `run=300`、`bench=1200`）、`--tick-hz`（默认 `60`）、`--entities`（默认 `64`）、`--workers`、`--checkpoint-interval`（默认 `60`）；
  - 支持 `--verify-determinism`（同一种子执行两遍并比对 `final_layered_hash`、`survived_ticks`、`won`、`assertion_failed`）与 `--repro-dir <dir>`（按 `seed_{seed:016x}_{reason}.replay` 落盘，其中 `reason ∈ {"desync", "assertion", "baseline_desync"}`）；
  - 所有种子经 `BTreeSet<u64>` 去重并升序排列，产出字节级确定性的 `matrix_hash`：`BLAKE3("unbound-engine-hub:stress-matrix:v1" || scenario || ticks || tick_hz || (seed || final_world_hash_bytes)*)`；报告与基线 Schema 均为 `v1`；
  - 外部进程协议 `ExternalCommandRunner`（`RUNNER_CONTRACT_VERSION = 1`）：向子进程传入 `--contract-version 1 --scenario <name> --seed <u64> --ticks <u64> --tick-hz <u32> --entities <usize>`，从 stdout 解析单行 JSON。
- **实测缺口**：
  1. **单场景限制**：一次 `hub stress` 仅接受单个 `--scenario`，缺少跨多场景、多基线、可分片归并的矩阵清单协议。
  2. **外部 Runner 录制不完整**：`parse_contract_v1_outcome` 在 `record_replay = true` 时仅合成包含头与最终哈希的最小 `ReplayFile`，未从外部进程回传完整输入帧与周期检查点。
  3. **崩溃即中断整批**：外部进程若发生 panic / 非零退出 / 信号终止，当前直接返回 `RUNNER_FAILED` 并中止剩余种子，无法完成「隔离采样 + 继续跑完矩阵」。

### 2.2 `crash_blackbox` 与 `hub crash-inspect`（崩溃黑匣子与离线校验）

源码位置：[crash_blackbox.rs](../../crates/unbound-engine/src/crash_blackbox.rs)、[crash_inspect.rs](../../crates/unbound-engine-hub/src/crash_inspect.rs)。

- **已有真实能力**：
  - `CrashBlackboxRecorder` 内置 panic-safe `AtomicBool` 重入守卫与非阻塞 `Mutex::try_lock()`，在每个 tick 边界通过 `record_tick_boundary` 写入 `ReplayTailWindow`；支持 `run_guarded`（`catch_unwind`）与 `attach_blackbox_to_crash_runtime`；
  - 崩溃触发时以原子落盘（`.tmp -> flush + sync_all -> rename`）输出目录 `<output_dir>/crash-bundle/<seq>-tick-<last_tick>/`，包含 `crash-diagnostic.json`（`CRASH_DIAGNOSTIC_SCHEMA_VERSION = 1`）与 `tail.replay`；
  - `crash-diagnostic.json` 记录 `panic_summary`、`build_id`、`target_triple`、`last_tick`、6 层 `layered_world_hash`、`active_scene`、`input_devices`、`tail_replay` 完整性元数据（含 `anchor_tick`、`dropped_frames`、`blake3`）以及 `symbolization_input`（含 `binary_blake3` 与逐帧 `module_base_addr` / `relative_offset`）；
  - `hub crash-inspect <crash_bundle_dir> [--symbols-dir <dir>] [--json]` 负责校验诊断 JSON、`tail.replay` 哈希/解码以及可选 `symbol-bundle-manifest.json` 三元组 `(build_id, binary_blake3, target_triple)`，并直接生成 `llvm-symbolizer` / `addr2line` / `atos` 符号化命令与 `replay-inspect` / `replay-diff --window-overlap` 复现命令。
- **实测缺口**：
  - 尚未通过 Runner Contract 接入 `hub stress` 矩阵，云端压测无法自动将崩溃样本目录绑定到对应 `(scenario, seed)` 并触发批量离线校验。

### 2.3 `.replay` v2 与 `hub replay-diff`（静态分层哈希比对）

源码位置：[crates/unbound-engine-hub/src/lib.rs](../../crates/unbound-engine-hub/src/lib.rs)，操作指引见 [headless-replay-bisect.md](../cookbook/headless-replay-bisect.md)。

- **已有真实能力**：
  - `.replay` v2 魔数为 `UBRPLY01`，支持稀疏增量帧、周期检查点与 6 层 `LayeredWorldHash`（`HashLayer::ALL = [Ecs, Physics, Nav, Input, RngClock, Animation]`）；
  - `hub replay-inspect <file.replay> [--json]` 与 `hub replay-diff <expected> <actual> [--strategy binary|linear] [--window-overlap] [--json]` 支持单文件或目录级批量比对，失步时返回退出码 `8`（`EXIT_REPLAY_DIVERGED`），并给出 `first_divergent_tick`、`last_matched_tick` 与 `layered_diff.{first_divergent_layer, divergent_mask, divergent_layers, matching_layers}`。
- **实测缺口**：
  - `hub replay-diff` 属于零仿真静态比对：若两条录制仅在检查点（如每 60 tick）落盘哈希，无法在不重新驱动仿真的前提下将首失步帧收窄到检查点之间的精确单帧 `T*`，也无法输出实体级 Top-5 diff。

### 2.4 `ReplayBisector`（真仿真失步二分与最小复现切片）

源码位置：[crates/unbound-engine-inspector/src/bisect.rs](../../crates/unbound-engine-inspector/src/bisect.rs)。

- **已有真实能力**：
  - 提供 `ReplayBisector::try_bisect_against_checkpoints`（`O(log K)` 粗定位）与 `ReplayBisector::try_bisect_tick_range`（`O(log N)` 精定位到精确帧 `T*`）；
  - 输出 `DivergenceReport`（包含 `first_divergent_tick`、`first_divergent_subsystem`、`replay_evaluations`、`divergent_layers`、`input_window` `[T*-5, T*]` 与上限 `MAX_TOP_ENTITY_DIFFS = 5` 的实体 diff），原生支持 `.to_markdown()` / `.to_json()` / `.to_ron()`；
  - 提供 `DivergenceReport::repro_window()`（`DEFAULT_REPRO_PRE_TICKS = 60`、`DEFAULT_REPRO_POST_TICKS = 10`，即 `[T*-60, T*+10]`）与 `export_minimal_repro_slice` -> `MinimalReproSlice`（`REPRO_SLICE_SCHEMA_VERSION = 1`，带 BLAKE3 `slice_digest`，内置 `verify_integrity()` 与 `verify_replay()` 自检）。
- **实测缺口（架构边界约束）**：
  - `ReplayBisector` 位于 L2 `unbound-engine-inspector`（通过 `debug-overlay` / `editor` feature 接入 `unbound-engine`），而 L3 `unbound-engine-hub` 当前仅依赖 `unbound-engine-core`、`unbound-engine-input`、`unbound-engine-assets`、`unbound-engine-nav`，**严禁**为调用二分器而把渲染/UI/编辑器重依赖引入 `unbound-engine-hub`。

---

## 3. 架构决策

### 决策 1：多场景 × 多种子矩阵清单与确定性分片（`hub qa-farm`）

引入显式、Fail-Fast 校验的声明式矩阵清单 `qa-farm-manifest.ron`（`schema_version = 1`），由新增子命令 `hub qa-farm` 统一编排与归并：

```ron
QaFarmManifest(
    schema_version: 1,
    farm_id: "nightly-core-matrix",
    default_tick_hz: 60,
    default_checkpoint_interval: 60,
    per_seed_timeout_secs: 120,
    max_repro_artifacts_per_scenario: 16,
    scenarios: [
        ScenarioMatrixEntry(
            name: "combat_wave_dense",
            runner_cmd: "./target/release/game-headless-runner",
            runner_extra_args: ["--mode", "combat"],
            seed_range: (0, 256),
            ticks: 3600,
            entities: 512,
            verify_determinism: true,
            baseline_path: Some("qa/baselines/combat_wave_dense.json"),
        ),
    ],
)
```

- **确定性分片算法**：将所有 `ScenarioMatrixEntry` 展开为有序任务列表 `tasks`，按 `(scenario_name, seed)` 字典序排序（使用 `BTreeMap`/`BTreeSet`，严禁 `HashMap`），在 `--shard <k>/<n>`（`0 <= k < n`）模式下采用固定步长 `index % n == k` 分配，保证各 CI Worker 负载均衡且跨分片零重叠、零遗漏。
- **确定性归并**：`hub qa-farm merge --inputs <shard_dir...>` 校验全部 `n` 个分片完整到齐且 `manifest_blake3` 一致，合并输出 `farm-report.json` 并计算全局 `farm_matrix_hash`（`BLAKE3("unbound-engine-hub:qa-farm-matrix:v1" || manifest_blake3 || (scenario || matrix_hash)*)`）。`1/1` 单机执行与 `n` 分片归并后的 `farm_matrix_hash` 必须字节级一致。
- **Fail-Fast 校验**：空场景列表、重复场景名、单场景种子数超过 `MAX_SEED_COUNT`、`k >= n` 或 `n == 0`、缺失必需基线文件等均在启动前立即拒绝，返回专用退出码。

### 决策 2：Runner Contract v2 与单种子崩溃容错采集

为弥补 `RUNNER_CONTRACT_VERSION = 1` 无法回传完整 `.replay` 与崩溃黑匣子且遇错即停的缺口，扩展 `ExternalCommandRunner` 支持 `RUNNER_CONTRACT_VERSION = 2`（完全向后兼容 v1）：

1. **新增 CLI 透传参数**：
   - `--contract-version 2`
   - `--replay-out <path>`：外部无头游戏进程在确定性校验或异常路径下将真实 `.replay`（含输入帧与周期检查点）原子写入该路径；
   - `--crash-dir <dir>`：绑定给游戏进程的 `CrashBlackboxConfig.output_dir`，发生 panic 时自动落盘 `crash-bundle/<seq>-tick-<last_tick>/{crash-diagnostic.json, tail.replay}`。
2. **故障隔离与继续执行**：
   - 当某个种子发生非零退出、被信号终止（如 SIGSEGV/SIGABRT）或超出 `per_seed_timeout_secs` 时，`hub qa-farm` **不中止**同分片其余种子，而是将该种子标记为 `SeedExecutionStatus::{Crashed, TimedOut, AssertionFailed, Desynced}`；
   - 随后立即扫描 `--crash-dir` 与 `--replay-out`，对命中崩溃的样本自动调用 `hub crash-inspect`（若配置了 `--symbols-dir` 则同步执行三元组校验并生成符号化命令），对失步样本自动调用 `hub replay-diff --window-overlap` 完成初步分层归因。
3. **存储上限护栏**：每个场景通过 `max_repro_artifacts_per_scenario` 限制保留的原始样本数量（优先保留按 `(kind, first_divergent_layer)` 去重后的首例样本），防止极端回归撑爆 CI 磁盘或 Artifact 配额。

### 决策 3：严守四层无环边界的自动 `ReplayBisector` 流水线

针对 `unbound-engine-hub`（L3）不能反向引入渲染/编辑器重依赖的架构红线，云端自动二分采用**「L3 零仿真初筛 + 无头二分执行器回调」两阶段流水线**：

```text
[Phase 1: 分片压测 (hub qa-farm run)]
   │  产出: shard-report.json + crash-bundle/ + diverged.replay + baseline.replay
   ▼
[Phase 2: 汇总与初筛 (hub qa-farm merge)]
   ├─ 崩溃样本 ──► hub crash-inspect (--symbols-dir) ──► crash-triage.json
   └─ 失步样本 ──► hub replay-diff --window-overlap  ──► 粗粒度分层掩码 + 候选失步区间
                        │
                        ▼
[Phase 3: 无头精确定位 (qa-bisect 驱动 ReplayBisector)]
   │  1. O(log K) try_bisect_against_checkpoints -> 定位失步检查点区间
   │  2. O(log N) try_bisect_tick_range          -> 锁定精确首帧 T* 与 HashLayer
   │  3. export_minimal_repro_slice([T*-60, T*+10])
   │  4. verify_integrity() + verify_replay()    -> 确认最小切片 100% 可独立复现
   │  5. 输出 bisect-report.json / bisect-report.md（含 [T*-5, T*] 输入窗与 Top-5 实体 diff）
   ▼
[Phase 4: 指纹去重与 Issue 归档 (scripts/qa_farm_triage.py)]
```

- **crate 边界解耦方式**：
  - `unbound-engine-hub` 保持现有轻量依赖（`core` / `input` / `assets` / `nav`），**不依赖** `unbound-engine-inspector` 或任何渲染/窗口 crate；
  - `ReplayBisector` 作为纯无头库（不开启 `debug-overlay` / `editor` 渲染特性）供游戏侧无头 Runner 二进制或独立轻量 `unbound-engine-qa-bisect` 桥接器直接链接调用；`hub qa-farm` 通过标准化子进程契约（`--bisect-cmd <bin>`）触发二分并消费其产出的 `bisect-report.json` 与 `MinimalReproSlice`，既满足游戏工作室自定义业务场景的仿真回放，又 100% 满足 `scripts/check_crate_boundaries.py`。
- **最小样本强制自检**：任何自动导出的 `MinimalReproSlice` 必须通过 `verify_integrity()`（BLAKE3 `slice_digest`）与 `verify_replay()` 双重验证才允许标记为 `verified_repro = true` 并上传至 Issue；若自检失败（例如非确定性外部依赖导致偶现漂移），则在报告中显式标注 `flaky_or_unverified = true`，避免误导研发。

### 决策 4：CLI 退出码规范

[crates/unbound-engine-hub/src/lib.rs](../../crates/unbound-engine-hub/src/lib.rs) 已占用 `0` 与 `2..=19`（共 19 个退出码）。为避免与既有 CLI 冲突，QA 农场相关子命令统一分配连续新段 `20..=22`：

| 退出码 | 常量名 | 语义 |
| --- | --- | --- |
| `20` | `EXIT_QA_FARM_MATRIX_FAILED` | 矩阵执行完毕，但存在至少 1 条崩溃、超时、断言失败或失步样本 |
| `21` | `EXIT_QA_FARM_BISECT_FAILED` | 二分驱动器执行失败或最小复现切片完整性/复现自检失败 |
| `22` | `EXIT_QA_FARM_CONFIG_INVALID` | `QaFarmManifest`、分片参数或基线路径校验失败（Fail-Fast） |

### 决策 5：夜间无人值守 CI 工作流与确定性指纹去重机器人

参考仓内已有定时巡检范式 [scheduled-full-sweep.yml](../../.github/workflows/scheduled-full-sweep.yml)，新增 `.github/workflows/nightly-qa-replay-farm.yml` 与归档脚本 `scripts/qa_farm_triage.py`：

1. **触发与防空转**：
   - `schedule`（例如每日 UTC 18:00 / 北京时间 02:00）+ `workflow_dispatch`（支持手动指定 `manifest`、分片数 `shards` 与 `dry_run`）；
   - 复用仓库水位线机制：若 `main` HEAD 与上次夜间 QA 全绿记录一致且非手动触发，则快速跳过，避免无效算力消耗。
2. **分片矩阵与容错**：
   - `strategy.fail-fast: false`，并行拉起 `0..N` 分片，每个分片设置硬超时（如 `timeout-minutes: 45`）并上传分片报告与最小样本 Artifact（保留 14 天）；
   - `merge-and-bisect` 汇总任务使用 `if: always()` 执行归并、二分与去重归档。
3. **确定性故障指纹（防夜间刷屏）**：
   - 崩溃类指纹：`blake3("qa-farm-fp:v1:crash" || scenario || active_scene || normalized_panic_summary || top_3_relative_offsets)`
   - 失步类指纹：`blake3("qa-farm-fp:v1:desync" || scenario || first_divergent_subsystem || divergent_layer_mask)`
   - 归档脚本在创建前先检索带有 `qa:nightly-crash` 或 `qa:nightly-desync` 标签的 open Issue，匹配正文隐藏标记 `<!-- qa-farm-fingerprint: <hex16> -->`：
     - **未命中**：新建 Issue，包含故障摘要、首帧 `T*` 与失步层级、`[T*-5, T*]` 输入窗、Top-5 实体 diff、`MinimalReproSlice` / `crash-bundle` 下载链接与一键本地复现命令（`hub replay-diff` / `hub crash-inspect`）；
     - **已命中**：不新建 Issue，仅在现有 Issue 下追加一条紧凑评论，更新累计命中次数、最新复现 Commit SHA、新增命中种子与最新 Artifact 链接。
4. **单晚预算护栏**：单次运行硬限制最多新建 `5` 条 Issue（超出部分合并写入当晚汇总评论），确保大面积破坏性提交不会触发 GitHub API 限流或消息轰炸。

---

## 4. 备选方案与否决理由

| 备选方案 | 否决理由 |
| --- | --- |
| **A. 将 `unbound-engine-inspector` 直接加入 `unbound-engine-hub` 依赖树，在 `hub` 进程内直接运行游戏仿真与 `ReplayBisector`** | 违反四层无环架构与轻量 CLI 原则：`hub` 需保持极速编译与零渲染/UI 传递依赖；且不同游戏工作室拥有各自独立的玩法 ECS 系统与资产，引擎通用 `hub` 二进制无法静态链接外部游戏逻辑，必须通过外部 Runner 契约解耦。 |
| **B. 夜间发现失步时，每个失败种子直接开一条新 Issue** | 同一处物理或导航回归往往在数百个随机种子上同时失步，无指纹去重会瞬间刷屏数百条重复 Issue，导致 QA 机器人被团队屏蔽。 |
| **C. 直接在 CI 中跑带渲染窗口（GPU / SwiftShader）的夜间压测** | 显著增加云端运行成本、引入图形驱动非确定性干扰，且无法发挥 `hub stress` 与 `ReplayBisector` 纯无头 CPU 高吞吐确定性仿真的核心优势。 |

---

## 5. 影响与约束

- **零破坏性变更**：既有 `hub stress`（v1）、`hub crash-inspect`、`hub replay-inspect`、`hub replay-diff` 的命令参数、JSON Schema 与退出码 `0..=19` 保持 100% 向后兼容；`.replay` v2 魔数 `UBRPLY01` 不变。
- **确定性铁律**：所有新增清单解析、分片调度、归并报告与指纹计算路径严禁使用 `HashMap` / `HashSet`，统一采用 `BTreeMap` / `BTreeSet` 与显式大端/固定字节序编码，确保跨平台、跨分片结果字节级一致。
- **数据最小化与隐私**：云端上传的 `crash-diagnostic.json` 与 `bisect-report.md` 仅包含构建元数据、相对偏移、输入序列与世界哈希，严禁携带环境变量、机器用户名或绝对宿主机路径（沿用 `--remap-path-prefix` 实践）。

---

## 6. 分阶段演进与可拆单施工边界

本 ADR 对应的全部工程落地已拆解为 Spec Issue #302 中的 4 条文件围栏互不重叠的 Tracer-Bullet 实施子单：

1. **T1 — Runner Contract v2 与单种子崩溃容错采集**：扩展 `crates/unbound-engine-hub/src/stress/{contract,runner,mod}.rs`，落地 `--replay-out` / `--crash-dir` 与单种子崩溃隔离。
2. **T2 — 多场景矩阵清单、分片归并器与 `hub qa-farm` CLI**：新增 `crates/unbound-engine-hub/src/qa_farm/**` 与退出码 `20..=22`，实现确定性分片、归并及与 `crash-inspect` / `replay-diff` 的串联。
3. **T3 — 无头 `ReplayBisector` 自动化桥接与最小复现切片闭环**：打通 `O(log K) + O(log N)` 自动二分、`MinimalReproSlice` 双重自检（`verify_integrity` + `verify_replay`）及机读/人读报告导出。
4. **T4 — 夜间无人值守云端工作流与指纹去重提 Issue 机器人**：落地 `.github/workflows/nightly-qa-replay-farm.yml` 与 `scripts/qa_farm_triage.py`，补齐水位线、指纹去重与单晚新建上限护栏。
