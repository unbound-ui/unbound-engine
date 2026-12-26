# CI、确定性静态审计与故障排查指南

> 本指南面向 `unbound-engine` 贡献者与维护者，系统整理 **确定性静态审计违例修复清单**、**黄金回放（`diorama_golden.replay` / `swarm_golden.replay`）哈希漂移定位流程**、**PIE 退出残留排查** 以及 **GitHub Actions `adhoc.yml` 高频远程诊断命令**。
>
> 全部规则名、CLI 选项与工作流参数均直接对照 `scripts/check_determinism_lints.py`、`scripts/check_golden_replays.py`、`scripts/check_docs_links.py` 及 `.github/workflows/adhoc.yml`。基础架构原理请参阅 [确定性仿真、分层哈希与黄金回放指南](./determinism-and-golden-replays.md) 与 [确定性与分层哈希规范](../architecture/determinism-and-hash-layers.md)。

---

## 1. 确定性静态审计违例修复清单

`scripts/check_determinism_lints.py` 扫描 `crates/*/src/**/*.rs` 下的全部生产源码（自动剥离注释与字符串字面量，并跳过 `tests` / `examples` / `benches` 目录与 `#[cfg(test)]` 块），同时识别单行引用与多行分组导入（如 `use std::collections::{BTreeMap, HashMap};`）。

### 1.1 六类阻断规则与标准修复方案

| 规则 ID (`rule`) | 拦截原语 | 破坏确定性的根因 | 标准替代方案 |
| :--- | :--- | :--- | :--- |
| `std_hashmap` | `std::collections::HashMap`（含 `hash_map::HashMap` 与分组导入） | 默认 `RandomState` 每次进程启动随机化哈希种子，导致遍历顺序不可复现 | 改用 `std::collections::BTreeMap` 或排序后的 `Vec<(K, V)>` |
| `std_hashset` | `std::collections::HashSet`（含 `hash_set::HashSet` 与分组导入） | 同上，迭代顺序跨进程/跨平台漂移 | 改用 `std::collections::BTreeSet` 或排序去重 `Vec<T>` |
| `instant_now` | `Instant::now()` / `std::time::Instant::now()` | 依赖宿主墙钟与 OS 调度抖动，破坏固定步长可重放性 | 仿真逻辑读 `TimeContext`（`tick` / `fixed_dt`）；防抖与重试改用逻辑毫秒 `u64`；性能采样在循环外测得后由 `SimPerfRecorder::record_sample_us(us)` 注入 |
| `system_time_now` | `SystemTime::now()` / `std::time::SystemTime::now()` | 受系统校时、时区与 NTP 回拨影响 | 持久化时间戳或版本元数据改由宿主层显式传入，仿真层仅消费逻辑 Tick |
| `rand_thread_rng` | `thread_rng()` / `rand::thread_rng()` | 依赖操作系统熵源，无法由种子复现 | 统一消费 `unbound_engine_core::DeterministicRng`（无全局状态 XorShift64*） |
| `rand_random` | `rand::random::<T>()` / `rand::random()` | 隐式调用线程本地非确定性 RNG | 同上，通过显式传入 `&mut DeterministicRng` 采样 |

### 1.2 三层白名单与谨慎豁免规范

脚本按以下顺序判定豁免（命中的条目计入 `allowlisted`，不阻断门禁，但仍记录在 `--json` 报告中供审计）：

1. **路径前缀白名单（`DEFAULT_ALLOW_PATH_PREFIXES`）**：当前仅豁免宿主 CLI 工具 `crates/unbound-engine-hub/` 与开发期文件热重载监听模块 `crates/unbound-engine-assets/src/reload.rs`（可通过 `--allow-path <prefix>` 临时追加，或用 `--no-default-allowlist` 严格全量扫描）。
2. **定点外部 API 适配白名单（`DEFAULT_SCOPED_ALLOWLIST`）**：精确匹配 `(rel_path, rule, snippet_substring)`，例如 `crates/unbound-engine-nav/src/navmesh.rs` 中适配 `landmass::Archipelago::find_path` 所需的空 `HashMap` 参数（不迭代）。
3. **行内显式豁免注释**：仅当第三方库签名硬性要求且**绝不参与确定性状态迭代或哈希**时，可在同行尾部或紧邻上一行注释添加：

```rust
// determinism-allow: third-party API requires &HashMap; passed empty and never iterated
let empty_overrides = std::collections::HashMap::new();
```

> **红线**：严禁对任何会进入 `World`、事件总线、`state_hash()` 或仿真决策分支的 `HashMap` / `Instant::now()` 添加 `determinism-allow` 掩盖违例。

---

## 2. 黄金回放哈希漂移定位流程

仓库内两份核心黄金回放夹具位于：

- `crates/unbound-engine/fixtures/diorama_golden.replay`
- `crates/unbound-engine/fixtures/swarm_golden.replay`

### 2.1 第 1 步：先排查文件完整性与引用错误（`check_golden_replays.py`）

当 CI 报黄金回放审计失败时，先区分是**二进制文件/路径损坏**还是**仿真逻辑哈希漂移**。运行 `python3 scripts/check_golden_replays.py --strict --json`，对照以下规则快速定性：

| 规则 ID (`rule`) | 含义与触发条件 | 修复方式 |
| :--- | :--- | :--- |
| `empty_replay_file` | `.replay` 文件为 0 字节 | 检查是否被异常截断或未正确提交，从 `main` 恢复或按规范重录 |
| `truncated_replay_header` | 文件小于最小头尾长度（18 字节：`8B magic + 2B version + 8B checksum`） | 同上，恢复完整二进制夹具 |
| `invalid_replay_magic` | 前 8 字节不等于 `UBRPLY01` | 确认未误写入文本/JSON/Git LFS 指针文件 |
| `unsupported_replay_version` | 格式版本不在 `{1, 2}` 内 | 检查 `crates/unbound-engine-input/src/replay.rs` 版本契约 |
| `legacy_replay_version` | `--strict` 模式下发现旧版 v1（要求 v2） | 使用最新无头切片重录为 v2 格式 |
| `replay_checksum_mismatch` | 尾部 64-bit FNV-1a 校验和与载荷不符 | 文件被手工修改或传输损坏，禁止手动改字节 |
| `corrupt_replay_header` | 头部的 `seed` / `engine_version` / `map_id` / `tick_hz` / `final_tick` 解码提前遇到 EOF | 恢复或重录有效 `.replay` 文件 |
| `broken_replay_reference` | 文档、测试或示例中引用的 `.replay` 路径或 `*_golden.replay` 文件名在仓库中不存在 | 修正错误路径（临时输出路径应放 `target/` 下，或文档围栏示例使用 `./` 相对前缀） |
| `no_replay_files_found` | `--strict` 模式下未发现任何 `.replay` 文件 | 确认工作目录与 `fixtures/` 夹具未被误删 |

### 2.2 第 2 步：定位仿真逻辑哈希漂移（6 子层归因 + `O(log N)` 二分）

若 `check_golden_replays.py` 通过，但 `m2-dual-genre-slices`（`diorama_slice` / `swarm_slice` 的 `--verify-golden`）失败，按以下四步闭环定位：

1. **查看回放元数据与 6 子层终态哈希**：通过 `unbound-engine-hub replay-inspect`（参阅 [Hub CLI 参考手册](../reference/hub-cli-reference.md)）读取黄金文件头信息、检查点间隔与终态 `LayeredWorldHash`；若已有候选 `.replay`，直接运行 `replay-diff` 对比。
2. **用 `LayeredWorldHash::diagnose_against` 缩小到单个子系统**：
   - 检查 `has_tampered_world_hash()` 排除子层更新后遗漏重算顶层 `world_hash`；
   - 查看 `first_divergent` 与 6-bit `divergent_mask`（`0x01` ECS、`0x02` Physics、`0x04` Nav、`0x08` Input、`0x10` RngClock、`0x20` Animation），第一时间锁定最先漂移的 crate。
3. **用 `ReplayBisector` 锁定首帧失步 Tick `T*`**：
   - 先调用 `ReplayBisector::bisect_against_checkpoints` 在 `O(log N)` 次探针内锁定检查点区间 `[prev_clean_tick, divergent_tick]`；
   - 再调用 `ReplayBisector::bisect_tick_range` 精确找到首个分叉 Tick `T*`，并用 `ReplayFile::slice_repro_window` 导出最小复现窗口（完整代码范式见 [无头回放录制与 `O(log N)` 分叉二分排查](../cookbook/headless-replay-bisect.md)）。
4. **判断是否需要更新黄金夹具**：
   - **非预期漂移（Bug）**：检查对应子层是否引入浮点非规范化（漏用 `Blake3Hasher::write_f32` / `canonical_f32_bits`）、事件消费顺序变化、`order` 变更或隐式状态未复位；修复代码直至 `--verify-golden` 恢复通过。
   - **有意仿真语义演进**：仅在 PR 明确变更玩法/物理/导航规则并经评审确认后，才在受控环境中通过 `--write-golden`（`diorama_slice`）或 `--record-golden`（`swarm_slice`）同步更新夹具，并在 PR 描述中说明差异原因。

---

## 3. PIE 退出残留排查清单

PIE 退出采用 **先 `reset_pie_state()`、再 `restore_pie_snapshot()`、最后逐项比对 `state_hash()`** 的零残留协议。当 `PieExitReport::is_zero_leak()` 返回 `false` 或 `EnginePieParticipants::all_transient_states_clean()` 失败时，按表排查：

| 诊断信号 | 常见根因 | 排查与修复动作 |
| :--- | :--- | :--- |
| `leaked_participants` 含 `"<name>"`（纯名称） | 退出后的 `state_hash()` 与进 PIE 前不一致 | 检查该参与者的 `reset_pie_state()` 是否遗漏清空运行期瞬态队列/缓冲，`restore_pie_snapshot()` 是否遗漏还原配置或计数字段 |
| `leaked_participants` 含 `"<name>:missing_on_exit"` | 进入 PIE 时传入了该参与者，退出时遗漏 | 将组装 `&mut [&mut dyn PieParticipant]` 的逻辑抽成单一辅助函数供 `enter` / `exit` 共用 |
| `leaked_participants` 含 `"<name>:order_mismatch(...)"` | `enter` 与 `exit` 参与者切片顺序不一致 | 固定数组/结构体字段顺序，禁止用无序集合拼接参与者 |
| `undo_stack_unpolluted == false` | 试玩期间向编辑态 Undo 栈写入了命令 | 确保 `PieState::Playing` 期间旁路或禁用编辑态 Undo 记录 |
| `core_events` / `core_event_bus` 哈希漂移 | 试玩期事件未清空、背压遥测未归零，或临时注册的新通道未裁剪 | 确认 `EventRegistry` / `EventBus` 已接入 `PieParticipant`，退出时调用 `EngineApp::reset_pie_transient_state()` 并对所有业务侧 `EventReaderCursor` 执行 `cursor.reset()` |
| `animation_event_track` / `animation_event_trigger_cursor` 哈希漂移 | 试玩期向轨道追加了临时事件，或游标 `last_fired` / `wrap_count` / 边界标记未还原 | 将轨道与游标纳入 `PieParticipant` 列表，或统一通过 `AnimationPieParticipant` 管理 |
| mid-PIE `panic!` 后系统消失 | 自定义调度包装绕过了 `EngineApp::run_stage` | 统一通过 `EngineApp::step_frame` / `step_fixed_ticks` 与 `PieSession::step_play_guarded` 推进（`StageRestoreGuard` 保证栈展开归还阶段系统） |

完整自定义参与者接入与回归测试模板请参阅 [自定义 `PieParticipant` 接入实战](../cookbook/custom-pie-participant.md) 与 [ECS 事件与动画曲线实战](../cookbook/ecs-events-and-animation-curves.md)。

---

## 4. `adhoc.yml` 常用远程诊断命令

仓库提供 `.github/workflows/adhoc.yml`（工作流名：`临时命令运行`），使用独立并发组 `adhoc-${{ github.run_id }}`（`cancel-in-progress: false`），只读复用主干缓存且绝不打断常规 PR CI（`gate.yml` / `ci.yml`）。

### 4.1 工作流输入参数速查

| 参数 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `cmd`（必填） | — | 待执行的命令（经 `env: ADHOC_CMD` 传递，避免表达式注入） |
| `runner` | `ubuntu-24.04` | GitHub-hosted Runner 标签（如 `ubuntu-24.04`、`windows-latest`） |
| `setup_rust` | `auto` | 是否准备 Rust 工具链与只读缓存（纯 Python 脚本检查可传 `false` 显著提速） |
| `rust_toolchain` | `""` | 留空自动解析 `rust-toolchain.toml` |
| `extra_apt_packages` | `libudev-dev` | Linux Runner 额外安装的 apt 包（空格分隔） |
| `upload_paths` | `""` | 可选：需回传产物的仓库相对路径（逗号分隔，保留 1 天） |
| `timeout_minutes` | `20` | 单次运行超时分钟数 |

### 4.2 高频诊断命令模板

以下命令均以目标分支 `<branch>` 为例（请替换为你的实际分支名）：

```bash
# 1. 文档相对路径与标题锚点审计（纯 Python，可关闭 Rust 准备加速）
gh workflow run adhoc.yml --ref <branch> \
  -f setup_rust=false \
  -f cmd="python3 scripts/check_docs_links.py --json"

# 2. 确定性静态审计（扫描 HashMap/HashSet/Instant::now/SystemTime::now/rand）
gh workflow run adhoc.yml --ref <branch> \
  -f setup_rust=false \
  -f cmd="python3 scripts/check_determinism_lints.py --json"

# 3. 黄金 .replay 完整性与引用严格审计（强制要求 v2 与 FNV-1a 校验和）
gh workflow run adhoc.yml --ref <branch> \
  -f setup_rust=false \
  -f cmd="python3 scripts/check_golden_replays.py --strict --json"

# 4. Crate 边界、黄金范例准入与 CI 工作流静态卫生审计
gh workflow run adhoc.yml --ref <branch> \
  -f setup_rust=false \
  -f cmd="python3 scripts/check_crate_boundaries.py --json && python3 scripts/check_examples_gate.py --json && python3 scripts/check_ci_workflows.py --json"

# 5. 定向运行核心事件与动画模块单测（复用主干 Rust 只读缓存）
gh workflow run adhoc.yml --ref <branch> \
  -f cmd="cargo test -p unbound-engine-core events && cargo test -p unbound-engine-animation event_track curve"

# 6. 复现双切片黄金回放 + P95 预算 + 关键帧校验
gh workflow run adhoc.yml --ref <branch> \
  -f cmd="cargo run -p unbound-engine --features editor --example diorama_slice -- --headless --ticks 360 --verify-golden --perf-check --keyframe-check"

# 7. 在 Windows Runner 上验证跨平台确定性一致性
gh workflow run adhoc.yml --ref <branch> \
  -f runner=windows-latest \
  -f cmd="cargo run -p unbound-engine --example swarm_slice -- --headless --ticks 360 --verify-golden"
```

### 4.3 轮询状态与拉取失败日志

触发后建议以 **45–60 秒** 间隔轮询运行状态，避免高频调用触发 API 限流：

```bash
# 查看目标分支最近一次 adhoc.yml 运行 ID 与结论
gh run list --workflow=adhoc.yml --branch <branch> --limit 5

# 查看指定 Run 的完整日志或仅看失败步骤日志
gh run view <run_id> --log
gh run view <run_id> --log-failed
```

## 5. 黄金范例准入与三层仓库边界门禁（`check_examples_gate.py`）

`scripts/check_examples_gate.py` 在 PR 规划与 M3 门禁阶段自动运行，用于守卫主仓黄金范例数量、零重型二进制美术资产与 CI 冒烟覆盖率。常见规则码与修复方式如下：

| 规则码 | 触发原因 | 修复方式 |
| :--- | :--- | :--- |
| `golden_examples_max_count` | 主仓范例总数超过硬上限（10 个，目标 5–10 个） | 将持续演进的完整 Demo 迁出至独立 Demo 仓库（一项目一仓），主仓仅保留精简黄金范例。 |
| `example_outside_facade_crate` | 在仓库根目录 `examples/` 或非 `crates/unbound-engine/examples/` 下新增示例 | 将轻量黄金范例统一收纳至 `crates/unbound-engine/examples/`。 |
| `forbidden_binary_art_asset` | 主仓检出贴图/3D 模型/音频/字体/`.ubpk` 等重型二进制美术资产 | 移除二进制资产并改由程序化占位数据生成，大体积共享资产统一归口独立共享资源仓。 |
| `oversized_example_file` | 单个范例文件体积超过 `256 KiB` | 拆离或精简嵌入数据，保持黄金范例极轻量。 |
| `ci_missing_examples_compile_gate` | `.github/workflows/ci.yml` 缺少 `cargo check --workspace --examples` | 在 CI 门禁作业中恢复全工作区示例编译检查。 |
| `ci_missing_examples_gate_script` | `.github/workflows/ci.yml` 未调用 `scripts/check_examples_gate.py` | 在 CI 工作流中恢复调用 `python3 scripts/check_examples_gate.py --json`。 |
| `example_missing_ci_smoke` | 某主仓范例未在 `.github/workflows/ci.yml` 中配置 `--example <name> ... --headless` 冒烟步骤 | 在 `ci.yml` 中补充该范例的无头冒烟命令。 |

更多错误码定义请参阅 [错误码与诊断参考](../reference/error-codes-and-diagnostics.md)。
