# 时光机调试、Live `ctl` 实时操控与崩溃黑匣子排障指南

本文面向 `unbound-engine` 工作室工程师与 AI-First 自动化排障工作流，系统梳理 **全仓 `TimeMachineParticipant` 二进制快照闭环**、**`SnapshotTimeline` 回溯与分支接管**、**Live `ctl` JSON-RPC 2.0 实时操控协议**、**`replay-diff` 二分失步定位** 以及 **崩溃黑匣子（`CrashBlackboxRecorder` + `hub crash-inspect`）离线复现链路**。文中所有类型名、方法签名、RPC 方法、错误码与退出码均基于当前 `main` 主干核验。

> 相关延伸阅读：[AI-First 研发工作流指南](./ai-first-workflows.md) · [确定性与黄金回放指南](./determinism-and-golden-replays.md) · [无头回放录制与 `O(log N)` 分叉二分排查](../cookbook/headless-replay-bisect.md) · [`unbound-engine-hub` CLI 参考手册](../reference/hub-cli-reference.md)

---

## 1. 端到端确定性排障闭环总览

当线上或压测出现偶发 Bug、逻辑失步或进程崩溃时，`unbound-engine` 通过四段正交工具链将问题收敛到“单 tick、单子层、可最小复现”：

1. **全子系统快照闭环（`TimeMachineParticipant`）**：核心与各 L1 子系统均实现二进制无损编码/解码与 `state_hash()` 逐比特校验，确保回溯后状态与原时间线 100% 一致。
2. **实时操控与分支试玩（Live `ctl` + `LiveCtlTimeMachine`）**：通过本机回环 NDJSON JSON-RPC 2.0 协议，在运行中查询/修改 ECS 字段、注入输入、捕获关键帧、任意 `seek` 回溯、分叉 `branch` 接管试玩并在线 `diff` 两条分支。
3. **离线失步二分（`diff_timelines` / `hub replay-diff`）**：对两条 `.replay` 或哈希日志执行 `O(log N)` 二分查找，精准报告 `first_divergent_tick` 与 6 层 `LayeredWorldHash` 中的首个失步子层。
4. **崩溃黑匣子闭环（`CrashBlackboxRecorder` + `hub crash-inspect`）**：在 Panic/崩溃瞬间原子落盘 `crash-diagnostic.json` 与尾部输入回放 `tail.replay`，配合离线符号清单（`symbol-bundle-manifest.json`）完成二进制摘要核验与一键复现。

---

## 2. `TimeMachineParticipant` 契约与全仓参与者清单

### 2.1 Trait 契约与快照编解码闭环

`crates/unbound-engine-core/src/time_machine/snapshot.rs` 定义了继承自 `PieParticipant` 的 `TimeMachineParticipant` 契约：

```rust
pub trait TimeMachineParticipant: PieParticipant {
    fn hash_layer(&self) -> HashLayer;
    fn encode_snapshot_blob(&self) -> Vec<u8>;
    fn decode_snapshot_blob(&mut self, bytes: &[u8]) -> Result<(), TimeMachineError>;
}
```

- **采集关键帧**：`capture_keyframe_from_participants(tick, participants)` 按参与者列表采集 `LayerSnapshotBlob` 与 `state_hash()`，并组装 `KeyframeSnapshot`（自动拒绝同一 `HashLayer` 重复注册，返回 `TimeMachineError::DuplicateParticipantLayer`）。
- **恢复关键帧**：`restore_keyframe_to_participants(snapshot, participants)` 先校验快照完整性，再对每个参与者依次执行 `reset_pie_state()` → `decode_snapshot_blob(&blob.payload)` → 重算 `LayeredWorldHash`；若恢复后哈希与快照记录不一致，立即返回 `TimeMachineError::RestoreHashMismatch`。
- **PIE 适配与音频协同**：`unbound_engine::PieTimeMachineAdapter` 封装了 `SnapshotTimeline` 与可选的 `AudioPieParticipant` 快照字典（`capture_keyframe` / `record_tick` / `record_app_tick` / `restore_keyframe` / `seek_to_tick`），在关键帧被淘汰时同步回收对应 tick 的音频快照字节。

### 2.2 当前 `main` 全仓已合入 `TimeMachineParticipant` 实现清单

| Crate | 参与者类型 | 归属 `HashLayer` | 快照覆盖范围 |
| :--- | :--- | :--- | :--- |
| `unbound-engine` | `CoreRuntimePieParticipant` | `HashLayer::RngClock` | 固定步进时钟（`FixedTimestepClock`）与确定性随机数（`DeterministicRng`） |
| `unbound-engine` | `PhysicsPieParticipant` | `HashLayer::Physics` | 包装 `PhysicsWorld` 的引擎级 PIE/时光机参与者 |
| `unbound-engine-core` | `BehaviorTree<C>` / `BehaviorTreeRunner<C>` | `HashLayer::Ecs` | 行为树节点运行状态与执行器上下文 |
| `unbound-engine-core` | `Blackboard` | `HashLayer::Ecs` | 强类型确定性黑板键值表 |
| `unbound-engine-physics` | `PhysicsWorld` / `PhysicsTimeMachineRuntime` | `HashLayer::Physics` | 刚体、碰撞体、材质关节与扫掠防穿模状态 |
| `unbound-engine-nav` | `NavRuntime` / `TiledNavMesh` | `HashLayer::Nav` | 3D 导航网格运行时、动态障碍雕刻与分块网格 |
| `unbound-engine-nav` | `FlowFieldGrid` / `StaggeredScheduler` | `HashLayer::Nav` | 全整数大群流场与分帧避障调度器 |
| `unbound-engine-animation` | `AnimationTimeMachineParticipant` | `HashLayer::Animation` | 动画运行时聚合快照（含骨骼、状态机与事件游标） |
| `unbound-engine-animation` | `AnimatedSkeleton` / `AnimStateMachine` / `EventTriggerCursor` | `HashLayer::Animation` | 独立骨骼姿态、动画状态机与事件触发游标 |
| `unbound-engine-audio` | `AudioService` | `HashLayer::Animation` | 确定性音频总线、并发语音与多普勒状态 |
| `unbound-engine-input` | `InputRuntime` | `HashLayer::Input` | 动作映射、输入缓冲帧窗与连招序列状态 |
| `unbound-engine-ui` | `UiRuntime` | `HashLayer::Input` | UI 界面栈、焦点导航与高频 HUD 状态 |

> 注意：`capture_keyframe_from_participants` 要求同一次调用中每个 `HashLayer` 最多出现一个参与者。若同一层包含多个独立子状态（例如 `NavRuntime` + `FlowFieldGrid`），应将其组合为聚合参与者或分步独立捕获。

---

## 3. `SnapshotTimeline`、`TimeMachineDriver` 与分支接管

### 3.1 时间线配置与淘汰策略

`TimelineConfig::new(keyframe_interval, max_keyframes, max_memory_bytes, eviction_policy, pin_earliest_keyframe)` 控制关键帧采集频率与内存上限：

- **`EvictionPolicy::RingOldest`**：环形淘汰最早的未锁定关键帧，适合滑动窗口实时回放（Live `ctl` 默认采用此策略，默认间隔 `10` ticks、上限 `64` 帧、`16 MiB` 内存，且 `pin_earliest_keyframe = true`）。
- **`EvictionPolicy::SparseMinGap { min_protected_recent }`**：保护最近 `min_protected_recent` 个关键帧，对较早区间按最小相邻间隔稀疏抽帧淘汰，在固定内存预算内拉长可回溯的时间跨度。

### 3.2 任意 Tick 回溯与分支接管（`seek_to_tick` / `branch_takeover`）

实现 `TimeMachineDriver`（`restore_keyframe`、`step_tick`、`current_world_hash`、`capture_keyframe`）后，即可驱动确定性回溯：

1. **`seek_to_tick(target_tick, driver) -> Result<SeekOutcome, TimeMachineError>`**：定位 `<= target_tick` 的最近关键帧 → 调用 `driver.restore_keyframe` 并校验 `RestoreHashMismatch` → 逐 tick 回放 `input_tape` 直到 `target_tick`，每步比对 `hash_timeline`（发现漂移立即返回 `ReplayDivergence`）。
2. **`branch_takeover(fork_tick, new_branch_id, driver) -> Result<BranchTakeoverOutcome, TimeMachineError>`**：先 `seek_to_tick(fork_tick)`，克隆 `..=fork_tick` 的关键帧、哈希与输入带创建子分支时间线（`parent_branch_id` 与 `forked_from_tick` 完整留痕），若 `fork_tick` 自身非关键帧则立即补采锚点关键帧，随后允许开发者或 AI Agent 在新分支注入不同输入继续演进。

### 3.3 `TimeMachineError` 核心错误变体速查

| 错误变体 | 典型根因 | 排查建议 |
| :--- | :--- | :--- |
| `InvalidConfig` | `keyframe_interval` / `max_keyframes` / `max_memory_bytes` 为 `0` | 检查 `TimelineConfig::validate()` 参数 |
| `NonMonotonicTick` | `record_tick_hash` 传入小于 `latest_tick` 的 tick | 确认仿真时钟单调递增或先执行分支切换 |
| `TamperedWorldHash` / `PayloadHashMismatch` | 快照顶层哈希或单层载荷 BLAKE3 校验失败 | 检查快照持久化存储是否损坏或被篡改 |
| `DuplicateParticipantLayer` | 同一 `HashLayer` 传入了多个参与者 | 合并同层参与者或检查参与者列表 |
| `SnapshotExceedsBudget` | 单帧关键帧体积超过 `max_memory_bytes` | 调高预算或裁剪非必要快照数据 |
| `NoPrecedingKeyframe` / `TargetTickOutOfRange` | 目标 tick 早于最早关键帧或晚于 `latest_tick` | 开启 `pin_earliest_keyframe` 或改用 `SparseMinGap` |
| `RestoreHashMismatch` | 恢复关键帧后 `state_hash()` 与快照不一致 | 排查 `reset_pie_state()` 遗漏或 `decode_snapshot_blob` 字段缺失 |
| `ReplayDivergence` | 从关键帧追帧到 `target_tick` 途中发生哈希分叉 | 检查 `diagnostic.format_report()` 定位失步子层与非确定性源 |

---

## 4. Live `ctl` 实时操控协议与 `unbound-engine-hub ctl` 实战

`unbound-engine-inspector`（启用 `live-ctl` feature）通过本机回环 TCP（`LoopbackCtlServer` / `LoopbackCtlClient`）或内存通道（`InMemoryCtlTransport`）暴露 **NDJSON 帧化的 JSON-RPC 2.0** 协议（`LIVE_CTL_JSONRPC_VERSION = "2.0"`，`LIVE_CTL_PROTOCOL_VERSION = 1`）。

### 4.1 全部 16 个支持方法（`LIVE_CTL_SUPPORTED_METHODS`）

| 分类 | RPC 方法名 | 功能说明 |
| :--- | :--- | :--- |
| 握手与能力 | `ping` | 心跳探测，确认服务端存活 |
| 握手与能力 | `capabilities` | 查询协议版本、支持方法列表与是否允许写操作（`mutation`） |
| 世界检视与操控 | `world.summary` | 获取当前 tick、实体数、注册组件等世界摘要 |
| 世界检视与操控 | `world.query_entities` | 按组件/过滤条件批量查询实体 |
| 世界检视与操控 | `world.inspect_entity` | 按 `entity_bits` 读取单个实体的全部可检视组件字段 |
| 世界检视与操控 | `world.set_field` | 热修改指定实体组件的字段值（受 `LiveCtlConfig` 写开关保护） |
| 世界检视与操控 | `world.step_ticks` | 按固定步长推进指定 tick 数（受 `DEFAULT_MAX_STEP_TICKS` 限制） |
| 输入与遥测 | `input.inject` | 向仿真注入 `InputState`（移动、瞄准、暂停、确认） |
| 输入与遥测 | `snapshot.hash` | 计算并返回当前 6 子层 `LayeredWorldHash` |
| 输入与遥测 | `perf.telemetry` | 返回当前帧预算摘要与分位数性能遥测 |
| 时光机控制 | `time_machine.status` | 查询当前活动分支、起止 tick、关键帧数与内存占用 |
| 时光机控制 | `time_machine.snapshot` | 手动捕获当前 tick 的关键帧快照 |
| 时光机控制 | `time_machine.seek` | 回溯到指定 tick 并验证哈希闭环 |
| 时光机控制 | `time_machine.step` | 在时光机录制模式下推进指定 tick 并记录输入带与哈希 |
| 时光机控制 | `time_machine.branch` | 从指定 `fork_tick` 分叉出新分支并接管试玩 |
| 时光机控制 | `time_machine.diff` | 在线对比两条时间线分支，返回首个失步 tick 与责任子层 |

### 4.2 `unbound-engine-hub ctl` CLI 实战（单次与 NDJSON 批处理）

`unbound-engine-hub ctl` 仅允许连接本机回环地址（`127.0.0.1` / `localhost` / `::1`），默认超时 `DEFAULT_CTL_TIMEOUT_MS = 5_000` ms（上限 `60_000` ms），单批上限 `MAX_CTL_BATCH_REQUESTS = 1024` 条、单行上限 `1 MiB`：

```bash
# 1. 探测本地运行中的引擎实例并查询时光机状态
unbound-engine-hub ctl --addr 127.0.0.1:41000 --method ping --json
unbound-engine-hub ctl --addr 127.0.0.1:41000 --method time_machine.status --json

# 2. 推进 30 ticks 后回溯到 tick 10，再从 tick 10 分叉新分支试玩
unbound-engine-hub ctl --addr 127.0.0.1:41000 --stdin --json <<'EOF'
{"method":"time_machine.snapshot","params":{}}
{"method":"time_machine.step","params":{"ticks":30}}
{"method":"time_machine.seek","params":{"target_tick":10}}
{"method":"time_machine.branch","params":{"fork_tick":10}}
{"method":"input.inject","params":{"move_axis":[1.0,0.0],"confirm_pressed":true}}
{"method":"time_machine.step","params":{"ticks":20}}
{"method":"time_machine.diff","params":{"expected_branch_id":0,"actual_branch_id":1,"strategy":"binary"}}
EOF
```

### 4.3 `CtlErrorCode` 协议错误码与 CLI 退出码

| `CtlErrorCode` 枚举 | JSON-RPC 数值码 | 触发场景 |
| :--- | :---: | :--- |
| `ParseError` / `InvalidRequest` | `-32700` / `-32600` | NDJSON 语法错误或 `jsonrpc != "2.0"` / 空方法名 |
| `MethodNotFound` / `InvalidParams` | `-32601` / `-32602` | 未知 RPC 方法或参数结构不匹配 |
| `InternalError` | `-32603` | 服务端内部异常 |
| `UnsupportedProtocolVersion` | `-32001` | `protocol_version != 1` |
| `EntityNotFound` / `ComponentNotFound` / `FieldError` | `-32002` / `-32003` / `-32004` | 实体不存在、组件未注册/缺失或字段类型/写入非法 |
| `StepLimitExceeded` | `-32005` | 单次步进 tick 数超出上限 |
| `MutationDisabled` | `-32006` | 只读模式下调用了 `world.set_field` 等写操作 |
| `TransportClosed` / `FrameTooLarge` | `-32007` / `-32008` | 连接中断或单帧超过 `DEFAULT_MAX_FRAME_BYTES` |
| `TimeMachineError` | `-32009` | 时光机操作失败（`data.kind` 细化为 `non_monotonic_tick`、`replay_divergence` 等） |

`unbound-engine-hub ctl` 自身退出码：`0`（`EXIT_OK`）、`2`（`EXIT_INVALID_ARGS`）、`20`（`EXIT_CTL_FAILED`，连接/超时/IO 失败）、`21`（`EXIT_CTL_RPC_ERROR`，服务端返回了 JSON-RPC 错误）。

---

## 5. 确定性回放与 `replay-diff` 失步二分定位

### 5.1 Rust API：`diff_timelines` 与 `DesyncDiff`

`crates/unbound-engine-core/src/time_machine/diff.rs` 提供 `diff_timelines(expected, actual, strategy)` 与 `diff_snapshot_timelines(expected, actual, strategy)`：

- **查找策略**：`DesyncSearchStrategy::Binary`（`O(log N)` 探测，适合长回放）与 `DesyncSearchStrategy::Linear`（逐 tick 扫描）。
- **结构化结果 `DesyncDiff`**：包含 `status`（`DesyncStatus::Synchronized` / `Diverged` / `NoCommonTicks`）、`last_matching_tick`、`first_divergent_tick`、`first_divergent_layer`、`divergent_mask`（6 子层位掩码）与 `divergent_layers`，并内置 `format_human_report()` 与供 AI Agent 直接解析的 `format_ai_structured_report()`。

### 5.2 `unbound-engine-hub` 黄金回放检视与对比命令

仓库内置两条 v2 黄金回放基准：`crates/unbound-engine/fixtures/diorama_golden.replay` 与 `crates/unbound-engine/fixtures/swarm_golden.replay`。常用诊断命令如下：

```bash
# 1. 检视回放头信息、帧数、校验和与检查点摘要
unbound-engine-hub replay-inspect crates/unbound-engine/fixtures/diorama_golden.replay --json

# 2. 对比两条回放或两个回放目录（支持 --strategy binary|linear 与 --window-overlap）
unbound-engine-hub replay-diff \
  crates/unbound-engine/fixtures/diorama_golden.replay \
  crates/unbound-engine/fixtures/diorama_golden.replay \
  --strategy binary \
  --json

# 3. 当对比包含窗口裁剪的尾部回放与全量回放时，启用 --window-overlap 仅比对公共 tick 交集
unbound-engine-hub replay-diff <expected_path> <actual_path> --window-overlap --json
```

> 退出码判定：一致返回 `0`（`EXIT_OK`），发生哈希分叉返回 `8`（`EXIT_REPLAY_DIVERGED`），回放文件损坏或解析失败返回 `7`（`EXIT_REPLAY_FAILED`）。

---

## 6. 崩溃黑匣子录制与离线还原闭环

### 6.1 运行期挂载：`CrashBlackboxRecorder` 与固定步进采集

`crates/unbound-engine/src/crash_blackbox.rs` 在无任何额外堆爆涨风险的前提下，持续录制最近一段固定步进输入与 6 层哈希，并在进程 Panic 时**原子落盘**诊断包：

| 配置项 / 常量 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `CRASH_DIAGNOSTIC_SCHEMA_VERSION` | `1` | `crash-diagnostic.json` 结构版本 |
| `CRASH_BUNDLE_DIR_NAME` | `"crash-bundle"` | 默认崩溃诊断目录名 |
| `CRASH_DIAGNOSTIC_FILE_NAME` | `"crash-diagnostic.json"` | 崩溃上下文、6 层哈希、输入设备摘要与原始回溯栈 |
| `TAIL_REPLAY_FILE_NAME` | `"tail.replay"` | 崩溃前最近窗口的最小复现输入回放文件 |
| `DEFAULT_CRASH_BLACKBOX_MAX_TAIL_TICKS` | `600` | 尾部回放环形窗口最大 tick 数（60 Hz 下约 10 秒） |
| `DEFAULT_CRASH_BLACKBOX_MAX_BYTES` | `512 * 1024`（512 KiB） | 尾部回放字节预算上限 |
| `DEFAULT_CRASH_BLACKBOX_CHECKPOINT_INTERVAL` | `60` | 尾部回放检查点间隔 |

- **标准装配集成**：调用 `attach_blackbox_to_crash_runtime(builder, recorder)` 将黑匣子挂入 `CrashRuntimeBuilder`；在主循环中通过 `CrashBlackboxHook` 与系统 `FIXED_UPDATE_CRASH_BLACKBOX_SYSTEM_NAME`（在 `FIXED_UPDATE_CRASH_BLACKBOX_SYSTEM_ORDER` 执行）自动调用 `record_tick_boundary(...)` 记录每 tick 的 `ActionSnapshot` 与 `LayeredWorldHash`。
- **重入与锁保护**：`CrashBlackboxRecorder` 内置重入守卫与非阻塞锁检测，若捕获期间发生二次 Panic 或锁竞争，返回 `CrashBlackboxError::Reentered` / `LockContended` 而不会死锁。

```rust
use std::sync::Arc;
use unbound_engine::{
    CrashBlackboxConfig, CrashBlackboxRecorder, attach_blackbox_to_crash_runtime,
    default_game_crash_runtime_builder,
};
use unbound_engine::input::ReplayHeader;

fn install_crash_blackbox(
    output_dir: &std::path::Path,
) -> Result<Arc<CrashBlackboxRecorder>, Box<dyn std::error::Error>> {
    let config = CrashBlackboxConfig::for_output_dir(output_dir)
        .with_max_tail_ticks(600)
        .with_max_bytes(512 * 1024);

    let header = ReplayHeader::new("level-01", 0xCAFE_BABE, 60);
    let recorder = Arc::new(CrashBlackboxRecorder::new(config, header)?);

    // 绑定到 CrashRuntimeBuilder，发生 Panic 时自动落盘 crash-diagnostic.json 与 tail.replay
    let _builder = attach_blackbox_to_crash_runtime(
        default_game_crash_runtime_builder(output_dir),
        Arc::clone(&recorder),
    );
    Ok(recorder)
}
```

### 6.2 离线检视与符号化校验：`unbound-engine-hub crash-inspect`

收到玩家或 CI 回收的 `crash-bundle` 目录后，配合 `hub package --symbols-out` 归档的调试符号目录执行离线核验：

```bash
# 1. 校验 crash-diagnostic.json 完整性、6 层世界哈希一致性以及同目录 tail.replay 的 BLAKE3 摘要
unbound-engine-hub crash-inspect <crash_bundle_dir> --json

# 2. 联动符号包目录（读取 symbol-bundle-manifest.json），校验 binary_blake3 / build_id / target_triple 并输出符号化命令指引
unbound-engine-hub crash-inspect <crash_bundle_dir> \
  --symbols-dir ./release/v0.1.0-symbols \
  --json
```

`crash-inspect` 会依次验证：
1. `crash-diagnostic.json` 结构合法且不超过 `MAX_CRASH_DIAGNOSTIC_BYTES`（16 MiB）。
2. `layered_world_hash.world_hash` 与 6 个子层摘要完全自洽（否则返回退出码 `19` / `LAYERED_HASH_INTEGRITY_FAILED`）。
3. `tail.replay` 文件存在、格式合法且 BLAKE3 与诊断文档记录一致。
4. 若提供 `--symbols-dir`，校验当前崩溃二进制的 `binary_blake3`、`build_id` 与 `target_triple` 是否与符号包清单匹配，并生成 `SymbolizationGuidance`。

---

## 7. 全链路退出码速查与排障检查清单

### 7.1 排障相关 `unbound-engine-hub` 退出码总表

| 退出码 | 常量名 | 适用命令 | 建议自动化动作 |
| :---: | :--- | :--- | :--- |
| `0` | `EXIT_OK` | 全部 | 校验通过 / RPC 成功 |
| `2` | `EXIT_INVALID_ARGS` | 全部 | 修正 CLI 参数或 NDJSON 输入格式 |
| `3` | `EXIT_IO` | 全部 | 检查文件路径、目录权限或磁盘空间 |
| `7` | `EXIT_REPLAY_FAILED` | `replay-inspect` / `replay-diff` | 回放文件魔数（`UBRPLY01`）、版本或校验和损坏 |
| `8` | `EXIT_REPLAY_DIVERGED` | `replay-diff` | 读取 `first_divergent_tick` 与 `first_divergent_layer` 进入子层排查 |
| `18` | `EXIT_CRASH_INSPECT_FAILED` | `crash-inspect` | 崩溃包缺失关键文件或 JSON/回放解析失败 |
| `19` | `EXIT_CRASH_INSPECT_MISMATCH` | `crash-inspect` | 6 层哈希自检失败、`tail.replay` 摘要漂移或二进制与符号包不匹配 |
| `20` | `EXIT_CTL_FAILED` | `ctl` | 回环连接拒绝、超时或地址非 loopback |
| `21` | `EXIT_CTL_RPC_ERROR` | `ctl` | 服务端返回 JSON-RPC 错误，按 `error.kind`（如 `mutation_disabled` / `time_machine_error`）处理 |

### 7.2 典型失步与崩溃排查清单

- **回溯报 `RestoreHashMismatch`**：检查该子层的 `TimeMachineParticipant::reset_pie_state()` 是否遗漏了内部缓存/游标重置，或 `decode_snapshot_blob()` 是否漏写了派生索引重建。
- **`replay-diff` 定位到 `physics` / `nav` / `animation` 失步**：先确认未引入非确定性 `HashMap` 遍历或墙钟读取，再通过 `LiveCtlTimeMachine` 在 `first_divergent_tick - 1` 处 `seek` 并逐 tick `world.inspect_entity` 对比实体状态。
- **`crash-inspect` 报退出码 `19`（符号不匹配）**：核对发布包 `package-manifest.json` 与 `symbol-bundle-manifest.json` 的 `build_id` 和 `binary_blake3`，确保使用了与崩溃现场完全一致的发布构建符号包。
- **`hub ctl` 连接失败（退出码 `20`）**：确认目标二进制已开启 `live-ctl` feature 且仅绑定在 `127.0.0.1` / `::1` 回环地址，并适当增大 `--timeout-ms`（最大 `60000`）。
