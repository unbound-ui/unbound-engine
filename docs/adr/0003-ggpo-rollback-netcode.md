# ADR-0003: 基于确定性时光机底座的 GGPO Rollback 联机预研架构

- **状态**: Proposed（E5 架构寻路定稿，待按 Spec 分期施工）
- **日期**: 2026-12-26
- **里程碑**: Milestone #12（E5: 可扩展生态与远期演进）
- **关联**:
  - 路线图总览: `#228`
  - 可施工 Spec Issue: `#294`
  - 前置架构基线: [ADR-0001: 下一代架构基线](0001-next-gen-architecture-baseline.md)、[ADR-0002: 渲染策略解耦与演示边界](0002-render-strategy-decoupling-and-demo-boundaries.md)

---

## 1. 背景与目标

`unbound-engine` 已在 L0（`unbound-engine-core`）与 L1（`unbound-engine-input`）建成完整的确定性固定步长仿真、6 层世界状态哈希、PIE/时光机快照恢复以及 `.replay` 录制与二分失步定位能力。这一底座天然具备构建 **GGPO 风格回滚联机（Rollback Netcode）** 的核心前提：只要各端从一致的初始状态出发，在相同 tick 上输入一致且仿真严格确定，任何因网络延迟导致的预测偏差都可以通过「回滚至已确认快照 + 注入真实输入 + 确定性重演」无感收敛。

本 ADR 旨在明确 E5 阶段 GGPO Rollback 联机预研的架构边界、协议契约、时光机复用策略、失步诊断闭环与确定性仿真测试方案，为后续独立 crate 施工（见 `#294`）提供唯一架构依据。

---

## 2. 现有代码底座事实核查

在设计联机协议前，对 `main` 主干相关模块进行了只读源码核验，确认真实可用原语及需校准的接口差异如下：

### 2.1 `unbound-engine-core`（L0）确定性哈希与时光机原语

| 模块路径 | 真实符号 | 关键能力与约束 |
| :--- | :--- | :--- |
| `crates/unbound-engine-core/src/hash.rs` | `HashLayer` | 6 层枚举 `ALL = [Ecs, Physics, Nav, Input, RngClock, Animation]`，`as_str()` 返回小写层名，`bit_mask() -> u8`（`1 << 0`..`1 << 5`）。 |
| `crates/unbound-engine-core/src/hash.rs` | `LayeredWorldHash` | 携带 6 个 32B 层哈希及聚合 `world_hash: [u8; 32]`；提供 `from_layers`、`verify_world_hash`、`diff_layers`、`first_divergent_layer`、`divergent_mask` 与 `diagnose_against(&self, actual) -> WorldHashDiagnostic`（含 `format_report()`）。 |
| `crates/unbound-engine-core/src/hash.rs` | `Blake3Hasher` / `DeterministicHasher` / `hash_rng_clock` | 纯 Rust 仓内 BLAKE3，内置 `canonical_f32_bits` / `canonical_f64_bits` 规范化 `-0.0` 与 NaN；另有 FNV-1a 64-bit 哈希器与 RNG/固定步时钟联合哈希。 |
| `crates/unbound-engine-core/src/pie.rs` | `PieParticipant` | 定义 `participant_name`、`capture_pie_snapshot`、`reset_pie_state`、`restore_pie_snapshot`、`state_hash -> [u8; 32]`。 |
| `crates/unbound-engine-core/src/time_machine/snapshot.rs` | `TimeMachineParticipant` / `KeyframeSnapshot` | 扩展 `PieParticipant`，提供 `hash_layer -> HashLayer`、`encode_snapshot_blob` / `decode_snapshot_blob`；`capture_keyframe_from_participants` 与 `restore_keyframe_to_participants` 在恢复后自动复核 6 层哈希，不一致时以 `TimeMachineError::RestoreHashMismatch` 快速失败。 |
| `crates/unbound-engine-core/src/time_machine/timeline.rs` | `TimeMachineDriver` / `SnapshotTimeline` / `TimelineConfig` | `TimeMachineDriver` 暴露 `restore_keyframe`、`step_tick(tick, recorded_input)`、`current_world_hash`、`capture_keyframe`；`SnapshotTimeline` 支持 `EvictionPolicy::{RingOldest, SparseMinGap}`、`seek_to_tick` 与 `branch_takeover`。 |
| `crates/unbound-engine-core/src/time_machine/diff.rs` | `DesyncDiff` / `diff_snapshot_timelines` / `DesyncSearchStrategy` | 支持 `Binary` / `Linear` 搜索失步帧，输出 `format_human_report()` 与 `format_ai_structured_report()`。 |

### 2.2 `unbound-engine-input`（L1）与 `unbound-engine-hub`（L3）输入/回放/二分原语

源码核查确认**仓内不存在字面名为 `InputFrame` 或 `ReplayBisector` 的类型**，真实对应符号与能力缺口如下：

- **输入帧表示**：
  - `ActionSnapshot`（`crates/unbound-engine-input/src/types.rs`）：单玩家动作快照 `{ tick, active_source: InputSourceKind, actions: BTreeMap<ActionId, ActionValue> }`，**当前无 `PlayerHandle` 多玩家槽位**。
  - `SyntheticInputFrame` / `InputFrameInjector` / `InputSnapshotTimeline`（`crates/unbound-engine-input/src/frame_injector.rs`）：支持脚本化输入注入与按 tick 回滚（`rollback_exact`、`rollback_to_nearest`、`truncate_after`）。
  - `TickInputEvent` + `InputReplayCodec`（`crates/unbound-engine-input/src/replay_codec.rs`）：基于 `b"UBIS"` 魔数与 varint 的确定性输入流编解码。
- **`.replay` 载体与尾窗**：
  - `ReplayFile`（`crates/unbound-engine-input/src/replay.rs`）：魔数 `REPLAY_MAGIC = b"UBRPLY01"`、`REPLAY_FORMAT_VERSION_V2 = 2`，包含 `ReplayHeader`、`frames: Vec<ReplayDeltaFrame>`、`checkpoints: Vec<ReplayCheckpoint>`、`final_tick`、`final_world_hash`、`final_layered_hash` 与尾部 FNV-1a 64-bit 校验和。
  - `ReplayRecorder`、`ReplayPlayer` 与 `ReplayTailWindow`（双上限 `max_tail_ticks` / `max_bytes` 环形尾窗，推进锚点 `ReplayCheckpoint` 并通过 `export_tail_replay -> ReplayTailExport` 导出）。
- **二分失步与最小复现裁剪原语**：
  - `crates/unbound-engine-input/src/replay.rs`：`locate_divergence_bracket`、`bisect_divergent_tick<F> -> Option<ExactTickDivergence>`、`ReplayDivergenceTracker`、`ReplayFile::slice_repro_window` / `slice_default_repro_window`（`DEFAULT_REPRO_PRE_TICKS = 60`、`DEFAULT_REPRO_POST_TICKS = 10`）、`extract_divergence_input_window`（`DEFAULT_INPUT_WINDOW_PRE_TICKS = 5`）。
  - `crates/unbound-engine-hub/src/replay_diff.rs`：`hub replay-diff` CLI，支持 `.replay`、哈希日志与 JSON `TimelineCheckpoint` 比对，并支持 `--window-overlap` 重叠窗口对齐。

### 2.3 关键架构阻抗发现

1. **`SnapshotTimeline` 严格单调 tick 约束**：`SnapshotTimeline::record_tick_hash` 与 `record_keyframe` 在遇到 `tick < latest` 时会直接返回 `TimeMachineError::NonMonotonicTick`，且 `branch_takeover` 会克隆整段历史记录。对于 60Hz 联机热路径（每秒可能发生多次 1~8 帧短窗口回滚重演），直接操作 `SnapshotTimeline` 会引入不必要的约束冲突与内存拷贝开销。
2. **单玩家输入快照**：`ActionSnapshot` 目前面向单机单玩家设计，且 `unbound-engine-net` 与 `unbound-engine-input` 同属 L1 层，受 `scripts/check_crate_boundaries.py` 强制禁止 L1 互依约束，因此联机输入协议层必须在 L1 独立抽象，并在 L3 装配层完成与 `ActionSnapshot` 的桥接。

---

## 3. 架构决策

### 决策 1：独立 L1 Crate `unbound-engine-net` 边界（严格零 L1 互依）

在工作区新增独立 L1 crate `crates/unbound-engine-net`，并在 `scripts/check_crate_boundaries.py` 的 `CRATE_LAYERS` 中注册为 `"L1"`：

```text
L0: unbound-engine-core (LayeredWorldHash, DeterministicRng, KeyframeSnapshot, TimeMachineDriver)
      ▲
      │ (唯一内部依赖)
L1: unbound-engine-net   ║  L1: unbound-engine-input (零互相依赖)
      ▲                  ║        ▲
      └────────┬─────────╨────────┘
               │ (L3 集成层负责桥接 ActionSnapshot <-> NetInputPayload 与落盘 .replay)
L3: unbound-engine / unbound-engine-hub
```

强制约束：

- **依赖最小化**：`unbound-engine-net` 默认仅依赖 `unbound-engine-core` 与 `std`；严禁依赖 `unbound-engine-input`、`unbound-engine-physics` 等任何同层 L1 crate；严禁引入 `tokio` / `async-std` 等异步运行时、墙钟（`std::time::Instant` / `SystemTime`）或默认 OS socket 依赖。
- **确定性数据结构**：所有内部映射与集合严禁使用 `HashMap` / `HashSet`，统一采用 `BTreeMap` / `BTreeSet` 或定长数组 / 索引表，确保跨平台逐比特确定性。
- **多玩家输入与传输解耦**：
  - 定义 `PlayerHandle(pub u8)`、`NetInputPayload`（定长上限紧凑字节载荷，按 `BTreeMap<PlayerHandle, NetInputPayload>` 组织单帧全员输入 `FrameInputs`）与 `NetInputCodec` trait。
  - 定义纯轮询无异步的 `NetTransport` trait（`send(&mut self, to: PlayerHandle, packet: NetPacket)`、`poll_recv(&mut self) -> Vec<(PlayerHandle, NetPacket)>`），默认仅内置确定性纯内存实现 `InMemoryNetSim`；未来 UDP/WebRTC 传输作为独立 feature 或外置适配层接入，不污染核心状态机。

### 决策 2：输入预测、热路径回滚窗口与时光机双层分工

#### 2.1 显式配置（Explicit Over Implicit）

`RollbackConfig` 不提供隐藏静默默认值，调用方必须显式声明所有关键参数并通过 `validate()` 校验：

| 字段 | 类型 | 推荐基准与约束 | 说明 |
| :--- | :--- | :--- | :--- |
| `player_count` | `u8` | `2..=4` | 对局玩家总数（含本地）。 |
| `local_player` | `PlayerHandle` | `< player_count` | 本地玩家槽位。 |
| `max_rollback_frames` | `u32` | `4..=12`（60Hz 基准 `8`，约 133ms） | 最大允许回滚深度；决定热路径环形快照窗容量。 |
| `input_delay` | `u32` | `0..=4`（基准 `2`） | 本地输入延迟生效帧数，用于换取更低回滚频率。 |
| `prediction_window` | `u32` | `<= max_rollback_frames` | 允许远端输入缺失时继续前向预测的最大帧数。 |
| `checksum_interval` | `u32` | `>= 1`（基准 `15` 或 `30`；调试可设 `1`） | 已确认帧的校验和发送周期（单位：tick）。 |
| `disconnect_timeout_ticks` | `u64` | `>= max_rollback_frames as u64` | 远端失联判定阈值（基于确定性逻辑 tick 计数，不用墙钟）。 |

#### 2.2 热路径快照环 vs 长周期审计时间线

为解决 `SnapshotTimeline` 严格单调 tick 的阻抗，采用**双层分工**：

1. **热路径：`RollbackSnapshotRing`（位于 `unbound-engine-net`）**
   - 固定容量 `cap = max_rollback_frames + 1`，按槽位 `tick % cap` 原地覆写，直接复用 L0 的 `KeyframeSnapshot` 与 `TimeMachineDriver`（`capture_keyframe` / `restore_keyframe`）。
   - 不触发 `SnapshotTimeline` 的单调性报错，也不执行 `branch_takeover` 全历史深拷贝。
   - 每次回滚调用 `TimeMachineDriver::restore_keyframe` 时，底层 `restore_keyframe_to_participants` 自动执行 6 层哈希校验，确保快照本身无静默损坏。
2. **审计层：`SnapshotTimeline` + `ReplayTailWindow`（位于 L0 / L1 / L3）**
   - **仅对已确认帧（`tick <= confirmed_tick`）单调追加**记录：因为 `confirmed_tick` 严格单调不减，天然满足 `SnapshotTimeline` 与 `ReplayTailWindow` 的单调推进假设，彻底消除回滚造成的脏分支污染。

#### 2.3 预测、回滚与时间同步状态机

1. **输入预测（`InputPredictor` trait）**：默认实现 `RepeatLastConfirmedPredictor`（远端某帧输入未到时沿用该玩家最近一次已确认输入；第 0 帧前使用中性空输入）。
2. **输入确认与脏帧追踪**：
   - 本地输入写入 `current_tick + input_delay`，并附带最近若干帧的冗余输入窗口（防单包丢包）打包发送给对端。
   - 收到远端真实输入包后，按 `tick` 升序与历史预测值比对；若发生预测失误，更新 `earliest_mispredicted_tick = min(earliest_mispredicted_tick, tick)`。
   - 维护全局权威水位 `confirmed_tick`（所有玩家均已收到确认输入的最大连续 tick）。
3. **单步推进与硬边界保护**：
   - 若 `current_tick - confirmed_tick >= max_rollback_frames` 或远端预测窗口耗尽，返回 `SessionStepOutcome::WaitingForRemote { blocked_on_player, current_tick, confirmed_tick }` 暂停推进仿真，严禁静默越界覆盖未确认快照。
   - 若存在 `earliest_mispredicted_tick <= current_tick`，则：
     1. 从 `RollbackSnapshotRing` 取出 `earliest_mispredicted_tick - 1` 的 `KeyframeSnapshot` 执行 `restore_keyframe`；
     2. 以 `SimulationMode::Resimulating` 连续重演 `[earliest_mispredicted_tick ..= current_tick]`；
     3. 切换回 `SimulationMode::Live` 推进新的一帧并写入新快照。
   - L3 宿主在 `SimulationMode::Resimulating` 期间抑制音频单次播放、相机震动与不可逆粒子特效，仅保留确定性仿真推进。
4. **帧优势时间同步（Time Sync）**：输入包携带发送方视角下的 `local_frame_advantage`，当本地平滑帧优势超过阈值时向 L3 返回 `TimeSyncHint::HoldOneFrame`，由外层主循环跳过 1 次仿真步以消除双端漂移。

### 决策 3：基于 6 层 `LayeredWorldHash` 的帧校验和同步协议

为兼顾常规低带宽与失步瞬时可诊断性，采用**两阶段校验协议**：

1. **常规阶段（轻载 `ChecksumReport`）**：
   - 仅当 `tick <= confirmed_tick` 且 `tick % checksum_interval == 0` 时，发送 `{ tick: u64, world_hash: [u8; 32] }`（40 字节核心载荷）。
   - 严禁对未确认预测帧发送校验和，从协议层杜绝将正常预测态误报为失步。
2. **失步探针阶段（`DesyncProbe`）**：
   - 当某端收到对端同 `tick` 的 `ChecksumReport` 且 `local.world_hash != remote.world_hash` 时，立即发出 `DesyncProbe { tick, layered_hash: LayeredWorldHash }`（含全部 6 层 32B 哈希）。
   - 双方收到对端完整 `LayeredWorldHash` 后，直接调用 L0 `local_layered.diagnose_against(&remote_layered)` 生成 `WorldHashDiagnostic`，在首时间定位 `first_divergent: Option<HashLayer>` 与 `divergent_mask: u8`，并向 L3 抛出 `NetEvent::DesyncDetected`。

### 决策 4：失步自动导出 `.replay` + 二分精准定位闭环

触发 `NetEvent::DesyncDetected` 后，L3 桥接层自动执行无人工干预的诊断闭环：

```text
DesyncDetected(tick, WorldHashDiagnostic)
  ├─ 1. 从审计尾窗 (ReplayTailWindow) 导出本地权威确认区间 -> desync-bundle/p<id>-tick<N>.replay
  ├─ 2. 落盘结构化诊断 -> desync-bundle/desync-diagnostic.json
  │       (含 WorldHashDiagnostic::format_report()、DesyncDiff::format_ai_structured_report()、网络统计)
  ├─ 3. 双端 .replay 交由 hub replay-diff --window-overlap 对齐重叠 tick 窗口
  ├─ 4. locate_divergence_bracket + bisect_divergent_tick 二分收敛至 ExactTickDivergence (精确首失步 tick + HashLayer)
  └─ 5. ReplayFile::slice_default_repro_window (前 60 / 后 10 帧) + extract_divergence_input_window (前 5 帧)
        生成最小可复现 .replay 归档，可直接接入 CI 回归门禁
```

多人输入在 `.replay` 中的承载策略：

- 保持现有 `ReplayFile` 文件头（`REPLAY_MAGIC = b"UBRPLY01"`、`REPLAY_FORMAT_VERSION_V2 = 2`）与 FNV-1a 64-bit 尾校验格式完全兼容；
- 多人帧输入通过确定性字节编码（按 `PlayerHandle` 升序排列）封装进单帧输入载荷，避免为联机预研破坏单机黄金 `.replay` 逐比特兼容契约。

### 决策 5：纯内存确定性网络模拟测试方案（`InMemoryNetSim`）

为保证联机协议在无网卡、无头 CI 环境下以千倍速确定性回归，在 `unbound-engine-net` 内置 `InMemoryNetSim`：

- **确定性驱动**：所有随机损伤完全由 L0 `DeterministicRng` 驱动，内部投递队列采用 `BTreeMap<(DeliveryTick, SeqId), Vec<NetPacket>>`（严禁墙钟与 `HashMap`），同一 seed 下 100% 逐比特复现。
- **可配置网络损伤画像（`NetConditionProfile`）**：
  - `base_latency_ticks: u32`（基准单向延迟帧数）
  - `jitter_ticks: u32`（有界对称/非对称抖动）
  - `loss_ppm: u32`（独立随机丢包，百万分比）
  - `burst_enter_ppm: u32` / `burst_exit_ppm: u32`（Gilbert-Elliott 两态突发丢包模型）
  - `reorder_ppm: u32`（乱序投递概率）
  - `duplicate_ppm: u32`（重复包投递概率）
  - `blackout_windows: Vec<(u64, u64)>`（指定逻辑 tick 区间的临时断链与恢复）
- **四级确定性验收矩阵**：
  1. **基准零损矩阵（2P / 4P）**：0 丢包 0 延迟运行 1800 ticks，断言 0 次回滚、所有帧 6 层 `LayeredWorldHash` 逐比特一致。
  2. **弱网长跑矩阵（2P）**：15% 丢包 + 突发丢包 + 2~6 帧抖动 + 10% 乱序 + 5% 重复包，运行 3600 ticks（等价 60 秒 60Hz），断言所有 `confirmed_tick` 的 6 层 `LayeredWorldHash` 100% 一致、回滚次数 > 0 且最大回滚深度 `<= max_rollback_frames`。
  3. **人工失步注入闭环**：在第 1200 tick 仅向 P1 的 `Physics` 参与者注入 1 ULP 确定性扰动，断言在 1 个 `checksum_interval` 内触发 `DesyncDetected`、`WorldHashDiagnostic.first_divergent == Some(HashLayer::Physics)`，且自动导出 `.replay` 经 `bisect_divergent_tick` 精准收敛至 `tick == 1200`。
  4. **架构边界与零漂移门禁**：`python3 scripts/check_crate_boundaries.py` 通过（确认 `unbound-engine-net` 仅依赖 L0）、无 OS socket/异步运行时依赖，且现有单机双品类黄金 `.replay` 零回归。

---

## 4. 备选方案与权衡

| 维度 | 备选方案 | 未采纳原因 |
| :--- | :--- | :--- |
| 联机同步范式 | 传统帧锁定（Lockstep） | 任意一方抖动即导致全体输入卡顿，无法发挥本引擎已建成的毫秒级快照/回滚时光机优势。 |
| 联机同步范式 | 服务器权威状态插值（Snapshot Interpolation） | 需要大规模全实体网络属性序列化与客户端预测/调和重写，脱离 E5 复用确定性时光机底座的预研目标。 |
| 热路径快照存储 | 直接复用 `SnapshotTimeline` + `branch_takeover` | `SnapshotTimeline` 强制单调 tick 写入（`NonMonotonicTick`）且分支接管会深拷贝历史；改为热路径固定环形窗 + 审计层仅写 `confirmed_tick`，兼顾性能与零侵入复用。 |
| Crate 层级放置 | 直接并入 `unbound-engine-core`（L0）或依赖 `unbound-engine-input`（L1） | 并入 L0 会膨胀核心内核，依赖 `unbound-engine-input` 会违反 ADR-0001 零 L1 互依红线；独立 L1 crate + L3 桥接最契合 4 层拓扑。 |

---

## 5. 后果与分期落地计划

### 正面影响

- 最大化复用已验证的 L0 6 层 `LayeredWorldHash`、`KeyframeSnapshot`、`TimeMachineDriver` 与 L1/L3 `.replay` 尾窗及二分工具链，无需重复造轮子。
- 纯内存确定性弱网测试可在无头 CI 中高频稳定运行，把联机失步排查从「玄学偶发」转化为「可复现、可二分、可归档回归」的确定性工程流水线。

### 风险与缓解

- **快照序列化延迟风险**：每帧捕获 6 层 `KeyframeSnapshot` 在大实体规模下可能成为回滚热路径瓶颈。缓解：在 Spec `#294` 的基准测试阶段测量 60Hz 快照耗时；必要时在后续演进中为 `TimeMachineParticipant` 增加增量/写时复制快照优化，但保持 `RollbackSnapshotRing` 接口不变。
- **跨平台浮点确定性**：异构 CPU/编译器下若出现浮点差异，将通过 `ChecksumReport` + `DesyncProbe` 在已确认帧立即暴露，并由 6 层哈希快速锁定至具体子系统。

### 分期施工路线（详见 Spec Issue `#294`）

1. **P0（Crate 骨架与边界门禁）**：新增 L1 `unbound-engine-net` 并注册 `scripts/check_crate_boundaries.py`，定义 `PlayerHandle`、`NetInputPayload`、`RollbackConfig`、`NetTransport`。
2. **P1（核心回滚状态机与 `InMemoryNetSim`）**：实现 `RollbackSnapshotRing`、`RepeatLastConfirmedPredictor`、`RollbackSession`、`ChecksumReport` / `DesyncProbe` 与确定性弱网模拟器。
3. **P2（L3 桥接与失步 `.replay` 二分闭环）**：在 L3 桥接 `ActionSnapshot` 与 `ReplayTailWindow`，接通失步自动导出 `desync-bundle` 与 `hub replay-diff` / `bisect_divergent_tick` 最小复现裁剪。
4. **P3（端到端确定性验收矩阵）**：合入 2P/4P 零损、恶劣弱网 3600 ticks 长跑与人工失步注入回归测试。
