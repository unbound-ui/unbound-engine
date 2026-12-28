# 无头回放、Time Machine 倒带与确定性联机失步排障指南

> 本文档面向 `unbound-engine` 引擎与应用开发者，提供从**离线无头录放校验**、**Time Machine 快照时间线倒带**到**确定性 Rollback 联机弱网失步定责**的端到端排障手册。文中全部类型名、方法签名与命令均核对自当前 `main` 源码：
> `crates/unbound-engine-core/src/{hash.rs,time_machine/}`、`crates/unbound-engine-input/src/{lib.rs,replay.rs}`、`crates/unbound-engine-net/src/{lib.rs,protocol.rs,session.rs,snapshot_ring.rs,transport.rs,types.rs}`。
>
> - 相关参考：[引擎架构与确定性红线权威参考手册](../reference/determinism-redlines-reference.md) · [错误码与诊断指南](../reference/error-codes-and-diagnostics.md)
> - 相关架构：[确定性与分层哈希规范](../architecture/determinism-and-hash-layers.md) · [确定性仿真与 PIE 隔离架构深度解析](../architecture/determinism-and-pie-isolation.md) · [PIE 生命周期与四阶段确定性调度规范](../architecture/pie-lifecycle-and-tick-order.md)
> - 配套指南：[确定性与黄金回放指南](./determinism-and-golden-replays.md) · [时光机与回放调试指南](./time-machine-and-replay-debugging.md) · [CI 与确定性故障排查指南](./troubleshooting-ci-and-determinism.md)

---

## 1. 排障闭环总览

在 `unbound-engine` 中，离线回放、编辑期/调试期倒带以及 Rollback 联机共享同一套**六层 256-bit BLAKE3 确定性指纹体系**（`LayeredWorldHash` / `HashLayer`）。当出现“回放分叉”“倒带后状态漂移”或“联机双端画面/判定不一致”时，统一沿四步收口：

1. **固定输入与种子**：用 `ReplayFile`（或 `InMemoryNetSim` 固定种子 + `NetLinkProfile`）在纯 CPU 无头模式下稳定复现问题。
2. **粗粒度框定分叉区间**：利用回放检查点（`ReplayDivergenceTracker` / `locate_divergence_bracket`）或联机确认心跳（`ChecksumHeartbeat`）锁定 `[last_matched_tick, hi_tick]`。
3. **二分定位首个分叉 Tick 与 `HashLayer`**：调用 `bisect_divergent_tick` / `diff_timelines` 或联机自动触发的 `NetEvent::DesyncDetected`，拿到精确 Tick 及 `WorldHashDiagnostic` 指向的首个失配子层。
4. **倒带检视与导出最小复现**：用 `SnapshotTimeline::seek_to_tick` / `branch_takeover` 在分叉前一帧单步排查，并用 `ReplayFile::slice_repro_window` 导出最小复现用例固化为回归测试。

### 六层 `HashLayer` 固定定责顺序

`LayeredWorldHash` 严格按 `HashLayer::ALL` 顺序拼接 6 个 32 字节子层哈希（共 192 字节）计算根哈希 `world_hash`：

| 顺序 | `HashLayer` 变体 | `as_str()` | `bit_mask()` | 核心排查范围 |
| :--- | :--- | :--- | :--- | :--- |
| 0 | `HashLayer::Ecs` | `"ecs"` | `0x01` (`1 << 0`) | 实体增删顺序、组件状态、自定义玩法容器遍历顺序 |
| 1 | `HashLayer::Physics` | `"physics"` | `0x02` (`1 << 1`) | 刚体/碰撞体位姿速度、Rapier `enhanced-determinism` 特性锁、浮点规范化 |
| 2 | `HashLayer::Nav` | `"nav"` | `0x04` (`1 << 2`) | 代理路径、流场栅格与交错调度器游标 |
| 3 | `HashLayer::Input` | `"input"` | `0x08` (`1 << 3`) | `InputRuntime` 队列、动作上下文栈、连招/缓冲器状态、模拟轴规范化 |
| 4 | `HashLayer::RngClock` | `"rng_clock"` | `0x10` (`1 << 4`) | `DeterministicRng` 状态消耗次数、`FixedTimestepClock` 步数/步长/累加器/时间缩放 |
| 5 | `HashLayer::Animation` | `"animation"` | `0x20` (`1 << 5`) | 骨骼状态机权重与进度、`TweenPlayer` 缓动进度 |

> **防篡改前置检查**：任何跨文件或跨网络读入的 `LayeredWorldHash` 都必须通过 `verify_world_hash()` 校验（`ReplayFile::from_bytes`、`ReplayRecorder::record_layered_checkpoint`、`ReplayPlayer::verify_layered_checkpoint` 与 `SnapshotTimeline::record_tick_hash` 均已内置校验）。若 `WorldHashDiagnostic::has_tampered_world_hash()` 为 `true`，说明载荷本身损坏或构造时绕过了 `from_layers` / `set_layer` / `with_layer`，应先排查编解码与内存越界，再查仿真逻辑。

---

## 2. 离线无头录制与确定性回放闭环

源码位置：`crates/unbound-engine-input/src/replay.rs`、`crates/unbound-engine-core/src/hash.rs`。

### 2.1 `ReplayFile` 格式与版本能力

回放文件使用固定 8 字节魔数 `REPLAY_MAGIC = b"UBRPLY01"`，尾部附带 64-bit `DeterministicHasher`（FNV-1a）全载荷校验和（`ReplayFile::from_bytes` 校验失败返回 `InputError::ChecksumMismatch`）：

| 版本常量 | 值 | 携带的确定性元数据 | 适用场景 |
| :--- | :--- | :--- | :--- |
| `REPLAY_FORMAT_VERSION_V1` | `1` | 64-bit `initial_world_hash` / `final_world_hash` 与稀疏 `ReplayDeltaFrame` | 历史遗留单层哈希回放兼容 |
| `REPLAY_FORMAT_VERSION_V2` | `2` | 在 V1 基础上增加 `Option<LayeredWorldHash>`（初始、各检查点、终态），默认 `REPLAY_FORMAT_VERSION` | **标准无头录制与六层失步定责** |
| `REPLAY_FORMAT_VERSION_V3` | `3` | 在 V2 基础上增加 `Option<ReplayModStackFingerprint>`（通过 `ReplayHeader::with_mod_fingerprint` 自动升级） | 含 Mod 叠栈与 VFS 覆盖层的兼容回放校验 |

### 2.2 无头录制：`ReplayRecorder` 与循环尾部窗口 `ReplayTailWindow`

`ReplayRecorder` 以稀疏增量方式记录每个固定 Tick 的 `ActionSnapshot`（内部自动调用 `ActionValue::canonical()` 规范化浮点并按 `BTreeMap<ActionId, ActionValue>` 稳定排序），同时严格要求 Tick 与检查点单调递增（违规返回 `InputError::NonMonotonicTick`）：

```rust
use unbound_engine_core::LayeredWorldHash;
use unbound_engine_input::{
    ActionSnapshot, ReplayFile, ReplayHeader, ReplayRecorder,
};

fn record_headless_session(
    seed: u64,
    initial_hash: LayeredWorldHash,
    mut step_and_hash: impl FnMut(u64) -> (ActionSnapshot, LayeredWorldHash),
    total_ticks: u64,
    checkpoint_interval: u64,
) -> Result<ReplayFile, unbound_engine_input::InputError> {
    let header = ReplayHeader::new_layered(
        seed,
        env!("CARGO_PKG_VERSION"),
        "arena_01",
        60,
        initial_hash,
        checkpoint_interval,
    );
    let mut recorder = ReplayRecorder::new(header);
    let mut last_hash = initial_hash;

    for tick in 0..total_ticks {
        let (snapshot, layered_hash) = step_and_hash(tick);
        recorder.record_tick(&snapshot)?;
        if checkpoint_interval > 0 && tick > 0 && tick % checkpoint_interval == 0 {
            recorder.record_layered_checkpoint(tick, layered_hash)?;
        }
        last_hash = layered_hash;
    }

    recorder.finish_layered(total_ticks.saturating_sub(1), last_hash)
}
```

对于长时在线对局或持续压测，可使用有界循环窗口 `ReplayTailWindow::new(header, max_tail_ticks, max_bytes)`：当帧数或估算字节数（`estimated_bytes()`）超限时，窗口会自动淘汰最早帧、将持续按住的动作状态折叠进窗口起点并推进锚点检查点（`anchor_checkpoint()`），在触发异常时调用 `export_tail_replay(final_tick, final_world_hash, final_layered_hash)` 即可得到自洽的 `ReplayTailExport` 现场快照。

### 2.3 双跑回放与逐比特比对闭环

将 `ReplayFile::to_bytes()` 落盘后，通过 `ReplayPlayer`（实现了 `InputSource` trait）在干净的无头世界实例中重放，并同时用 `ReplayDivergenceTracker` 逐检查点监测：

```rust
use unbound_engine_core::LayeredWorldHash;
use unbound_engine_input::{
    ActionSnapshot, DivergenceBracket, InputError, ReplayFile, ReplayPlayer,
    bisect_divergent_tick,
};

fn verify_replay_and_locate(
    bytes: &[u8],
    mut run_one_tick: impl FnMut(&ActionSnapshot) -> LayeredWorldHash,
) -> Result<Option<DivergenceBracket>, InputError> {
    let replay = ReplayFile::from_bytes(bytes)?;
    let mut player = ReplayPlayer::new(replay);
    let mut tracker = player.divergence_tracker()?;
    let mut snapshot = ActionSnapshot::default();
    let final_tick = player.replay().final_tick;
    let mut last_hash = LayeredWorldHash::default();

    for tick in 0..=final_tick {
        player.sample_tick_into(tick, &mut snapshot);
        let actual_hash = run_one_tick(&snapshot);
        if let Some(bracket) = tracker.observe_layered(tick, actual_hash)? {
            return Ok(Some(bracket.clone()));
        }
        last_hash = actual_hash;
    }

    player.verify_final_layered(&last_hash)?;
    Ok(None)
}
```

当检测到 `DivergenceBracket { lo_tick, hi_tick, divergent_layers, .. }` 后，立即收紧到精确单 Tick 并导出最小复现包：

1. **二分精确分叉 Tick**：调用 `bisect_divergent_tick(bracket.lo_tick, bracket.hi_tick, |mid| (expected_hash_at(mid), actual_hash_at(mid)))`，返回 `ExactTickDivergence { tick, expected, actual, divergent_layers, layer_diffs }`，其中 `first_divergent_layer()` 即首个失配子层。
2. **检查分叉前输入窗口**：调用 `replay.extract_divergence_input_window(exact.tick)`（默认回溯 `DEFAULT_INPUT_WINDOW_PRE_TICKS = 5` 个 Tick，也可调用 `extract_input_window(start_tick, end_tick)`）确认触发分叉前刚发生的边沿事件或模拟轴变化。
3. **切片导出最小复现文件**：调用 `replay.slice_default_repro_window(exact.tick)`（默认保留前 `DEFAULT_REPRO_PRE_TICKS = 60` 与后 `DEFAULT_REPRO_POST_TICKS = 10` 个 Tick，并自动折叠窗口起点之前的持续按键状态与基准检查点），落盘作为最小回归用例。
4. **双文件离线比对**：若已分别录制两份回放（例如不同 OS 或改动前后），可直接调用 `replay_a.locate_divergence_files(&replay_b)` 零重演快速定位首个分叉检查点区间。
5. **含 Mod 回放前置检查**：加载 V3 回放时优先使用 `ReplayPlayer::new_checked(replay, current_mods, policy)`，通过 `ReplayModMismatchPolicy` 在运行前拦截 Mod 列表或 VFS 快照 BLAKE3 不一致导致的假性失步。

### 2.4 仓库内置无头双跑与黄金回放命令

```bash
# 1. 静态检查黄金回放文件完整性
python3 scripts/check_golden_replays.py --strict --json

# 2. 品类 A（大群割草）无头黄金回放 + 性能预算 + 关键帧一致性门禁
cargo run --release -p unbound-engine --example swarm_slice -- --headless --verify-golden --perf-check --keyframe-check

# 3. 品类 B（3D 箱庭与 PIE）无头黄金回放 + 性能预算 + 关键帧一致性门禁
cargo run --release -p unbound-engine --features editor --example diorama_slice -- --headless --verify-golden --perf-check --keyframe-check

# 4. 运行输入录放、核心时光机与联机单元测试
cargo nextest run -p unbound-engine-input -p unbound-engine-core -p unbound-engine-net
```

---

## 3. Time Machine 快照时间线与倒带排障步骤

源码位置：`crates/unbound-engine-core/src/time_machine/{mod.rs,snapshot.rs,timeline.rs,diff.rs}`。

当离线回放或联机已经锁定分叉区间 `[lo_tick, hi_tick]`，但单靠终态哈希难以看出具体是哪个实体、物理体或状态机字段先变脏时，使用 Time Machine 将世界倒带至分叉前一帧进行逐帧观测或分支试玩。

### 3.1 参与者接入与两段式复原铁律

每个需要参与倒带的子系统必须同时实现 `PieParticipant` 与 `TimeMachineParticipant`：

- `hash_layer(&self) -> HashLayer`：声明归属的 6 层之一（同一次 `capture_keyframe_from_participants` 中每个 `HashLayer` 最多注册一个参与者，重复会返回 `TimeMachineError::DuplicateParticipantLayer`）。
- `encode_snapshot_blob(&self) -> Vec<u8>`：将全部确定性内部状态编码为字节流。
- `decode_snapshot_blob(&mut self, bytes: &[u8]) -> Result<(), TimeMachineError>`：从字节流无损恢复。

恢复关键帧时，务必统一走 `restore_keyframe_to_participants(snapshot, participants)`，它强制执行四道护栏：

1. 调用 `snapshot.verify_integrity(false)?` 验证根哈希与映射键一致性（失败返回 `TamperedWorldHash` 或 `LayerKeyMismatch`）。
2. 检查每个参与者的 `hash_layer()` 均存在对应 `LayerSnapshotBlob`（缺失返回 `MissingLayerBlob`）。
3. **先调用 `participant.reset_pie_state()` 清零所有瞬态队列/事件/缓存，再调用 `participant.decode_snapshot_blob(&blob.payload)?`**。
4. 恢复完毕后重新采集全部参与者 `state_hash()` 并合成 `LayeredWorldHash`，与 `snapshot.world_hash` 执行 `diagnose_against`；哪怕 1 比特不一致也会立刻返回 `TimeMachineError::RestoreHashMismatch { tick, diagnostic }`。

### 3.2 配置 `SnapshotTimeline` 与淘汰策略

创建 `SnapshotTimeline::new(branch_id, config)` 前，`TimelineConfig::validate()` 要求 `keyframe_interval >= 1`、`max_keyframes >= 1`、`max_memory_bytes >= 1`：

- **`EvictionPolicy::RingOldest`**：优先淘汰最老的非保护关键帧，适合固定长度回看缓冲。
- **`EvictionPolicy::SparseMinGap { min_protected_recent }`**：保护最近 `min_protected_recent` 个关键帧，在历史区间中优先淘汰相邻跨度最小的中间关键帧，自动拉长可回溯时间跨度。
- **`pin_earliest_keyframe = true`**：钉住最早关键帧（当关键帧数量 `> 2` 时受保护），保证总能从时间线起点向后重演。

每推进一个固定 Tick：
1. 调用 `timeline.record_input(tick, encoded_input_bytes)` 写入输入带（`input_tape`）。
2. 若 `timeline.should_capture_keyframe(tick)` 为 `true`，采集 `KeyframeSnapshot` 并调用 `timeline.record_keyframe(snapshot)?`（同时更新 `hash_timeline` 并执行内存预算裁剪）；否则调用 `timeline.record_tick_hash(tick, layered_hash)?`。

### 3.3 `seek_to_tick` 倒带排障五步法

实现 `TimeMachineDriver`（`restore_keyframe`、`step_tick`、`current_world_hash`、`capture_keyframe`）后，按以下步骤排障：

1. **定位最近前置关键帧**：`timeline.seek_to_tick(target_tick, &mut driver)` 会自动查找 `nearest_keyframe_at_or_before(target_tick)`（若无则返回 `NoPrecedingKeyframe`，越界返回 `TargetTickOutOfRange`）。
2. **验证恢复本身零泄漏**：`seek_to_tick` 恢复关键帧后立刻校验 `keyframe.world_hash.diagnose_against(&driver.current_world_hash())`。若在此处报 `RestoreHashMismatch`，说明问题出在**快照编解码遗漏字段或 `reset_pie_state()` 未清空瞬态**，而非仿真步进逻辑。
3. **重演至分叉前一帧**：从 `keyframe.tick + 1` 逐 Tick 读取 `input_tape` 调用 `driver.step_tick(tick, input)` 推进至 `target_tick`，每步比对 `hash_timeline`。若重演中途报 `ReplayDivergence { tick, diagnostic }`，说明仿真本身在重跑时就存在非确定性（例如依赖墙钟、未重置的静态缓存或 `HashMap` 遍历）。
4. **单步检视分叉帧**：将 `target_tick` 设为 `first_divergent_tick - 1`，倒带完成后打开目标层（由 `diagnostic.first_divergent` 指示）的详细日志或状态转储，再执行单步 `driver.step_tick(first_divergent_tick, input)`，直接捕获导致哈希漂移的精确系统与实体。
5. **分支接管（`branch_takeover`）做假设验证**：在 `fork_tick = first_divergent_tick - 1` 调用 `timeline.branch_takeover(fork_tick, new_branch_id, &mut driver)`：
   - 该方法先调用 `seek_to_tick` 确保基线一致，再复制 `..=fork_tick` 的关键帧、哈希与输入带，派生全新的独立 `SnapshotTimeline`（记录 `parent_branch_id` 与 `forked_from_tick`，并在 `fork_tick` 处自动补录锚点关键帧）。
   - 在 `outcome.branched_timeline` 上替换输入、屏蔽某个系统或注入调试修复后继续步进，完全不会污染原始主时间线。

### 3.4 两条时间线自动 Diff（人工 & AI Agent 诊断）

当你拥有“基线时间线”和“复现时间线”（或两条联机客户端各自记录的 `SnapshotTimeline`）时，直接调用：

```rust
use unbound_engine_core::{
    DesyncSearchStrategy, diff_snapshot_timelines,
};

let diff = diff_snapshot_timelines(
    &expected_timeline,
    &actual_timeline,
    DesyncSearchStrategy::Binary,
);
if diff.is_diverged() {
    eprintln!("{}", diff.format_human_report());
    // 供自动化脚本或 AI Agent 解析的键值对格式
    let structured = diff.format_ai_structured_report();
    assert!(structured.contains("first_divergent_tick="));
}
```

- `DesyncSearchStrategy::Binary`：先探查公共区间末帧，若已分叉再二分收敛，探针数 `O(log N)`，适合长对局。
- `DesyncSearchStrategy::Linear`：从头线性扫描，适合排查“中间短暂分叉又巧合收敛”的极端场景。

---

## 4. 确定性 Rollback 联机失步定位流程

源码位置：`crates/unbound-engine-net/src/{types.rs,protocol.rs,snapshot_ring.rs,transport.rs,session.rs}`。

### 4.1 关键组件与配置约束

- **`RollbackConfig`**：经 `validate()` 强制检查以下边界，违规返回 `NetError::InvalidConfig`：
  - `player_count`：`MIN_PLAYER_COUNT`（2）..=`MAX_PLAYER_COUNT`（8），且 `local_player.0 < player_count`。
  - `max_rollback_frames`：`1..=MAX_ALLOWED_ROLLBACK_FRAMES`（32）。
  - `input_delay`：`0..=MAX_ALLOWED_INPUT_DELAY`（8）。
  - `max_prediction_frames`：`1..=max_rollback_frames`。
  - `checksum_interval_ticks >= 1`、`disconnect_timeout_ticks >= max_rollback_frames`、`frame_advantage_limit >= 1`、`redundant_input_window >= 1`（默认常量 `DEFAULT_REDUNDANT_INPUT_WINDOW = 16`）。
- **`RollbackSnapshotRing`**：环形槽位容量固定为 `max_rollback_frames + 1`（与 `RollbackConfig::snapshot_ring_capacity()` 对齐），按 `tick % capacity` 复用槽位。稳态热路径优先使用 `write_in_place` 或 `store_reusing` 复用既有 `LayerSnapshotBlob` 缓冲区，避免回滚高频堆分配。
- **`InMemoryNetSim` + `NetLinkProfile`**：基于 `DeterministicRng` 的纯内存弱网仿真传输层，支持配置单向或双向链路（`set_link_profile` / `set_bidirectional_link_profile`）的 `base_latency_ticks`、`jitter_ticks`、`loss_rate_ppm`、`reorder_rate_ppm`、`duplicate_rate_ppm`（百万分比上限 `PPM_SCALE = 1_000_000`）、`burst_loss_len` 与 `blackout_windows: Vec<(u64, u64)>`。相同 `seed` 与 `NetLinkProfile` 下，所有丢包、乱序、重复与黑洞窗口事件 100% 逐比特可复现。

### 4.2 标准每帧驱动与请求处理

每个 Peer 在固定步长循环中按以下顺序驱动 `RollbackSession`：

1. `session.poll_transport(&mut transport)?`：收包并更新各远端 Peer 的已确认输入（`confirmed_inputs`）与连续确认水位（`confirmed_tick()`）。
2. `session.advance_frame(local_input)?`（或使用自定义 `InputPredictor` 调用 `advance_frame_with_predictor` / 零分配复用的 `advance_frame_into`）：返回有序 `Vec<RollbackRequest>`：
   - `RollbackRequest::LoadGameState { tick, slot }`：从 `RollbackSnapshotRing::get(tick)` 取出快照并经两段式复原恢复世界。
   - `RollbackRequest::AdvanceFrame { tick, inputs, is_resimulation }`：按 `FrameInputSet` 推进 1 个固定 Tick，**推进后立刻计算 `LayeredWorldHash` 并调用 `session.record_confirmed_world_hash(tick, hash)`**。
   - `RollbackRequest::SaveGameState { tick, slot }`：捕获当前 `KeyframeSnapshot` 存入 `RollbackSnapshotRing`。
   - `RollbackRequest::StallFrame { reason }`：触发预测窗口满（`StallReason::PredictionWindowFull`）、帧领先节流（`StallReason::FrameAdvantageThrottle`）或回滚深度限制（`StallReason::RollbackDepthLimit`）；此时不推进本地仿真 Tick，等待对端追赶。
3. `session.flush_outbound(&mut transport)`：将本帧生成的冗余输入包、心跳与失步探针发出。
4. `session.drain_events()`：消费 `NetEvent` 事件流。

### 4.3 从根哈希失配一路定位到具体 `HashLayer` 的协议链路

`RollbackSession` 内置两阶段低带宽失步检测协议（全部封包均以 `b"UBNT"` 魔数 + 版本 `1` 编码，见 `crates/unbound-engine-net/src/protocol.rs`）：

```text
[1] 双端推进 clean_confirmed_tick()
        │
        ▼ (每 checksum_interval_ticks 帧，仅针对已确认且无待回滚脏帧的 Tick)
[2] 发送 NetPacket::ChecksumHeartbeat { tick, world_hash_u64, world_hash_prefix[8] }
        │
        ├─ 一致 ──▶ 触发 NetEvent::ChecksumVerified { tick, remote }
        │
        └─ 不一致 ─▶ [3] 自动双向发送：
                       • NetPacket::DesyncProbeRequest { tick }
                       • NetPacket::LayeredChecksum(LayeredChecksumExchange { tick, layered })
                                 │
                                 ▼ (收到对端完整 7×32B LayeredWorldHash)
                    [4] local_layered.diagnose_against(&remote_layered)
                                 │
                                 ▼
                    [5] 触发 NetEvent::DesyncDetected {
                          tick, remote, local_hash, remote_hash, diagnostic
                        }
```

收到 `NetEvent::DesyncDetected` 后，按以下 5 步快速定位并固化复现用例：

1. **读取 `WorldHashDiagnostic` 锁定首个分叉层**：
   ```rust
   for ev in session.drain_events() {
       if let NetEvent::DesyncDetected { tick, remote, diagnostic, .. } = ev {
           eprintln!("[DESYNC] tick={tick} remote={remote}\n{}", diagnostic.format_report());
           // 优先排查首分叉层，避免被下游级联污染误导
           let root_layer = diagnostic.first_divergent;
           let mask = diagnostic.divergent_mask;
           let names = diagnostic.divergent_layer_names();
           let _ = (root_layer, mask, names);
       }
   }
   ```
   > **级联污染识别原则**：如果 `divergent_layers` 同时包含 `Physics` 和 `Ecs`（或 `Animation`），`diagnostic.first_divergent` 按 `HashLayer::ALL` 返回最靠前的层；但仍需检查是否上游层（例如 `RngClock` 或 `Input`）在**更早的未发心跳 Tick** 先发生分叉并在后续帧传染给了 `Ecs`/`Physics`。
2. **用 `InMemoryNetSim` 在单进程复现弱网失步**：
   - 将线上的 `RollbackConfig`、各玩家 `NetInputBytes` 序列以及触发失步时的网络特征映射为固定种子的 `InMemoryNetSim::new(seed, profile)`。
   - 参考 `crates/unbound-engine-net/src/session.rs` 内置的 `single_bit_physics_tamper_triggers_layered_desync_diagnostic` 与 `chaotic_network_converges_and_replays_bit_deterministically` 测试结构：先在 `NetLinkProfile::ideal()` 下跑双端，判断失步是**基础仿真非确定性**还是**仅在发生回滚重演（`is_resimulation == true`）时出现**。
3. **区分“基础分叉”与“回滚重演泄漏”**：
   - **理想网络（0 回滚）也会失步**：根因在双端初始状态不一致、平台浮点差异、未清洗输入或无序容器遍历，直接转离线单机双跑定位。
   - **理想网络一致，弱网（`rollback_count > 0`）才失步**：99% 是 `RollbackRequest::LoadGameState` 恢复不彻底（某个子系统遗漏快照字段、未在 `LoadGameState` 前清空瞬态事件/缓冲、或在 `RollbackSnapshotRing` 写回时覆盖了错误槽位）。
4. **将粗粒度心跳区间二分至首个分叉单 Tick**：
   - `DesyncDetected.tick` 是 `checksum_interval_ticks` 的整数倍，真实首个分叉点位于 `(last_verified_tick, desync_tick]` 之间。
   - 在单进程 `InMemoryNetSim` 复现用例中，用双端各自记录每帧确认后的 `BTreeMap<u64, LayeredWorldHash>`，调用 `diff_timelines(&p0_hashes, &p1_hashes, DesyncSearchStrategy::Binary)` 直接打印出**真正的首个分叉 Tick 与首个分叉 `HashLayer`**。
5. **导出最小复现用例**：
   - 记录复现所需的四要素：`RollbackConfig`、`InMemoryNetSim` 种子 + `NetLinkProfile`、每个确认 Tick 的 `FrameInputSet::encode_deterministic()` 字节流，以及（若为单端输入问题）经 `ReplayFile::slice_repro_window(first_divergent_tick, 60, 10)` 裁出的精简回放。
   - 将该用例写入 `crates/unbound-engine-net` 或对应子系统的回归测试，确保修复后在 `ideal()` 与高丢包/乱序/黑洞 `NetLinkProfile` 下均满足 `desync_count == 0` 且双跑 `SessionStats` 与终态 `LayeredWorldHash` 逐比特一致。

---

## 5. 常见失步根因速查矩阵

| 根因类别 | 典型症状与首发 `HashLayer` | 常见诱因 | 排查与修复方案 |
| :--- | :--- | :--- | :--- |
| **无序容器遍历** | 双跑或跨平台随机 Tick 失步；首发多在 `Ecs` / `Nav` / `Animation` | 在仿真或哈希路径使用 `std::collections::HashMap` / `HashSet` 或 `DefaultHasher` / `RandomState` | 运行 `python3 scripts/check_determinism_lints.py` 静态定位；替换为 `BTreeMap` / `BTreeSet` 或按稳定键（如 `Entity`）排序的 `Vec` |
| **浮点 `-0.0` / `NaN` 载荷漂移** | x86_64 与 aarch64 或 Debug/Release 间哈希分叉；首发多在 `Physics` / `Ecs` / `Input` | 直接对浮点调用 `.to_bits()`、未规范化 `-0.0`、或跨平台超越函数未走确定性封装 | 统一通过 `Blake3Hasher::write_f32` / `write_f64` 或 `unbound_engine_core::hash::canonical_f32_bits` / `canonical_f64_bits` 写入；物理数学统一使用 `det_sin` / `det_cos` / `det_sqrt` / `det_atan2`；确认 `rapier3d` 仅启用 `enhanced-determinism` 且禁用 `simd8` |
| **未清洗输入与非法浮点** | 首发 `Input` 或 `RngClock`；边缘触发（`just_pressed`）在多子步中重复触发或丢失 | 原始轴/滚轮含 `NaN`/`±Inf`/`-0.0`，或未区分 `is_first_fixed_tick_in_frame`，或 `TimeScale` 传入非法值 | 输入统一经 `ActionValue::canonical()` / `apply_radial_deadzone_and_normalize` 与 `InputRuntime::step_fixed_tick` 消费；时间缩放统一走 `TimeScale::new` 清洗；连招与缓冲使用整数 Tick 窗口（`ActionBuffer`） |
| **PIE / TimeMachine / Rollback 漏恢复** | 理想网络正常，仅在退出 PIE、执行 `seek_to_tick` 或联机 `RollbackExecuted` 后失步；报 `RestoreHashMismatch` 或弱网专属 `DesyncDetected` | 某参与者漏实现 `reset_pie_state()`、先恢复快照后清瞬态导致状态被覆盖、或新增运行期字段未写入 `encode_snapshot_blob()` / `decode_snapshot_blob()` | 运行 `python3 scripts/check_pie_participant_coverage.py`；核对所有 `TimeMachineParticipant` 的编解码字段覆盖度；严守“先 `reset_pie_state()` 清瞬态，再 `decode_snapshot_blob()` 还原，再校验 `LayeredWorldHash`”顺序 |
| **墙钟与非种子随机源泄漏** | 同机连跑两次即分叉；首发多在 `RngClock` 或 `Ecs` | 玩法逻辑读取 `Instant::now()` / `SystemTime::now()`，或调用 `rand::thread_rng()` / `rand::random()` | 全部计时改读 `TimeContext`（`fixed_dt`、`tick`）；全部随机源注入 `DeterministicRng` 并按子系统 `fork_stream(domain_tag)` 隔离 |
| **跨调度阶段回写仿真状态** | 不同帧率（60 FPS vs 无头 0 FPS）下结果不同；首发多在 `Ecs` / `Animation` | 在 `Stage::Update` 或 `Stage::RenderExtract` 中修改血量、冷却、物理或 AI 状态 | 将全部仿真写入收敛至 `Stage::FixedUpdate` 并显式声明 `order`（输入 `-1000` → 玩法 `-999..=-1` → 子系统 `0` → 后处理 `>= 1`） |
| **`TypeId` 有序遍历 / RON 换行差异** | 跨编译器版本或 Windows/Linux 间哈希或快照文本分叉 | 在 `state_hash()` 中迭代 `BTreeMap<TypeId, _>`；或 `ron::ser::PrettyConfig::new()` 未链式指定 `.new_line("\n")` | 改用稳定字符串/枚举键排序写入 `Blake3Hasher`；所有 RON 输出显式指定 `.new_line("\n")` |
| **Mod 叠栈或回放版本漂移** | 加载 V3 回放后首帧或特定资产触发点即分叉 | 录制端与回放端激活的 Mod 列表、版本或 `vfs_snapshot_blake3` 不一致 | 加载前调用 `ReplayPlayer::new_checked(replay, current_mods, policy)` 或 `ReplayHeader::check_mod_compatibility` 校验 `ReplayModMismatchReport` |

---

## 6. 回归检查清单

完成失步修复或新增确定性/回放/联机逻辑后，按以下清单逐项验证（全部命令均支持纯 CPU 无头执行）：

- [ ] **静态确定性红线扫描**：`python3 scripts/check_determinism_lints.py`
- [ ] **PIE 参与者契约与回滚测试覆盖**：`python3 scripts/check_pie_participant_coverage.py`
- [ ] **物理确定性特性锁核验**：`cargo tree -p unbound-engine --no-default-features --edges normal -f "{p} [{f}]" | grep 'rapier3d v'`（确认启用 `enhanced-determinism` + `serde-serialize` 且零 `simd8`）
- [ ] **核心、输入录放与 Rollback 联机无头测试**：`cargo nextest run -p unbound-engine-core -p unbound-engine-input -p unbound-engine-net`
- [ ] **黄金回放完整性检查**：`python3 scripts/check_golden_replays.py --strict --json`
- [ ] **品类 A / 品类 B 双跑与关键帧门禁**：
  - `cargo run --release -p unbound-engine --example swarm_slice -- --headless --verify-golden --perf-check --keyframe-check`
  - `cargo run --release -p unbound-engine --features editor --example diorama_slice -- --headless --verify-golden --perf-check --keyframe-check`
- [ ] **文档相对链接与标题锚点校验**：`python3 scripts/check_docs_links.py`
